"""Server-rendered hospital desk pages (Task 10, ruling R20).

Browser auth: /login POSTs to the backend, which calls Cognito InitiateAuth through the
injected `Deps.login` seam (lazily built default: app.cognito_login, marked probe-d there) and sets
HttpOnly, SameSite=Strict cookies (cl_id = ID token, cl_access = access token; Secure on https).
Page routes verify cl_id with the SAME verify() seam and call the SAME internal functions the JSON
API uses (create_core, message_core, Reader.card); there is no business logic here. Every form POST
carries a CSRF token (double-submit cookie cl_csrf); a mismatch is a 403. The JSON API keeps Bearer
auth: GET /claims and GET /claims/{id} serve HTML only to a request with no Authorization header
that carries the cookie or asks for text/html.
Display text is whatever the backend stored after its display rule and reply filter; templates
never derive status, amounts or messages themselves.
"""
from __future__ import annotations

import hmac
import os
import re
import secrets
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs

import jinja2
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from cashless import config, vocab
from cashless.money import format_inr, ist_hhmm
from desk.status import REFERRED

HERE = Path(__file__).parent
ID_COOKIE, ACCESS_COOKIE, CSRF_COOKIE = "cl_id", "cl_access", "cl_csrf"
RETRY_FAILED = "Escalation could not be confirmed. Retry."
DAYS_MAX = 365  # intake bound (intake/handler.py _validate)
_INT_FIELDS = ("room_rent_per_day", "days")
_VOCAB_FIELDS = ("condition", "procedure")
_STEP = {"get_claim": "Checking claim", "get_policy": "Checking policy",
         "check_eligibility": "Checking eligibility", "get_remaining_si": "Checking remaining cover",
         "approve_preauth": "Deciding", "request_documents": "Requesting documents",
         "escalate_to_medical_officer": "Referring to a medical officer"}
_ENV = jinja2.Environment(loader=jinja2.FileSystemLoader(HERE / "templates"),
                          autoescape=jinja2.select_autoescape(["html"]))
_ENV.filters["inr"] = format_inr


class _Login(Exception):
    pass


def mount(app: FastAPI, ctx) -> SimpleNamespace:
    HTTPProblem = ctx.HTTPProblem
    page_sessions: dict[tuple, str] = {}  # (principal, claim_id) -> session_id for the chat form

    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    # ---------------------------------------------------------------- plumbing

    def secure(request: Request) -> bool:
        """Secure cookies: CASHLESS_COOKIE_SECURE=1, or an https request, or (only with
        CASHLESS_TRUST_PROXY=1) X-Forwarded-Proto: https from the TLS-terminating proxy."""
        if os.environ.get("CASHLESS_COOKIE_SECURE") == "1" or request.url.scheme == "https":
            return True
        return (os.environ.get("CASHLESS_TRUST_PROXY") == "1"
                and (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower() == "https")

    def set_cookie(resp, request, name, value):
        resp.set_cookie(name, value, httponly=True, samesite="strict", secure=secure(request), path="/")

    def render(request, name, status=200, ident=None, **kw) -> HTMLResponse:
        csrf = request.cookies.get(CSRF_COOKIE) or secrets.token_urlsafe(24)
        html = _ENV.get_template(name).render(csrf=csrf, ident=ident, **kw)
        resp = HTMLResponse(html, status_code=status)
        if csrf != request.cookies.get(CSRF_COOKIE):
            set_cookie(resp, request, CSRF_COOKIE, csrf)
        return resp

    def error_page(request, status, title, detail=None, ident=None, link=None):
        return render(request, "error.html", status, ident=ident, title=title, detail=detail, link=link)

    def to_login(request) -> RedirectResponse:
        resp = RedirectResponse("/login", status_code=303)
        for n in (ID_COOKIE, ACCESS_COOKIE):
            resp.delete_cookie(n, path="/")
        return resp

    def page_ident(request, need_access=False):
        token = request.cookies.get(ID_COOKIE)
        if not token:
            raise _Login()
        try:
            return ctx.identify_tokens(token, request.cookies.get(ACCESS_COOKIE), need_access)
        except HTTPProblem as e:
            if e.args_[0] == 401:
                raise _Login() from None
            raise

    def csrf_ok(request, form: dict) -> bool:
        cookie, field = request.cookies.get(CSRF_COOKIE) or "", form.get("csrf") or ""
        return bool(cookie) and bool(field) and hmac.compare_digest(cookie, field)

    async def read_form(request) -> dict:
        raw = (await request.body()).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    GENERIC = "Something went wrong. Your request is safe; please retry."
    _COPY = {400: "That request could not be processed. Please check it and retry.",
             403: "You do not have access to this page.", 404: "We could not find that request."}

    def safe(fn):
        """Run a sync page handler: no valid cookie -> /login; any failure -> a fixed-copy HTML
        error page (never a problem title/detail, never JSON)."""
        def run(request, *a, **kw):
            try:
                return fn(request, *a, **kw)
            except _Login:
                return to_login(request)
            except HTTPProblem as e:
                status = 404 if e.args_[1] == "desk-no-claim" else e.args_[0]
                ctx.log("page-problem", status=status, code=e.args_[1])
                if status in _COPY:
                    return error_page(request, status, _COPY[status].split(".")[0], _COPY[status])
                return error_page(request, 500, "Something went wrong", GENERIC)
            except Exception as e:  # noqa: BLE001
                ctx.log("page-failed", error=type(e).__name__)
                return error_page(request, 500, "Something went wrong", GENERIC)
        return run

    def wants_page(request) -> bool:
        if "authorization" in request.headers:
            return False
        return ID_COOKIE in request.cookies or "text/html" in (request.headers.get("accept") or "")

    # ---------------------------------------------------------------- login / logout

    @app.get("/login")
    async def login_form(request: Request):
        return render(request, "login.html")

    @app.post("/login")
    async def login_submit(request: Request):
        form = await read_form(request)
        if not csrf_ok(request, form):
            return error_page(request, 403, "Request could not be verified", "Reload the page and try again.")
        login = ctx.deps.login
        if login is None:
            from desk.app import cognito_login  # lazy: boto3 only when a real sign-in happens
            login = cognito_login
        failed = render(request, "login.html", 401, error="Sign-in failed. Check your username and password.")
        try:
            tokens = login(form.get("username", ""), form.get("password", ""))
            ident = ctx.identify_tokens(tokens["IdToken"], tokens["AccessToken"], True)
        except Exception as e:  # noqa: BLE001 - never echo why; never log the credentials
            ctx.log("login-failed", error=type(e).__name__)
            return failed
        ctx.log("login-ok", group=ident.group)
        resp = RedirectResponse("/claims", status_code=303)
        set_cookie(resp, request, ID_COOKIE, tokens["IdToken"])
        set_cookie(resp, request, ACCESS_COOKIE, tokens["AccessToken"])
        set_cookie(resp, request, CSRF_COOKIE, secrets.token_urlsafe(24))  # rotate at login
        return resp

    @app.post("/logout")
    async def logout(request: Request):
        if not csrf_ok(request, await read_form(request)):
            return error_page(request, 403, "Request could not be verified", "Reload the page and try again.")
        resp = to_login(request)
        resp.delete_cookie(CSRF_COOKIE, path="/")
        return resp

    # ---------------------------------------------------------------- new claim

    def new_form(request, status=200, values=None, errors=None, existing=None, banner=None):
        ident = page_ident(request)
        if ident.group != "hospital":
            raise HTTPProblem(403, "desk-forbidden", "Only the hospital desk can create claims")
        return render(request, "claims_new.html", status, ident=ident, values=values or {},
                      errors=errors or {}, existing=existing, banner=banner,
                      vocab=SimpleNamespace(**vocab.lists(config.VOCAB_PATH)),
                      bounds=SimpleNamespace(room_rent_max=config.CEILING, days_max=DAYS_MAX))

    @app.get("/claims/new")
    async def new_get(request: Request):
        return safe(new_form)(request)

    def parse_items(text: str):
        items, bad = [], False
        for line in (text or "").splitlines():
            if not line.strip():
                continue
            desc, sep, amt = line.rpartition("|")
            amt = amt.strip().replace("₹", "").replace(",", "")
            if not sep or not desc.strip() or not amt.isdigit():
                bad = True
                continue
            items.append({"description": desc.strip(), "amount": int(amt)})
        return items, bad

    def whole(raw: str):
        """A form integer: digits become int; anything else passes through for intake to reject
        with its own field error (the same bounds and messages as the JSON API)."""
        raw = (raw or "").strip()
        return int(raw) if raw.isdigit() else raw

    def new_post(request, form):
        ident = page_ident(request, need_access=True)
        if ident.group != "hospital":
            raise HTTPProblem(403, "desk-forbidden", "Only the hospital desk can create claims")
        items, bad = parse_items(form.get("line_items", ""))
        if bad:
            return new_form(request, 400, form, {"line_items": "Use one line per item: description | amount"})
        body = {"policy_number": form.get("policy_number", ""), "patient_id": form.get("patient_id", ""),
                "admit_date": form.get("admit_date", ""), "requested_amount": form.get("requested_amount", ""),
                "line_items": items,
                **{f: form.get(f, "").strip() for f in _VOCAB_FIELDS},
                **{f: whole(form.get(f, "")) for f in _INT_FIELDS},
                "documents": [{"name": form.get("doc_name", ""), "text": form.get("doc_text", "")}]}
        try:
            result = ctx.create_core(ident, body, request.cookies[ID_COOKIE])
        except HTTPProblem as e:
            status, extra = e.args_[0], e.args_[4]
            if status == 409 and extra.get("existing_claim_id"):
                return new_form(request, 409, form, existing=extra["existing_claim_id"],
                                banner="A pre-auth request for this admission already exists.")
            if status in (400, 422) and extra.get("errors"):
                errs = {}
                for er in extra["errors"]:
                    f = re.split(r"[\[.]", str(er.get("field")))[0]
                    f = {"documents": "doc_name"}.get(f, f)
                    errs.setdefault(f, str(er.get("message")))
                return new_form(request, 400, form, errs, banner="Please correct the fields below.")
            return new_form(request, 500 if status >= 500 else 400, form, banner=GENERIC)
        page_sessions[(ident.sub, result["claim_id"])] = result["session_id"]
        return RedirectResponse(f"/claims/{result['claim_id']}", status_code=303)

    @app.post("/claims/new")
    async def new_submit(request: Request):
        form = await read_form(request)
        if not csrf_ok(request, form):
            return error_page(request, 403, "Request could not be verified", "Reload the page and try again.")
        return safe(new_post)(request, form)

    # ---------------------------------------------------------------- claim page

    def steps_of(thread):
        last = next((m for m in reversed(thread) if m["role"] == "desk"), None)
        if not last:
            return []
        return ["Checking status" if c.get("noop") else _STEP.get(c["name"], "Working")
                for c in last.get("calls", []) if c["status"] == "ok"]

    def escalation_failed(thread) -> bool:
        """Spec 12.4: the last escalation attempt in the displayed thread did not succeed."""
        for m in reversed(thread):
            esc = [c for c in m.get("calls") or [] if c.get("name") == "escalate_to_medical_officer"]
            if esc:
                return esc[-1].get("status") != "ok"
        return False

    def claim_page(request, claim_id, status=200, notice=None, force_retry=False):
        ident = page_ident(request)
        claim = ctx.reader.claim(claim_id)
        if not ctx.owns(ident, claim):
            raise HTTPProblem(404, "desk-claim-not-found", "Claim not found")
        card = ctx.reader.card(claim, ctx.now())
        thread = ctx.threads.get((claim_id, ident.group), [])
        msgs = [{"role": m["role"], "text": m["text"], "time": ist_hhmm(m["at"])} for m in thread]
        return render(request, "claim.html", status, ident=ident, card=card, messages=msgs,
                      steps=steps_of(thread), notice=notice,
                      can_retry=force_retry or card["status"] == REFERRED or escalation_failed(thread))

    claim_page_safe = safe(claim_page)

    def chat_post(request, claim_id, form, retry=False):
        ident = page_ident(request, need_access=True)
        text = form.get("text", "")
        key = (ident.sub, claim_id)
        result = ctx.message_core(ident, claim_id, text, page_sessions.get(key))
        page_sessions[key] = result["session_id"]
        return RedirectResponse(f"/claims/{claim_id}", status_code=303)

    def retry_post(request, claim_id):
        ident = page_ident(request)
        ok, message = ctx.escalate_core(ident, claim_id)
        if ok:
            return claim_page(request, claim_id, notice=message)
        return claim_page(request, claim_id, notice=RETRY_FAILED, force_retry=True)

    async def guarded_post(request, claim_id, retry):
        form = await read_form(request)
        if not csrf_ok(request, form):
            return error_page(request, 403, "Request could not be verified", "Reload the page and try again.")
        if retry:
            return safe(retry_post)(request, claim_id)
        return safe(chat_post)(request, claim_id, form, False)

    @app.post("/claims/{claim_id}/chat")
    async def chat(claim_id: str, request: Request):
        return await guarded_post(request, claim_id, False)

    @app.post("/claims/{claim_id}/retry-escalation")
    async def retry(claim_id: str, request: Request):
        return await guarded_post(request, claim_id, True)

    # ---------------------------------------------------------------- list

    def list_page(request):
        ident = page_ident(request)
        try:
            if ident.group == "hospital":
                items = ctx.reader.claims("hospital_id", ident.hospital_id)
            else:
                items = ctx.reader.claims("tenant_id", ident.tenant_id)
            now = ctx.now()
            cards = [ctx.reader.card(c, now) for c in items]
        except Exception as e:  # noqa: BLE001 - the list's error state: "Couldn't load claims. Retry."
            ctx.log("list-failed", error=type(e).__name__)
            return render(request, "claims_list.html", 500, ident=ident, cards=[], failed=True)
        return render(request, "claims_list.html", ident=ident, cards=cards, failed=False)

    return SimpleNamespace(wants_page=wants_page, claim_page=lambda r, cid: claim_page_safe(r, cid),
                           list_page=safe(list_page))
