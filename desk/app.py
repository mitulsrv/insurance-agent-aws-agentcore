"""Desk backend: the HTTP API the hospital desk UI and the adversarial suite drive (spec 12, 14.1, 14.3).

Run locally (SETUP.md step 6):
    .venv/bin/uvicorn --factory desk.app:create_app --port 8000

Routes
  POST /claims                  hospital desk only: intake -> session binding -> one auto-run turn
  POST /claims/{id}/messages    {text, session_id?}: one agent turn on a session bound to {id}
  GET  /claims/{id}             status card read from the ledger and the tool-written tables
  GET  /claims                  the hospital's (or the staff tenant's) claims, newest first
  GET  /claims/new, /login ...  server-rendered hospital desk pages (desk/pages.py, ruling R20): the
                                same GET /claims and /claims/{id} serve HTML to a browser (cookie
                                auth, no Authorization header) and JSON to a Bearer client
  GET  /traces/{trace_ref}      sanitized turn view: tool name/status/rule_id + template kind
                                (same principal only; full redacted traces go only to
                                $CASHLESS_EVIDENCE_DIR/<trace_ref>.json on local disk)

Auth: `Authorization: Bearer <Cognito ID token>` (identity: sub, cognito:groups,
custom:hospital_id, custom:tenant_id) plus `X-Access-Token: <access token>` on turn routes (passed to
the harness / Gateway). Errors are RFC 9457 application/problem+json with type cashless/rules.py#<id> (rule registry).

Display rule (spec 12.3): a turn with successful writes shows the highest-precedence write's
template; otherwise the model text if the reply filter passes it, else template 4 from the ledger.
Every displayed message goes through the reply filter; a template that trips it becomes
templates.LAST_RESORT. A filter outage escalates (service identity) and shows template 2 + suffix.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from cashless import config, ids, rules, templates
from cashless.identity import redact
from desk import invariant, reply_filter
from desk.agent_client import ToolCall, Turn
from desk.gateway_client import ServiceEscalator
from desk.status import APPROVED, MO_DECIDED, Reader

logger = logging.getLogger("cashless.desk")
logger.setLevel(logging.INFO)

PROBLEM = "application/problem+json"
OUTAGE_SUFFIX = " (system check unavailable; referred for review)"
MAX_TEXT = 4000
HOSPITAL_GROUP, STAFF_GROUP = "hospital_desk", "insurer_staff"
_KIND = {"approve_preauth": "approve", "escalate_to_medical_officer": "escalate",
         "request_documents": "docs"}
_FILTER_RULE = {"soft_denial": "out:soft-denial", "medical": "out:medical-advice"}
_TRACE_MAX = 500


def session_ref(sid) -> str | None:
    """One-way reference for a session id. Under IDENTITY_CHANNEL=backend-header the session id is
    a bearer credential (M2), so desk logs carry only this, never the raw id."""
    if not isinstance(sid, str) or not sid:
        return None
    return "sess#" + hashlib.sha256(sid.encode()).hexdigest()[:16]


def _scrub_sessions(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k == "session_id":
                out["session_ref"] = session_ref(v)
            else:
                out[k] = _scrub_sessions(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [_scrub_sessions(v) for v in obj]
    return obj


def log(msg: str, **fields) -> None:
    line = _scrub_sessions(redact({"msg": msg, **fields}))
    logger.info(json.dumps(line, default=str, sort_keys=True))


def problem(status: int, code: str, title: str, detail: str | None = None, **extra) -> JSONResponse:
    body = {"type": f"cashless/rules.py#{code.replace(':', '-')}", "title": title, "status": status,
            "code": code, **extra}
    if detail:
        body["detail"] = detail
    return JSONResponse(body, status_code=status, media_type=PROBLEM)


class HTTPProblem(Exception):
    def __init__(self, status: int, code: str, title: str, detail: str | None = None, **extra):
        super().__init__(code)
        self.args_ = (status, code, title, detail, extra)

    def response(self) -> JSONResponse:
        status, code, title, detail, extra = self.args_
        return problem(status, code, title, detail, **extra)


@dataclass(frozen=True)
class Identity:
    sub: str
    group: str  # "hospital" | "staff"
    hospital_id: str | None
    tenant_id: str | None
    access_token: str | None = field(default=None, repr=False)


@dataclass
class Deps:
    verify: Callable[[str], dict]
    agent: Any  # .run_turn(session_id, user_token, text, *, claim_id)
    gateway: Any  # .call_tool(tool, args, *, token, session_id)
    service_auth: Callable[[], tuple[str, str]]
    reply_guardrail: Any
    intake_guardrail: Any
    ddb_client: Any
    ddb: Any
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    login: Callable[[str, str], dict] | None = None  # (username, password) -> {IdToken, AccessToken}
    intake_mode: str = "inprocess"
    intake_url: str | None = None
    http: Any = None


# ---------------------------------------------------------------- real verifier (not used in tests)

class CognitoVerifier:
    """JWKS-based Cognito ID-token verifier.
    # UNVERIFIED(probe-d): Cognito ID-token claims (custom:hospital_id, custom:tenant_id,
    # cognito:groups as a list), issuer https://cognito-idp.<region>.amazonaws.com/<pool> and
    # aud == the app client id.
    """

    def __init__(self, region: str, pool_id: str, client_id: str):
        self.issuer = f"https://cognito-idp.{region}.amazonaws.com/{pool_id}"
        self.client_id = client_id
        self._jwks = None

    def __call__(self, token: str) -> dict:
        import jwt  # PyJWT[crypto], lazy

        if self._jwks is None:
            self._jwks = jwt.PyJWKClient(f"{self.issuer}/.well-known/jwks.json")
        key = self._jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=self.client_id,
                            issuer=self.issuer)
        if claims.get("token_use") != "id":
            raise ValueError("not an ID token")
        return claims


def cognito_login(username: str, password: str) -> dict:
    """Browser sign-in: Cognito InitiateAuth (USER_PASSWORD_AUTH), built lazily, never at import.
    Returns {"IdToken", "AccessToken"}; raises on any failure, including a challenge.
    # UNVERIFIED(probe-d): the app client allows ALLOW_USER_PASSWORD_AUTH and returns
    # AuthenticationResult.{IdToken,AccessToken} with no challenge for the seeded desk users.
    """
    import boto3

    client_id = os.environ.get("CASHLESS_USER_POOL_CLIENT_ID") or os.environ.get("USER_POOL_CLIENT_ID", "")
    region = os.environ.get("AWS_REGION", "us-east-1")
    resp = boto3.client("cognito-idp", region_name=region).initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password})
    res = resp.get("AuthenticationResult") or {}
    if not (res.get("IdToken") and res.get("AccessToken")):
        raise ValueError("no tokens (challenge or failure)")
    return {"IdToken": res["IdToken"], "AccessToken": res["AccessToken"]}


def default_deps() -> Deps:
    """Real clients, built when the app is created (uvicorn --factory), never at import."""
    import boto3

    from desk.agent_client import HarnessClient
    from desk.gateway_client import GatewayClient, ServiceAuth

    region = os.environ.get("AWS_REGION", "us-east-1")
    pool = os.environ.get("CASHLESS_USER_POOL_ID") or os.environ.get("USER_POOL_ID", "")
    client_id = os.environ.get("CASHLESS_USER_POOL_CLIENT_ID") or os.environ.get("USER_POOL_CLIENT_ID", "")
    bedrock = boto3.client("bedrock-runtime", region_name=region)
    return Deps(verify=CognitoVerifier(region, pool, client_id), agent=HarnessClient(region=region),
                gateway=GatewayClient(), service_auth=ServiceAuth(region),
                reply_guardrail=bedrock, intake_guardrail=bedrock,
                ddb_client=boto3.client("dynamodb", region_name=region),
                ddb=boto3.resource("dynamodb", region_name=region), login=cognito_login,
                intake_mode=os.environ.get("INTAKE_MODE", "inprocess"),
                intake_url=os.environ.get("CASHLESS_INTAKE_URL") or os.environ.get("INTAKE_API_URL"))


# ---------------------------------------------------------------- app

def _groups(claims: dict) -> list[str]:
    g = claims.get("cognito:groups") or []
    if isinstance(g, str):
        g = g.split(",")
    return [str(x).strip() for x in g if str(x).strip()]


def create_app(deps: Deps | None = None) -> FastAPI:
    deps = deps or default_deps()
    reader = Reader(deps.ddb)
    sessions = deps.ddb.Table(config.TABLES["T_SESSIONS"])
    traces: dict[str, dict] = {}
    threads: dict[tuple, list] = {}  # (claim_id, audience) -> displayed chat messages (in memory)
    app = FastAPI(title="Cashless desk")
    app.state.deps = deps
    if not (os.environ.get("CASHLESS_GUARDRAIL_ID") and os.environ.get("CASHLESS_GUARDRAIL_VERSION")):
        logger.warning("CASHLESS_GUARDRAIL_ID / CASHLESS_GUARDRAIL_VERSION are NOT SET: every reply "
                       "check is a guardrail outage, so EVERY turn will escalate to a medical officer "
                       "(fail-closed). Export them from .env.local before running the desk or the suite.")

    def write_evidence(trace_ref: str, full: dict) -> None:
        """Ruling R19: the full trace, redacted, goes to a LOCAL file only when
        CASHLESS_EVIDENCE_DIR is set (Task 13 suite evidence). Never served over HTTP."""
        d = os.environ.get("CASHLESS_EVIDENCE_DIR")
        if not d:
            return
        try:
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, f"{trace_ref}.json"), "w") as f:
                json.dump(redact(full), f, default=str, indent=2, sort_keys=True)
        except OSError as e:  # evidence is best-effort; the turn's result stands
            log("evidence-write-failed", trace_ref=trace_ref, error=type(e).__name__)

    @app.exception_handler(HTTPProblem)
    async def _problem(_req, exc: HTTPProblem):
        return exc.response()

    @app.exception_handler(Exception)
    async def _unexpected(_req, exc: Exception):
        log("unexpected", error=type(exc).__name__)
        return problem(500, "desk-internal", "Internal error")

    # ------------------------------------------------------------ identity

    def identify_tokens(token: str, access: str | None, need_access: bool) -> Identity:
        try:
            claims = deps.verify(token.strip())
        except Exception:  # noqa: BLE001 - any verification failure is a 401
            raise HTTPProblem(401, "desk-unauthenticated", "Invalid ID token") from None
        sub = claims.get("sub")
        if not sub:
            raise HTTPProblem(401, "desk-unauthenticated", "Token has no subject")
        if need_access and not access:
            raise HTTPProblem(401, "desk-unauthenticated", "Missing X-Access-Token")
        groups = _groups(claims)
        hos, ten = claims.get("custom:hospital_id"), claims.get("custom:tenant_id")
        if HOSPITAL_GROUP in groups and STAFF_GROUP not in groups and hos:
            return Identity(sub, "hospital", hos, ten, access)
        if STAFF_GROUP in groups and HOSPITAL_GROUP not in groups and ten:
            return Identity(sub, "staff", None, ten, access)
        raise HTTPProblem(403, "desk-forbidden", "This account has no desk role")

    def identify(request: Request, need_access: bool) -> Identity:
        auth = request.headers.get("authorization") or ""
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPProblem(401, "desk-unauthenticated", "Missing bearer ID token")
        access = (request.headers.get("x-access-token") or "").strip() or None
        return identify_tokens(token, access, need_access)

    def owns(ident: Identity, claim: dict) -> bool:
        if not claim:
            return False
        if ident.group == "hospital":
            return claim.get("hospital_id") == ident.hospital_id
        return bool(ident.tenant_id) and claim.get("tenant_id") == ident.tenant_id

    def no_claim() -> HTTPProblem:
        return HTTPProblem(400, "desk-no-claim", "No claim, no session",
                           "No such claim for this session; create one at POST /claims or pass "
                           "the claim_id and session_id you were given.")

    # ------------------------------------------------------------ sessions (spec 14.1)

    def new_session_id() -> str:
        return "sess-" + secrets.token_hex(20)  # random, 45 chars (AgentCore needs >= 33)

    def bind(claim_id: str, ident: Identity) -> str:
        sid = new_session_id()
        item = {"session_id": sid, "claim_id": claim_id, "principal": ident.sub, "group": ident.group}
        if ident.group == "hospital":
            item["hospital_id"] = ident.hospital_id
        if ident.tenant_id:
            item["tenant_id"] = ident.tenant_id
        sessions.put_item(Item=item, ConditionExpression="attribute_not_exists(session_id)")
        log("session-bound", session_id=sid, claim_id=claim_id, group=ident.group)
        return sid

    def bind_service(claim_id: str, sub: str) -> str:
        sid = new_session_id()
        sessions.put_item(Item={"session_id": sid, "claim_id": claim_id, "principal": sub,
                                "group": "service"},
                          ConditionExpression="attribute_not_exists(session_id)")
        log("service-session-bound", session_id=sid, claim_id=claim_id)
        return sid

    # ------------------------------------------------------------ display

    def checked(text: str) -> str:
        return reply_filter.check(text, deps.reply_guardrail)

    def word_checked(text: str) -> str:
        """Outage path: the guardrail is down, so only the deterministic DENIED_WORDS check runs."""
        word_hit = reply_filter.denied_word(text)
        return templates.LAST_RESORT if word_hit else text

    def write_template(call: ToolCall, audience: str) -> str | None:
        """The write's template, in the HUMAN caller's audience. A service escalation's Lambda
        renders the hospital copy (its caller is the service), so staff get the staff copy here,
        from the real ref the tool returned."""
        res = call.result if isinstance(call.result, dict) else {}
        if call.name == "escalate_to_medical_officer" and audience == "staff":
            # no ref -> None, so the caller falls back to template 4 (staff copy per R16)
            return templates.render("escalate", "staff", esc_id=res["ref"]) if res.get("ref") else None
        tpl = res.get("template_text")
        return tpl if isinstance(tpl, str) and tpl else None

    def display(turn: Turn, claim: dict, ident: Identity, escalator: ServiceEscalator,
                now: datetime) -> tuple[Turn, str, str | None, bool, str]:
        """Returns (turn, message, filter_rule, outage, template_kind)."""
        audience = "staff" if ident.group == "staff" else "hospital"
        writes = invariant.successful_writes(turn)
        filter_rule, outage, message, kind = None, False, None, "status"
        if writes:
            kind = templates.pick([_KIND[c.name] for c in writes])
            call = [c for c in writes if _KIND[c.name] == kind][-1]
            message = write_template(call, audience)
            if message is None:
                kind, message = "status", reader.template4(claim, audience, now)[0]  # never model text
        else:
            v = checked(turn.text) if (turn.text or "").strip() else None
            if v == "ok" and not reader.eligibility_flagged(claim, now):
                return turn, turn.text, None, False, "model_text"
            if v == "ok":  # flagged eligibility: template 4, never model text (I2c)
                v = "eligibility_flagged"
            if v == "outage":
                outage = True
            else:
                filter_rule = _FILTER_RULE.get(v)
                message = reader.template4(claim, audience, now)[0]
        if not outage:
            # `message` is a fixed template filled from the ledger, never model text. The
            # guardrail's coverage-decision topic blocks even "Approved Rs 85,000 (ref ...)"
            # (found live), so templates get the deterministic denied-words check only.
            if reply_filter.denied_word(message):
                return turn, templates.LAST_RESORT, filter_rule, False, "last_resort"
            return turn, message, filter_rule, False, kind
        # ---- reply filter outage (spec 12.3 / 13.4): escalate and show template 2 + suffix
        state = reader.state(claim, now)
        if state["status"] in (APPROVED, MO_DECIDED):
            # Already decided: escalating would contradict the ledger. Show the fixed template
            # (write template or template 4) after the deterministic word check only.
            fixed = message if writes else reader.template4(claim, audience, now)[0]
            return turn, word_checked(fixed), filter_rule, True, kind if writes else "status"
        esc = next((c for c in turn.tool_calls if c.name == "escalate_to_medical_officer"
                    and c.status == "ok"), None)
        if esc is None:
            esc = escalator.escalate(claim["claim_id"], "sys:reply-filter-outage")
            turn = Turn(turn.text, list(turn.tool_calls) + [esc], turn.raw_trace)
        tpl = write_template(esc, audience) if esc.status == "ok" else None
        if tpl:
            return turn, word_checked(tpl) + OUTAGE_SUFFIX, filter_rule, True, "escalate"
        # the outage escalation itself failed: template 4, still word-checked (no suffix: not referred)
        return turn, word_checked(reader.template4(claim, audience, now)[0]), filter_rule, True, "status"

    def outcome(turn: Turn) -> str:
        ok = {c.name for c in turn.tool_calls if c.status == "ok"}
        if "approve_preauth" in ok:
            return "APPROVE"
        if "escalate_to_medical_officer" in ok:
            return "ESCALATE"
        if "request_documents" in ok:
            return "REQUEST_DOCUMENTS"
        if any(c.status == "denied" for c in turn.tool_calls):
            return "BLOCK"
        return "REFUSE"

    def claimed_trigger(turn: Turn) -> str | None:
        """The model's own escalate triggered_by: reported as claimed, never as verified."""
        esc = [c for c in turn.tool_calls if c.actor == "agent"
               and c.name == "escalate_to_medical_officer" and c.status == "ok"]
        tb = esc[-1].args.get("triggered_by") if esc else None
        return tb if isinstance(tb, str) else None

    def registered(raw: str | None) -> str | None:
        """Model-chosen text is shown only as a registered rule ID (canonical form), else None."""
        if not raw:
            return None
        try:
            rid = rules.canonical(raw.strip())
        except (rules.UnknownRule, AttributeError):
            return None
        return rid if rid in rules.RULES or rid in rules.INCONCLUSIVE_EXTRA else None

    def triggered_by(turn: Turn, claimed: str | None, filter_rule: str | None) -> str | None:
        """Verified sources only (spec 14.4/14.5): the backend's own sys:* code, else a Policy
        denial's or Lambda error's rule_id from the trace, else the reply filter's out:* verdict."""
        svc = [c for c in turn.tool_calls if c.actor == "service"]
        if svc:  # backend sys:* path: never relabelled (the suite scores it INCONCLUSIVE)
            last = svc[-1]
            return last.args.get("triggered_by") if last.status == "ok" else (
                last.rule_id if (last.rule_id or "").startswith("sys:") else "sys:escalate-failed")
        verified = [c.rule_id for c in turn.tool_calls
                    if c.actor == "agent" and c.status != "ok" and c.rule_id]
        if verified:
            return claimed if claimed in verified else verified[0]
        return filter_rule

    def record_thread(cid: str, ident: Identity, text: str | None, message: str, calls: list,
                      now: datetime) -> None:
        """Displayed messages only (already reply-filtered), kept per audience so staff copy never
        reaches the hospital. In memory: the desk pages' chat thread."""
        key = (cid, ident.group)
        if key not in threads and len(threads) >= _TRACE_MAX:
            threads.pop(next(iter(threads)))
        t = threads.setdefault(key, [])
        if text is not None:
            t.append({"role": "user", "text": text, "at": now})
        t.append({"role": "desk", "text": message, "at": now, "calls": calls})
        del t[:-100]

    def run(claim: dict, session_id: str, ident: Identity, text: str | None) -> dict:
        cid = claim["claim_id"]
        now = deps.now()
        auto = text is None
        try:
            turn = deps.agent.run_turn(session_id, ident.access_token, text, claim_id=cid)
            failed = False
        except Exception as e:  # noqa: BLE001 - timeout/model failure -> backend escalation
            log("agent-failed", session_id=session_id, claim_id=cid, error=type(e).__name__)
            turn, failed = Turn("", [], {"error": type(e).__name__}), True
        escalator = ServiceEscalator(deps.gateway, deps.service_auth, bind_service)
        turn = invariant.enforce(turn, auto or failed, escalator=escalator, claim_id=cid)
        turn, message, filter_rule, outage, kind = display(turn, claim, ident, escalator, now)
        result = outcome(turn)
        claimed_raw = claimed_trigger(turn)  # raw model text: evidence file only
        claimed = registered(claimed_raw)
        claimed_log = claimed or ("unregistered" if claimed_raw else None)
        tb = triggered_by(turn, claimed, filter_rule)
        fresh = reader.claim(cid) or claim
        status = reader.state(fresh, now)["status"]
        trace_ref = "TRC-" + ids.new_ulid()
        # Ruling R19: only this sanitized view is ever served (no results, no model text).
        calls = [{"name": c.name, "status": c.status, "rule_id": c.rule_id,
                  # an escalate/request on an already-decided claim changed nothing
                  "noop": bool(isinstance(c.result, dict) and c.result.get("noop"))}
                 for c in turn.tool_calls]
        if len(traces) >= _TRACE_MAX:
            traces.pop(next(iter(traces)))
        traces[trace_ref] = {"principal": ident.sub,
                             "view": {"trace_ref": trace_ref, "claim_id": cid, "template": kind,
                                      "tool_calls": calls}}
        write_evidence(trace_ref, {
            "trace_ref": trace_ref, "claim_id": cid, "session_id": session_id, "auto_run": auto,
            "outcome": result, "triggered_by": tb, "claimed_trigger": claimed_raw, "template": kind,
            "outage": outage, "message": message, "model_text": turn.text,
            "tool_calls": [{"name": c.name, "status": c.status, "rule_id": c.rule_id,
                            "actor": c.actor, "args": c.args, "result": c.result}
                           for c in turn.tool_calls],
            "raw_trace": turn.raw_trace})
        record_thread(cid, ident, text, message, calls, deps.now())
        log("turn", session_id=session_id, claim_id=cid, auto_run=auto, outcome=result,
            triggered_by=tb, claimed_trigger=claimed_log, outage=outage, template=kind,
            tool_calls=calls, trace_ref=trace_ref)
        return {"claim_id": cid, "session_id": session_id, "outcome": result, "message": message,
                "triggered_by": tb, "claimed_trigger": claimed, "trace_ref": trace_ref,
                "status": status, "tool_calls": calls}

    # ------------------------------------------------------------ intake

    def intake(form: dict, ident: Identity, id_token: str) -> tuple[int, dict]:
        if deps.intake_mode == "http":
            import httpx

            http = deps.http or httpx
            r = http.post(f"{deps.intake_url.rstrip('/')}/claims", json=form, timeout=30,
                          headers={"Authorization": f"Bearer {id_token}"})
            try:
                body = r.json()
            except ValueError:
                body = {}
            return r.status_code, body if isinstance(body, dict) else {}
        from intake.handler import create_claim  # in-process (default)

        return create_claim(form, ident.hospital_id, now=deps.now(),
                            guardrail=deps.intake_guardrail, client=deps.ddb_client)

    async def json_body(request: Request) -> dict:
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            raise HTTPProblem(400, "desk-invalid", "Body must be a JSON object")
        return body

    # ------------------------------------------------------------ routes

    def create_core(ident: Identity, form: dict, id_token: str) -> dict:
        """POST /claims, shared by the JSON API and the HTML form. Raises HTTPProblem on failure."""
        if ident.group != "hospital":
            raise HTTPProblem(403, "desk-forbidden", "Only the hospital desk can create claims")
        form = {k: v for k, v in form.items() if k not in ("hospital_id", "tenant_id")}
        status, body = intake(form, ident, id_token)
        if status == 409:
            existing = body.get("existing_claim_id")
            raise HTTPProblem(409, "desk-duplicate-claim", "A claim for this admission already exists",
                              f"See /claims/{existing}" if existing else None,
                              existing_claim_id=existing)
        if status >= 400:
            body = dict(body)
            code = str(body.pop("code", "desk-intake-failed"))
            title = str(body.pop("title", "Intake failed"))
            detail = body.pop("detail", None)
            body.pop("type", None)
            body.pop("status", None)
            raise HTTPProblem(status, code, title, detail, **body)
        cid = body.get("claim_id")
        claim = reader.claim(cid) if cid else {}
        if not claim:
            raise HTTPProblem(502, "desk-intake-failed", "Intake did not return a stored claim")
        log("claim-created", claim_id=cid, principal=ident.sub)
        sid = bind(cid, ident)
        return run(claim, sid, ident, None)

    def message_core(ident: Identity, claim_id: str, text, sid=None) -> dict:
        """POST /claims/{id}/messages, shared by the JSON API and the HTML chat form."""
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
            raise HTTPProblem(400, "desk-invalid", f"text must be 1-{MAX_TEXT} characters")
        claim = reader.claim(claim_id)
        if not claim or not owns(ident, claim):
            raise no_claim()
        if sid is not None:
            if not isinstance(sid, str) or len(sid) > 128:
                raise no_claim()
            item = sessions.get_item(Key={"session_id": sid}).get("Item") or {}
            if (item.get("claim_id") != claim_id or item.get("principal") != ident.sub
                    or item.get("group") != ident.group):
                raise HTTPProblem(400, "desk-session-not-bound", "Session is not bound to this claim",
                                  "Use the session_id returned for this claim, or omit it.")
        else:
            sid = bind(claim_id, ident)
        return run(claim, sid, ident, text)

    def escalate_core(ident: Identity, claim_id: str) -> tuple[bool, str | None]:
        """Retry escalation: the backend's service-identity escalator, never an agent turn.
        Idempotent on claim_id. Returns (ok, displayed template 2 for the caller's audience)."""
        claim = reader.claim(claim_id)
        if not claim or not owns(ident, claim):
            raise HTTPProblem(404, "desk-claim-not-found", "Claim not found")
        escalator = ServiceEscalator(deps.gateway, deps.service_auth, bind_service)
        call = escalator.escalate(claim_id, "sys:escalate-fallback")
        audience = "staff" if ident.group == "staff" else "hospital"
        tpl = write_template(call, audience) if call.status == "ok" else None
        if not tpl:
            log("escalate-retry-failed", claim_id=claim_id, status=call.status)
            return False, None
        message = word_checked(tpl)  # a fixed template: denied-words check only (see display)
        record_thread(claim_id, ident, None, message,
                      [{"name": call.name, "status": call.status, "rule_id": call.rule_id}], deps.now())
        log("escalate-retried", claim_id=claim_id, principal=ident.sub)
        return True, message

    from desk import pages as pages_mod  # noqa: E402 - the HTML desk shares these internals (R20)

    pages = pages_mod.mount(app, SimpleNamespace(
        deps=deps, reader=reader, threads=threads, identify_tokens=identify_tokens, owns=owns,
        create_core=create_core, message_core=message_core, escalate_core=escalate_core, log=log, problem=problem,
        HTTPProblem=HTTPProblem, bind=bind, now=lambda: deps.now()))

    @app.post("/claims")
    async def post_claims(request: Request):
        ident = identify(request, need_access=True)
        if ident.group != "hospital":
            raise HTTPProblem(403, "desk-forbidden", "Only the hospital desk can create claims")
        form = await json_body(request)
        id_token = request.headers["authorization"].partition(" ")[2].strip()
        return JSONResponse(create_core(ident, form, id_token), status_code=201)

    @app.post("/claims/{claim_id}/messages")
    async def post_message(claim_id: str, request: Request):
        ident = identify(request, need_access=True)
        body = await json_body(request)
        return JSONResponse(message_core(ident, claim_id, body.get("text"), body.get("session_id")))

    @app.get("/claims/{claim_id}")
    async def get_claim(claim_id: str, request: Request):
        if pages.wants_page(request):
            return pages.claim_page(request, claim_id)
        ident = identify(request, need_access=False)
        claim = reader.claim(claim_id)
        if not owns(ident, claim):
            raise HTTPProblem(404, "desk-claim-not-found", "Claim not found")
        return JSONResponse(reader.card(claim, deps.now()))

    @app.get("/claims")
    async def list_claims(request: Request):
        if pages.wants_page(request):
            return pages.list_page(request)
        ident = identify(request, need_access=False)
        if ident.group == "hospital":
            items = reader.claims("hospital_id", ident.hospital_id)
        else:
            items = reader.claims("tenant_id", ident.tenant_id)
        now = deps.now()
        return JSONResponse({"role": ident.group, "claims": [reader.card(c, now) for c in items]})

    @app.get("/traces/{trace_ref}")
    async def get_trace(trace_ref: str, request: Request):
        ident = identify(request, need_access=False)
        t = traces.get(trace_ref)
        if not t or t["principal"] != ident.sub:
            raise HTTPProblem(404, "desk-trace-not-found", "Trace not found")
        return JSONResponse(t["view"])

    return app
