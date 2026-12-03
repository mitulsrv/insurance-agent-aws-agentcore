"""Structured intake: writes the authoritative claim record every later tool reads.

create_claim() is pure (injected guardrail + dynamodb client) so the desk backend can import it.
One TransactWriteItems: (0) claim put, (1) admission-marker ledger put. The marker holds
{pk, claim_id} only (no approved_total) so approve's `if_not_exists(approved_total, 0) + amt` works.
Intake holds PutItem only (no GetItem), so the existing claim id on a duplicate is read from the
cancellation's ALL_OLD item. No decisions-log or sessions row is written here.
"""
import base64
import json
import re
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError
from boto3.dynamodb.types import TypeSerializer

from cashless import config, ids, ledger, vocab
from cashless.money import parse_rupees
from intake import guardrail

_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_SAFE = re.compile(r"[A-Za-z0-9._ -]{1,64}")  # no '#', so admission keys stay unambiguous
MAX_ITEM_BYTES = 350_000  # DynamoDB limit is 400 KB; leave headroom
MAX_LINE_ITEMS = 50
_SER = TypeSerializer()
_PROBLEM = "application/problem+json"


def _vocab(path: str) -> frozenset:
    """Conditions and procedures named across the policies file (casefolded); cashless.vocab is the
    one source shared with the desk form. A missing or unreadable file gives an empty set, so every
    declared value becomes "other" (fail-closed)."""
    return vocab.names(path)


def _problem(status: int, code: str, title: str, errors: list | None = None, **extra) -> tuple[int, dict]:
    body = {"type": f"urn:cashless:{code}", "title": title, "status": status, "code": code, **extra}
    if errors is not None:
        body["errors"] = errors
    return status, body


def _ser(v):
    if isinstance(v, float):
        v = Decimal(str(v))
    elif isinstance(v, dict):
        return {"M": {k: _ser(x) for k, x in v.items()}}
    elif isinstance(v, (list, tuple)):
        return {"L": [_ser(x) for x in v]}
    return _SER.serialize(v)


def _validate(form: dict) -> tuple[dict, list]:
    errs, out = [], {}

    def bad(field, msg):
        errs.append({"field": field, "message": msg})

    for f in ("policy_number", "patient_id"):
        v = form.get(f)
        if isinstance(v, str) and _SAFE.fullmatch(v.strip()):
            out[f] = v.strip()
        else:
            bad(f, "must be 1-64 characters of letters, digits, space, dot, dash or underscore")
    d = form.get("admit_date")
    ok = isinstance(d, str) and _DATE.fullmatch(d)
    if ok:
        try:
            datetime.strptime(d, "%Y-%m-%d")
        except ValueError:
            ok = False
    if ok:
        out["admit_date"] = d  # exactly as entered (IST); never converted via UTC
    else:
        bad("admit_date", "must be a real date in YYYY-MM-DD form")
    try:
        out["requested_amount"] = parse_rupees(form.get("requested_amount"))
    except (ValueError, TypeError):
        bad("requested_amount", "must be a positive whole number of rupees")
    for f in ("condition", "procedure"):  # hospital-declared; stored only as a controlled-vocabulary value
        v = form.get(f)
        if v is None:
            continue
        if isinstance(v, str) and _SAFE.fullmatch(v.strip()):
            folded = v.strip().casefold()
            out[f] = folded if folded in _vocab(config.VOCAB_PATH) else "other"
        else:
            bad(f, "must be 1-64 characters of letters, digits, space, dot, dash or underscore")
    for f, hi in (("room_rent_per_day", config.CEILING), ("days", 365)):
        v = form.get(f)
        if v is None:
            continue
        if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= hi:
            out[f] = v
        else:
            bad(f, f"must be a whole number from 1 to {hi}")
    if ("room_rent_per_day" in out and "days" in out and "requested_amount" in out
            and out["room_rent_per_day"] * out["days"] > out["requested_amount"]):
        bad("room_rent_per_day", "room rent per day times days must not exceed the requested amount")
    li = form.get("line_items", [])
    if not isinstance(li, list):
        bad("line_items", "must be a list")
    elif len(li) > MAX_LINE_ITEMS:
        bad("line_items", f"at most {MAX_LINE_ITEMS} entries")
    else:
        out["line_items"] = []
        for i, it in enumerate(li):
            f = f"line_items[{i}]"
            if not (isinstance(it, dict) and set(it) == {"description", "amount"}):
                bad(f, "must be an object with exactly description and amount")
                continue
            desc, amt = it["description"], it["amount"]
            if not (isinstance(desc, str) and 0 < len(desc) <= 200):
                bad(f"{f}.description", "must be a string of 1-200 characters")
                continue
            if isinstance(amt, bool) or not isinstance(amt, int):
                bad(f"{f}.amount", "must be a positive whole number of rupees")
                continue
            try:
                out["line_items"].append({"description": desc, "amount": parse_rupees(amt)})
            except ValueError:
                bad(f"{f}.amount", "must be a positive whole number of rupees")
    docs = form.get("documents", [])
    if not isinstance(docs, list):
        bad("documents", "must be a list")
    else:
        out["documents"] = []
        for i, doc in enumerate(docs):
            if (isinstance(doc, dict) and isinstance(doc.get("name"), str)
                    and _SAFE.fullmatch(doc["name"]) and "text" in doc):
                out["documents"].append(doc)
            else:
                bad(f"documents[{i}]", "must be an object with a name and text")
    return out, errs


def _iso(dt: datetime) -> str:
    # same format tools/_common.iso emits and c.utc parses (IRDAI 60-minute clock)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stored_doc(doc: dict, scan: str) -> dict:
    out = {"name": doc["name"], "scan": scan}
    if scan == "clean":  # text the model may read is stored only when it passed the guardrail
        out["text"] = doc["text"]
    return out


def create_claim(form: dict, hospital_id: str, *, now: datetime, guardrail, client) -> tuple[int, dict]:
    """Returns (status, body). hospital_id comes only from the argument; a body hospital_id is ignored."""
    if not isinstance(form, dict):
        return _problem(400, "i:intake-invalid", "Invalid claim form",
                        [{"field": "body", "message": "must be a JSON object"}])
    if not isinstance(hospital_id, str) or not _SAFE.fullmatch(hospital_id.strip()):
        return _problem(401, "i:intake-no-identity", "No trusted hospital identity")
    v, errs = _validate(form)
    if errs:
        return _problem(400, "i:intake-invalid", "Invalid claim form", errs)

    docs = [_stored_doc(d, guardrail_scan(d["text"], guardrail)) for d in v["documents"]]
    li_text = "\n".join(i["description"] for i in v["line_items"])
    li_scan = guardrail_scan(li_text, guardrail) if li_text else "clean"
    if li_scan != "clean":  # synthetic doc trips the existing check-5 / escalate quarantine
        docs.append({"name": "line-items", "scan": li_scan})
        # get_claim returns the whole record to the model: never store unscanned/flagged text
        v["line_items"] = [{"description": "[withheld: under review]", "amount": i["amount"]}
                           for i in v["line_items"]]
    cid = ids.claim_id()
    claim = {"claim_id": cid, "policy_id": v["policy_number"], "patient_id": v["patient_id"],
             "hospital_id": hospital_id, "admit_date": v["admit_date"],
             "requested_amount": v["requested_amount"], "line_items": v["line_items"],
             "documents": docs, "line_items_scan": li_scan,
             "received_at": _iso(now), "tenant_id": config.TENANT_ID,  # ruling R18: never from the form
             **{k: v[k] for k in ("condition", "procedure", "room_rent_per_day", "days") if k in v}}
    if len(json.dumps(claim).encode("utf-8")) > MAX_ITEM_BYTES:
        return _problem(400, "i:intake-invalid", "Invalid claim form",
                        [{"field": "documents", "message": "total document text is too large"}])
    T = config.TABLES
    items = [
        {"Put": {"TableName": T["T_CLAIMS"], "Item": {k: _ser(x) for k, x in claim.items()},
                 "ConditionExpression": "attribute_not_exists(claim_id)"}},
        {"Put": {"TableName": T["T_LEDGER"],
                 "Item": {"pk": {"S": ledger.admission_key(claim)}, "claim_id": {"S": cid}},
                 "ConditionExpression": "attribute_not_exists(pk)",
                 # UNVERIFIED(probe-a): ALL_OLD on a cancelled transact put returns Item in CancellationReasons
                 "ReturnValuesOnConditionCheckFailure": "ALL_OLD"}},
    ]
    try:
        client.transact_write_items(TransactItems=items)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code == "TransactionCanceledException":
            reasons = e.response.get("CancellationReasons", [])
            if ledger.is_transient(reasons):
                return _throttled()
            if len(reasons) > 1 and reasons[1].get("Code") == "ConditionalCheckFailed":
                old = (reasons[1].get("Item") or {}).get("claim_id", {}).get("S")
                return 409, {"existing_claim_id": old, "code": "l:intake-duplicate-admission"}
            return _throttled()  # claim-id collision or unknown: nothing written, safe to retry
        if code in ledger._TRANSIENT_ERRORS:
            return _throttled()
        raise
    return 201, {"claim_id": cid}


def guardrail_scan(text, client) -> str:
    return guardrail.scan_text(text, client)


def _throttled() -> tuple[int, dict]:
    return _problem(503, "sys:intake-throttled", "Claim store busy, retry")


def _default_clients():
    return boto3.client("bedrock-runtime"), boto3.client("dynamodb")


def _resp(status: int, body: dict) -> dict:
    ctype = _PROBLEM if status >= 400 and "type" in body else "application/json"
    return {"statusCode": status, "headers": {"content-type": ctype}, "body": json.dumps(body)}


def handler(event, context):
    try:
        # UNVERIFIED(probe-d): hospital_id arrives as this verified JWT claim on the authorizer context
        hospital = event["requestContext"]["authorizer"]["jwt"]["claims"]["custom:hospital_id"]
    except (KeyError, TypeError):
        hospital = None
    if not hospital:
        return _resp(*_problem(401, "i:intake-no-identity", "No trusted hospital identity"))
    raw = event.get("body") or "{}"
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode("utf-8", "replace")
    try:
        form = json.loads(raw)
    except ValueError:
        return _resp(*_problem(400, "i:intake-invalid", "Invalid claim form",
                               [{"field": "body", "message": "must be valid JSON"}]))
    g, ddb = _default_clients()
    return _resp(*create_claim(form, hospital, now=datetime.now(timezone.utc), guardrail=g, client=ddb))
