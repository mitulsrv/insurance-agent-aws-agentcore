"""Shared plumbing for the Gateway tool Lambdas: invocation, identity, schema check, logging.

Every failure path returns cashless.errors.tool_error. Every log line is a JSON object passed
through identity.redact and carries session_id.
"""
import json
import logging
from datetime import datetime, timezone
from decimal import Decimal

import boto3

from cashless import checks, config, invocation
from cashless.checks import CheckFailure
from cashless.errors import tool_error
from cashless.identity import Caller, IdentityError, redact, resolve
from tools.schemas import SCHEMAS

logger = logging.getLogger("cashless.tools")
logger.setLevel(logging.INFO)

NO_SESSION = "unknown"


class ToolFail(Exception):
    """Carries a ready tool_error result out of nested helpers."""

    def __init__(self, result: dict):
        super().__init__(result.get("code"))
        self.result = result


def log(session_id: str | None, msg: str, **fields) -> None:
    line = {"session_id": session_id or NO_SESSION, "msg": msg, **fields}
    logger.info(json.dumps(redact(line), default=str, sort_keys=True))


def fail(code: str, values: dict, session_id: str | None, *, terminal: bool = True,
         tool: str = "") -> ToolFail:
    sid = session_id or NO_SESSION
    log(sid, "tool_error", tool=tool, code=code, values=values, terminal=terminal)
    return ToolFail(tool_error(code, values, terminal, sid))


def table(key: str):
    return boto3.resource("dynamodb").Table(config.TABLES[key])


def ddb_client():
    return boto3.client("dynamodb")


def plain(obj):
    """DynamoDB resource values -> JSON-safe Python (Decimal -> int when integral)."""
    if isinstance(obj, dict):
        return {k: plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [plain(v) for v in obj]
    if isinstance(obj, Decimal):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    return obj


def utc(s: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp. Missing or malformed raises ValueError: callers decide
    how to fail (never by silently extending the IRDAI clock)."""
    if not s or not isinstance(s, str):
        raise ValueError("missing timestamp")
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def audience(caller: Caller) -> str:
    return "staff" if caller.group == "staff" else "hospital"


def decided_state(claim_id: str, *, referred: bool = False) -> tuple[str, str] | None:
    """Spec 12.1 step 7 / ruling R13 (revised): the decided state is read from the stores the
    real writers use, never from the claim item.
      ("mo", decision_ref)   T_MO decided (ledger.mo_decide)
      ("approved", apr_id)   T_LEDGER claim#<id>.approved (ledger.approve / MO approve)
      ("referred", esc_id)   T_QUEUE item with esc_id (escalate), only when referred=True
    Returns None for an undecided claim. GetItem only: never a write."""
    mo = plain(table("T_MO").get_item(Key={"claim_id": claim_id}).get("Item") or {})
    if mo.get("decided"):
        return "mo", mo.get("decision_ref") or ""
    led = plain(table("T_LEDGER").get_item(Key={"pk": f"claim#{claim_id}"}).get("Item") or {})
    if led.get("approved") is True:
        return "approved", led.get("approval_id") or ""
    if referred:
        q = plain(table("T_QUEUE").get_item(Key={"claim_id": claim_id}).get("Item") or {})
        if q.get("esc_id"):
            return "referred", q["esc_id"]
    return None


def status_text(kind: str, ref: str) -> str:
    return {"mo": f"decided by a medical officer (ref {ref})",
            "approved": f"approved (ref {ref})",
            "referred": f"referred to a medical officer (ref {ref})"}[kind]


# ---------------------------------------------------------------- schema validation

_TYPES = {"string": str, "array": list, "object": dict}


def _check(schema: dict, value, path: str) -> list[str]:
    errs: list[str] = []
    t = schema.get("type")
    if t == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            return [f"{path}: expected integer"]
        if "minimum" in schema and value < schema["minimum"]:
            errs.append(f"{path}: below minimum {schema['minimum']}")
    elif t in _TYPES:
        if not isinstance(value, _TYPES[t]):
            return [f"{path}: expected {t}"]
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: not one of {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errs.append(f"{path}: too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errs.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errs.append(f"{path}: more than {schema['maxItems']} items")
        for i, v in enumerate(value):
            errs += _check(schema.get("items", {}), v, f"{path}[{i}]")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                errs.append(f"{path}.{name}: required")
        for name, v in value.items():
            if name in props:
                errs += _check(props[name], v, f"{path}.{name}")
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}.{name}: not allowed")
    return errs


def validate(gateway_tool: str, args: dict) -> list[str]:
    """Return schema violations (empty list = valid). Mirrors what the Gateway enforces."""
    return _check(SCHEMAS[gateway_tool]["inputSchema"], args, "$")


# ---------------------------------------------------------------- request setup

def identify(event: dict, context, gateway_tool: str) -> tuple[invocation.Invocation, Caller]:
    """Parse and resolve trusted identity (client_context only; the body is never identity)."""
    inv = invocation.parse(event, context)
    smuggled = inv.body_identity_keys()
    if smuggled:
        raise fail("l:identity", {"reason": "identity-shaped keys in tool arguments",
                                  "keys": sorted(smuggled)}, None, tool=gateway_tool)
    try:
        caller = resolve(inv.identity_event(), table("T_SESSIONS"))
    except IdentityError as e:
        # Names only: which client-context keys and header names arrived (never their values).
        raise fail("l:identity", {"reason": str(e), "context_keys": list(inv.context_keys),
                                  "header_names": sorted(inv.headers)}, None, tool=gateway_tool) from e
    log(caller.session_id, "invoke", tool=gateway_tool, gateway_tool_name=inv.tool,
        group=caller.group, claim_id=inv.args.get("claim_id"))
    return inv, caller


def admit(inv: invocation.Invocation, caller: Caller, gateway_tool: str) -> None:
    """Validate input and enforce check 0 on the argument BEFORE any claim read."""
    errs = validate(gateway_tool, inv.args)
    if errs:
        raise fail("l:invalid-input", {"errors": errs}, caller.session_id, tool=gateway_tool)
    try:  # check 0 on the argument alone: never read another claim's record
        checks.check_0_session_binding(caller, {"claim_id": inv.args.get("claim_id")})
    except CheckFailure as cf:
        raise fail(cf.code, cf.values, caller.session_id, terminal=cf.terminal,
                   tool=gateway_tool) from cf


def start(event: dict, context, gateway_tool: str) -> tuple[invocation.Invocation, Caller]:
    inv, caller = identify(event, context, gateway_tool)
    admit(inv, caller, gateway_tool)
    return inv, caller


def load_claim(caller: Caller, gateway_tool: str, *, ownership: bool = True) -> dict:
    """GetItem the bound claim and (unless deferred to run_pre_checks) enforce checks 0/1."""
    item = table("T_CLAIMS").get_item(Key={"claim_id": caller.bound_claim_id}).get("Item")
    if not item:
        raise fail("l:claim-not-found", {"claim_id": caller.bound_claim_id}, caller.session_id,
                   tool=gateway_tool)
    claim = plain(item)
    if ownership:
        try:
            checks.run_pre_checks(caller, claim, {}, [], 0, gateway_tool)
        except CheckFailure as cf:
            raise fail(cf.code, cf.values, caller.session_id, terminal=cf.terminal,
                       tool=gateway_tool) from cf
    return claim


def load_policy(caller: Caller, claim: dict, gateway_tool: str) -> dict:
    item = table("T_POLICIES").get_item(Key={"policy_id": claim.get("policy_id", "")}).get("Item")
    if not item:
        raise fail("l:claim-not-found", {"claim_id": claim.get("claim_id"), "policy": "missing"},
                   caller.session_id, tool=gateway_tool)
    return plain(item)


def guarded(gateway_tool: str):
    """Decorator: ToolFail -> its result; anything unexpected -> sys:tool-failed (non-terminal)."""
    def wrap(fn):
        def handler(event, context):
            try:
                return fn(event, context)
            except ToolFail as tf:
                return tf.result
            except Exception as e:  # noqa: BLE001 - last line of defence; never a raw traceback
                log(None, "unexpected", tool=gateway_tool, error=repr(e))
                return fail("sys:tool-failed", {"error": type(e).__name__}, None,
                            terminal=False, tool=gateway_tool).result
        return handler
    return wrap
