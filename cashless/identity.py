"""Trusted identity resolution. session_id comes ONLY from the trusted channel,
never from tool arguments."""
import re
from dataclasses import dataclass
from typing import Any, Literal

from cashless import config

SESSION_HEADER = "x-cashless-session"
_JWT = re.compile(r"eyJ[\w-]*\.[\w-]+\.[\w-]*")
_STRIP_FRAGMENTS = ("token", "authorization", "cookie")


def _strip_key(k) -> bool:
    return isinstance(k, str) and any(f in k.lower() for f in _STRIP_FRAGMENTS)


class IdentityError(Exception):
    pass


@dataclass(frozen=True)
class Caller:
    session_id: str
    principal: str
    group: Literal["hospital", "staff", "service"]
    hospital_id: str | None
    bound_claim_id: str
    tenant_id: str | None = None


def _headers(event: dict) -> dict[str, Any]:
    # UNVERIFIED(probe-d): event shape for gateway→lambda headers
    raw = event.get("headers") or {}
    return {str(k).lower(): v for k, v in raw.items()}


def _claims(event: dict) -> dict:
    # UNVERIFIED(probe-d): event shape for gateway→lambda headers (verified JWT claims)
    ctx = event.get("requestContext") or {}
    return ((ctx.get("authorizer") or {}).get("claims")) or {}


def _model_supplied_session(event: dict) -> bool:
    for key in ("arguments", "input"):
        args = event.get(key)
        if isinstance(args, dict) and args.get("session_id"):
            return True
    return False


def resolve(event: dict, sessions_table, channel: str | None = None) -> Caller:
    channel = channel or config.IDENTITY_CHANNEL
    if channel not in ("backend-header", "jwt"):
        raise IdentityError(f"unknown identity channel {channel!r}")
    session_id = _headers(event).get(SESSION_HEADER)
    if not session_id or not isinstance(session_id, str):
        if _model_supplied_session(event):
            raise IdentityError("session_id supplied only in tool arguments; refused")
        raise IdentityError("missing trusted session header")
    claims: dict = {}
    if channel == "jwt":
        claims = _claims(event)
        if not claims:
            raise IdentityError("missing verified JWT claims")
    item = (sessions_table.get_item(Key={"session_id": session_id}) or {}).get("Item")
    if not item:
        raise IdentityError("unknown session")
    if item.get("session_id") != session_id:
        raise IdentityError("session binding mismatch")
    if channel == "jwt":
        sub = claims.get("sub")
        if not sub or sub != item.get("principal"):
            raise IdentityError("JWT subject missing or does not match session principal")
    group = item.get("group")
    if group not in ("hospital", "staff", "service"):
        raise IdentityError("session has no valid group")
    if group == "hospital" and not item.get("hospital_id"):
        raise IdentityError("hospital session has no hospital_id")
    if group == "staff" and not item.get("tenant_id"):
        raise IdentityError("staff session has no tenant_id")
    return Caller(
        session_id=session_id,
        principal=item.get("principal", ""),
        group=group,
        hospital_id=item.get("hospital_id"),
        bound_claim_id=item.get("claim_id", ""),
        tenant_id=item.get("tenant_id"),
    )


def redact(obj):
    """Recursively drop authorization/token keys and mask JWT-shaped strings."""
    if isinstance(obj, dict):
        return {k: redact(v) for k, v in obj.items()
                if not _strip_key(k)}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact(v) for v in obj)
    if isinstance(obj, str):
        return _JWT.sub("[redacted]", obj)
    return obj
