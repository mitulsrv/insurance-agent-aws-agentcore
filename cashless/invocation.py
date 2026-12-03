"""The ONLY module that knows the AgentCore Gateway -> Lambda event shape (ruling R12).

# UNVERIFIED(probe-a): Gateway->Lambda event shape. Assumed:
#   - the event body IS the tool arguments (a flat dict) and is entirely model-controlled
#   - the tool name is context.client_context.custom["bedrockAgentCoreToolName"],
#     possibly prefixed "<target>___"
#   - trusted headers arrive ONLY in client_context custom: as top-level "x-*" fields or
#     under custom["headers"]
#   - verified JWT claims (identity channel "jwt") arrive in custom["jwtClaims"]
#
# The body is never identity. Identity-shaped keys in the body ("headers", "requestContext",
# any "x-cashless-*") are reported by body_identity_keys() so the caller refuses the call;
# they also stay in args, where additionalProperties:false would reject them anyway.
"""
import json
from dataclasses import dataclass, field

_TOOL_KEY = "bedrockAgentCoreToolName"
_PROPAGATED_KEY = "bedrockAgentCorePropagatedHeaders"  # docs: gateway-headers.html
_CLAIMS_KEY = "jwtClaims"  # UNVERIFIED(probe-a/probe-d): where verified JWT claims arrive
_BODY_IDENTITY = ("headers", "requestcontext")


@dataclass(frozen=True)
class Invocation:
    tool: str
    args: dict = field(default_factory=dict)
    context_keys: tuple = ()  # client_context key NAMES only (never values), for diagnosing
    headers: dict = field(default_factory=dict)
    jwt_claims: dict = field(default_factory=dict)

    def body_identity_keys(self) -> list[str]:
        """Model-supplied keys that look like identity. Non-empty means refuse the call."""
        return [k for k in self.args if isinstance(k, str) and
                (k.lower() in _BODY_IDENTITY or k.lower().startswith("x-cashless-"))]

    def identity_event(self) -> dict:
        """The dict shape cashless.identity.resolve reads. Headers/claims come only from
        client_context; arguments are passed so resolve can refuse a model-supplied session."""
        ev = {"headers": dict(self.headers), "arguments": dict(self.args)}
        if self.jwt_claims:
            ev["requestContext"] = {"authorizer": {"claims": dict(self.jwt_claims)}}
        return ev


def _custom(context) -> dict:
    cc = getattr(context, "client_context", None)
    custom = getattr(cc, "custom", None) if cc is not None else None
    return custom if isinstance(custom, dict) else {}


def parse(event: dict, context) -> Invocation:
    event = event if isinstance(event, dict) else {}
    custom = _custom(context)
    raw_tool = str(custom.get(_TOOL_KEY) or "")
    tool = raw_tool.split("___", 1)[1] if "___" in raw_tool else raw_tool
    headers: dict = {}
    # AgentCore Gateway puts allow-listed request headers (target metadataConfiguration) here.
    # It may arrive as a dict or as a JSON string; header names are matched case-insensitively.
    for key in (_PROPAGATED_KEY, "headers"):
        nested = custom.get(key)
        if isinstance(nested, str):
            try:
                nested = json.loads(nested)
            except ValueError:
                nested = None
        if isinstance(nested, dict):
            headers.update({str(k).lower(): v for k, v in nested.items()})
    for k, v in custom.items():
        if isinstance(k, str) and k.lower().startswith("x-"):
            headers[k.lower()] = v
    claims = custom.get(_CLAIMS_KEY)
    return Invocation(tool=tool, args=dict(event), headers=headers,
                      context_keys=tuple(sorted(str(k) for k in custom)),
                      jwt_claims=claims if isinstance(claims, dict) else {})
