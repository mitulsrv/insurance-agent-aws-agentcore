"""Direct Gateway calls for the desk's SERVICE identity (spec 14.3/14.4, ruling R6).

The service identity is the `desk_service` Cognito user (Task 12). It may call ONLY
escalate_to_medical_officer: Lambda check 1 (group "service") enforces that, and ServiceEscalator below cannot name any other tool or a non-backend trigger.

Credentials come from env CASHLESS_SERVICE_USER / CASHLESS_SERVICE_PASSWORD and the app client
CASHLESS_USER_POOL_CLIENT_ID (or USER_POOL_CLIENT_ID), fetched lazily on first use, never at import.
Tokens are never logged.
"""
from __future__ import annotations

import base64
import json
import os
import time
from typing import Callable

from desk.agent_client import ToolCall, classify_result

ESCALATE = "escalate_to_medical_officer"
SESSION_HEADER = "x-cashless-session"
SERVICE_TRIGGERS = ("sys:no-decision", "sys:escalate-fallback", "sys:reply-filter-outage")


def gateway_tool_name(tool: str) -> str:
    """'<target>___<tool>', as agentcore.py names Gateway tools (target = tool without '_')."""
    return f"{tool.replace('_', '')}___{tool}"


def _sigv4_headers(url: str, body: bytes, headers: dict, region: str) -> dict:
    """Sign a Gateway request with the desk's own AWS credentials (the Gateway uses IAM auth)."""
    import boto3
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    req = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(boto3.Session().get_credentials().get_frozen_credentials(),
              "bedrock-agentcore", region).add_auth(req)
    return dict(req.headers)


class GatewayClient:
    """JSON-RPC tools/call against the Gateway MCP endpoint (env CASHLESS_GATEWAY_URL or GATEWAY_URL)."""

    def __init__(self, url: str | None = None, http=None, region: str | None = None):
        self.url = url or os.environ.get("CASHLESS_GATEWAY_URL") or os.environ.get("GATEWAY_URL")
        self._http = http
        self.region = region or os.environ.get("AWS_REGION", "us-east-1")

    def call_tool(self, tool: str, args: dict, *, token: str, session_id: str) -> ToolCall:
        import httpx

        http = self._http or httpx
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": gateway_tool_name(tool), "arguments": args}}
        # The desk sets x-cashless-session itself; the Gateway forwards it to the Lambda.
        # `token` (the desk_service user) only identifies the session's principal; the request is
        # signed with the desk's AWS credentials because the Gateway uses IAM auth.
        data = json.dumps(body).encode()
        try:
            headers = _sigv4_headers(self.url, data, {"Content-Type": "application/json",
                                                      SESSION_HEADER: session_id}, self.region)
            r = http.post(self.url, headers=headers, content=data, timeout=30)
        except Exception as e:  # noqa: BLE001 - transport failure is an error, never a denial
            return ToolCall(tool, dict(args), "error", rule_id="sys:escalate-failed"
                            if tool == ESCALATE else "sys:tool-failed",
                            result={"error": type(e).__name__})
        try:
            raw = r.json()
        except ValueError:
            raw = {"error": {"http_status": r.status_code}}
        # UNVERIFIED(probe-a): MCP result shape: {"result": {...isError, content, code...}} or a
        # JSON-RPC {"error": {...}} for a Policy refusal.
        if isinstance(raw, dict) and "error" in raw:
            status, rule = classify_result({"error": raw["error"]})
            return ToolCall(tool, dict(args), status, rule_id=rule, result=raw)
        result = (raw or {}).get("result") if isinstance(raw, dict) else None
        result = _unwrap(result)
        status, rule = classify_result(result)
        if r.status_code >= 400 and status == "ok":
            status = "error"
        return ToolCall(tool, dict(args), status, rule_id=rule, result=result)


def _unwrap(result):
    """MCP content [{type:text, text:'{json}'}] -> the tool's dict when it is not already flat."""
    if not isinstance(result, dict):
        return result
    if "ref" in result or "code" in result:
        return result
    for part in result.get("content") or []:
        if isinstance(part, dict) and part.get("type") == "text":
            try:
                inner = json.loads(part.get("text", ""))
            except ValueError:
                continue
            if isinstance(inner, dict):
                return {**inner, "isError": bool(result.get("isError"))} if result.get("isError") \
                    else inner
    return result


def _jwt_sub(token: str) -> str:
    """Read `sub` from a token we just received from Cognito over TLS (not a trust decision)."""
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))["sub"]


class ServiceAuth:
    """Lazy, cached desk_service access token. Returns (access_token, sub)."""

    def __init__(self, region: str | None = None):
        self.region = region or os.environ.get("AWS_REGION", "us-east-1")
        self._tok: tuple[str, str] | None = None
        self._exp = 0.0

    def __call__(self) -> tuple[str, str]:
        if self._tok and time.time() < self._exp - 60:
            return self._tok
        import boto3  # lazy

        user = os.environ["CASHLESS_SERVICE_USER"]
        password = os.environ["CASHLESS_SERVICE_PASSWORD"]
        client_id = os.environ.get("CASHLESS_USER_POOL_CLIENT_ID") or os.environ["USER_POOL_CLIENT_ID"]
        resp = boto3.client("cognito-idp", region_name=self.region).initiate_auth(
            AuthFlow="USER_PASSWORD_AUTH", ClientId=client_id,
            AuthParameters={"USERNAME": user, "PASSWORD": password})
        res = resp["AuthenticationResult"]
        self._tok = (res["AccessToken"], _jwt_sub(res["AccessToken"]))
        self._exp = time.time() + int(res.get("ExpiresIn", 3600))
        return self._tok


class ServiceEscalator:
    """The ONLY thing the desk does under its service identity: escalate the bound claim with a
    backend sys:* trigger and no brief. There is deliberately no generic call method."""

    def __init__(self, gateway, service_auth: Callable[[], tuple[str, str]],
                 bind_session: Callable[[str, str], str]):
        self.__gateway = gateway
        self.__auth = service_auth
        self.__bind = bind_session

    def escalate(self, claim_id: str, triggered_by: str) -> ToolCall:
        if triggered_by not in SERVICE_TRIGGERS:
            raise ValueError(f"service identity escalates only with {SERVICE_TRIGGERS}")
        args = {"claim_id": claim_id,
                "reason": "Referred by the desk backend: the agent turn did not end in a recorded decision.",
                "priority": "NORMAL",
                "questions": ["Please review this pre-authorisation request."],
                "brief": "", "triggered_by": triggered_by}
        try:
            token, sub = self.__auth()
            session_id = self.__bind(claim_id, sub)
        except Exception as e:  # noqa: BLE001 - no token or no binding: the escalation failed
            return ToolCall(ESCALATE, args, "error", rule_id="sys:escalate-failed",
                            result={"error": type(e).__name__}, actor="service")
        call = self.__gateway.call_tool(ESCALATE, args, token=token, session_id=session_id)
        call.actor = "service"
        if call.name != ESCALATE:  # defensive: never relabel another tool as an escalation
            call.status = "error"
        return call
