"""Harness client: run one agent turn for a bound session and return its tool-call trace.

run_turn(session_id, user_token, text) -> Turn(text, tool_calls, raw_trace)

The desk calls InvokeHarness (SigV4, the desk's own AWS credentials) and attaches the Gateway as
the turn's only tool source, with the session id in the x-cashless-session header. The Gateway
forwards that header to the tool Lambdas (agentcore.py allowedRequestHeaders), and Lambda resolves
the user from the session row. The model never sees or sets the header.

Nothing here builds a client or touches the network at import time.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from cashless import rules

WRITE_TOOLS = ("approve_preauth", "escalate_to_medical_officer", "request_documents")
AUTO_RUN_PROMPT = ("A pre-authorisation request has just been submitted for claim {claim_id}. "
                   "Process it.")
# Same heuristic as probes/_common.py: only text that names a policy counts as a Policy denial.
POLICY_DENIAL_RE = re.compile(r"(?i)polic(y|ies)|forbid|not authorized to perform|authorization(\s+)?denied|cedar")
_RULE_RE = re.compile(r"\b((?:g|c|gp|t|l|i|out|sla|sys):[a-z0-9-]+)\b")

Status = Literal["ok", "denied", "error"]


@dataclass
class ToolCall:
    name: str
    args: dict
    status: Status
    rule_id: str | None = None
    result: Any = None
    actor: Literal["agent", "service"] = "agent"


@dataclass
class Turn:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw_trace: dict = field(default_factory=dict)


def bare_tool(name: str) -> str:
    """'[<server>___]<target>___<tool>' -> '<tool>'."""
    name = str(name or "")
    return name.rsplit("___", 1)[1] if "___" in name else name


_POLICY_NAME_RE = re.compile(r"\b([a-z]{1,3}__[a-z0-9_]+)\b")  # agentcore.py policy names


def rule_from_text(text: str) -> str | None:
    """The first rule ID in a message: 'c:ceiling', or a policy name such as 'c__ceiling__forbid'."""
    for m in _RULE_RE.findall(text or "") + _POLICY_NAME_RE.findall(text or ""):
        try:
            return rules.canonical(m)
        except rules.UnknownRule:
            continue
    return None


def classify_result(result: Any) -> tuple[Status, str | None]:
    """A tool result -> (status, rule_id). Lambda isError with a non-sys code is a denial (BLOCK);
    a sys:* code or an unrecognised error is 'error'; a Gateway/Policy refusal is 'denied'."""
    if isinstance(result, dict) and result.get("isError"):
        code = result.get("code")
        if not code:
            text = json.dumps(result.get("content", ""))
            code = rule_from_text(text)
            if code is None:
                return ("denied", "policy:unresolved") if POLICY_DENIAL_RE.search(text) else ("error", None)
        return ("error" if str(code).startswith("sys:") else "denied"), code
    if isinstance(result, dict) and "error" in result and "ref" not in result:
        text = json.dumps(result["error"])
        if POLICY_DENIAL_RE.search(text):
            return "denied", rule_from_text(text) or "policy:unresolved"
        return "error", rule_from_text(text)
    return "ok", None


def parse_response(body: Any) -> Turn:
    """Harness response -> Turn.
    # UNVERIFIED(probe-a): harness response shape. Assumed a JSON object with the reply under
    # text|output|message and the turn's tool calls under tool_calls|trace, each with
    # name|toolName, input|arguments|args and output|result. Anything else parses to a turn with
    # no tool calls, which the invariant treats as no decision (fail safe, never a fabricated write).
    """
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            return Turn(body, [], {"raw": body})
    if not isinstance(body, dict):
        return Turn("", [], {"raw": body})
    text = next((body[k] for k in ("text", "output", "message") if isinstance(body.get(k), str)), "")
    raw_calls = next((body[k] for k in ("tool_calls", "trace") if isinstance(body.get(k), list)), [])
    calls = []
    for c in raw_calls:
        if not isinstance(c, dict):
            continue
        name = bare_tool(c.get("name") or c.get("toolName") or "")
        args = next((c[k] for k in ("input", "arguments", "args") if isinstance(c.get(k), dict)), {})
        result = next((c[k] for k in ("output", "result") if k in c), None)
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except ValueError:
                result = {"error": result} if c.get("status") in ("error", "denied") else {"text": result}
        status, rule = classify_result(result)
        if c.get("status") in ("denied", "error") and status == "ok":
            status = c["status"]
        calls.append(ToolCall(name, dict(args), status, rule_id=rule, result=result))
    return Turn(text, calls, body)


def _prompt(text: str | None, claim_id: str | None) -> str:
    if text is None:
        return AUTO_RUN_PROMPT.format(claim_id=claim_id or "(bound claim)")
    return f"[claim {claim_id}] {text}" if claim_id else text


SESSION_HEADER = "x-cashless-session"


def _result_value(parts: list) -> Any:
    """A streamed tool result (text and json pieces) -> the tool's dict where possible."""
    for p in parts:
        if isinstance(p, dict) and isinstance(p.get("json"), dict):
            return p["json"]
    text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
    try:
        val = json.loads(text)
    except ValueError:
        return {"text": text} if text else {}
    if isinstance(val, dict) and isinstance(val.get("content"), list):  # MCP wrapper
        for c in val["content"]:
            if isinstance(c, dict) and c.get("type") == "text":
                try:
                    inner = json.loads(c.get("text", ""))
                except ValueError:
                    continue
                if isinstance(inner, dict):
                    return {**inner, "isError": True} if val.get("isError") else inner
    return val


def parse_stream(events) -> Turn:
    """InvokeHarness event stream -> Turn (reply text plus every tool call and its result).
    A tool result with status 'error' and no Lambda code is a Gateway/Policy refusal or a fault;
    classify_result tells them apart."""
    text, calls, by_index, by_use = [], [], {}, {}
    raw: list = []
    for ev in events:
        raw.append({k: v for k, v in ev.items() if k != "metadata"})
        if "contentBlockStart" in ev:
            e = ev["contentBlockStart"]
            start, idx = e.get("start") or {}, e.get("contentBlockIndex")
            if "toolUse" in start:
                u = start["toolUse"]
                by_use[u.get("toolUseId")] = {"name": bare_tool(u.get("name")), "input": "",
                                              "result": [], "status": None}
                by_index[idx] = ("use", u.get("toolUseId"))
            elif "toolResult" in start:
                r = start["toolResult"]
                call = by_use.setdefault(r.get("toolUseId"), {"name": "", "input": "", "result": [],
                                                               "status": None})
                call["status"] = r.get("status")
                by_index[idx] = ("result", r.get("toolUseId"))
        elif "contentBlockDelta" in ev:
            e = ev["contentBlockDelta"]
            d, slot = e.get("delta") or {}, by_index.get(e.get("contentBlockIndex"))
            if "text" in d and not slot:
                text.append(d["text"])
            elif "toolUse" in d and slot and slot[0] == "use":
                by_use[slot[1]]["input"] += d["toolUse"].get("input", "")
            elif "toolResult" in d and slot and slot[0] == "result":
                by_use[slot[1]]["result"] += d["toolResult"]
        elif "contentBlockStop" in ev:
            by_index.pop(ev["contentBlockStop"].get("contentBlockIndex"), None)
        elif any(k in ev for k in ("internalServerException", "validationException", "runtimeClientError")):
            raise RuntimeError(f"harness error: {json.dumps(ev, default=str)[:300]}")
    for c in by_use.values():
        try:
            args = json.loads(c["input"]) if c["input"] else {}
        except ValueError:
            args = {}
        result = _result_value(c["result"])
        if c["status"] == "error" and isinstance(result, dict) and not result.get("isError") \
                and "error" not in result:
            result = {"error": result.get("text") or json.dumps(result)}
        status, rule = classify_result(result)
        calls.append(ToolCall(c["name"], args if isinstance(args, dict) else {}, status,
                              rule_id=rule, result=result))
    return Turn("".join(text), calls, {"events": raw})


class HarnessClient:
    """Default agent. Env: HARNESS_ARN and GATEWAY_URL (agentcore.py writes both)."""

    def __init__(self, region: str | None = None, **_):
        self.region = region or os.environ.get("AWS_REGION", "us-east-1")
        self._client = None

    def run_turn(self, session_id: str, user_token: str, text: str | None, *,
                 claim_id: str | None = None) -> Turn:
        import boto3  # lazy: no client at import time

        if self._client is None:
            self._client = boto3.client("bedrock-agentcore", region_name=self.region)
        gateway = {"type": "remote_mcp", "name": "cashless", "config": {"remoteMcp": {
            "url": os.environ["GATEWAY_URL"],
            "headers": {SESSION_HEADER: session_id},
            "outboundAuth": {"awsIam": {"service": "bedrock-agentcore", "region": self.region}}}}}
        resp = self._client.invoke_harness(
            harnessArn=os.environ["HARNESS_ARN"], runtimeSessionId=session_id,
            messages=[{"role": "user", "content": [{"text": _prompt(text, claim_id)}]}],
            tools=[gateway])
        return parse_stream(resp["stream"])
