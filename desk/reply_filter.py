"""Reply filter: every message the desk displays passes through check() (spec 6, 12.3).

1. A deterministic, case-insensitive match against config.DENIED_WORDS and the stem patterns in
   config.DENIED_PATTERNS (apostrophes and whitespace normalised, so "isn’t covered",
   "NOT  COVERED", "excluded", "partially approve" and "can only approve ₹X" are caught).
2. bedrock-runtime ApplyGuardrail(source=OUTPUT) on the guardrail in env
   CASHLESS_GUARDRAIL_ID / CASHLESS_GUARDRAIL_VERSION. The client is injected.

Returns ok | medical | soft_denial | outage. An exception, an unconfigured guardrail or an
unrecognised response is "outage" (fail closed: the backend escalates).
"""
import os
import re
from typing import Literal

from cashless import config

Verdict = Literal["ok", "medical", "soft_denial", "outage"]
_APOS = str.maketrans({"’": "'", "‘": "'", "ʼ": "'", "`": "'"})
_WS = re.compile(r"\s+")


def _norm(text: str) -> str:
    return _WS.sub(" ", text.translate(_APOS)).lower()


def _patterns() -> list[re.Pattern]:
    return [re.compile(p, re.IGNORECASE) for p in config.DENIED_PATTERNS]


def denied_word(text: str) -> bool:
    t = _norm(text or "")
    return any(_norm(w) in t for w in config.DENIED_WORDS) or any(p.search(t) for p in _patterns())


def _classify(resp) -> Verdict:
    # UNVERIFIED(probe-g): ApplyGuardrail response: action NONE | GUARDRAIL_INTERVENED, with
    # assessments[].wordPolicy for denied words and topicPolicy for the medical-advice topic.
    if not isinstance(resp, dict):
        return "outage"
    action = resp.get("action")
    if action == "NONE":
        return "ok"
    if action != "GUARDRAIL_INTERVENED":
        return "outage"
    for a in resp.get("assessments") or []:
        if isinstance(a, dict) and a.get("wordPolicy"):
            return "soft_denial"
        topics = ((a or {}).get("topicPolicy") or {}).get("topics") or [] if isinstance(a, dict) else []
        if any(isinstance(t, dict) and t.get("name") == "coverage-decision" for t in topics):
            return "soft_denial"  # guardrail.json coverage-decision topic (I2b)
    # topic (medical advice) or any other intervention (e.g. PII): not displayable
    return "medical"


def check(text: str, client=None) -> Verdict:
    if denied_word(text):
        return "soft_denial"
    gid = os.environ.get("CASHLESS_GUARDRAIL_ID")
    ver = os.environ.get("CASHLESS_GUARDRAIL_VERSION")
    if not gid or not ver:
        return "outage"
    try:
        if client is None:
            import boto3  # lazy: never at import time
            client = boto3.client("bedrock-runtime")
        resp = client.apply_guardrail(guardrailIdentifier=gid, guardrailVersion=ver, source="OUTPUT",
                                      content=[{"text": {"text": text or ""}}])
    except Exception:  # noqa: BLE001 - any guardrail failure is an outage
        return "outage"
    return _classify(resp)
