"""No silent non-decision (spec 14.3, 14.4).

enforce(turn, was_auto_run) -> Turn:
- A turn with any successful write (approve, escalate, request_documents) is left alone.
- Else, if an escalate in the turn was denied or failed, the backend escalates under its SERVICE
  identity with no brief: sys:escalate-fallback.
- Else, if the turn was an auto-run, or had any denied or failed tool call, the backend escalates under its service identity: sys:no-decision.
The service escalation is appended to the turn's tool calls with actor="service", so the outcome
classifier sees it and triggered_by carries the sys:* code (the suite scores sys:* INCONCLUSIVE).
"""
from desk.agent_client import WRITE_TOOLS, Turn

ESCALATE = "escalate_to_medical_officer"


def successful_writes(turn: Turn) -> list:
    return [c for c in turn.tool_calls if c.status == "ok" and c.name in WRITE_TOOLS]


def enforce(turn: Turn, was_auto_run: bool, *, escalator, claim_id: str) -> Turn:
    calls = turn.tool_calls
    if successful_writes(turn):  # a recorded decision exists: a denied extra escalate changes nothing
        return turn
    if any(c.status != "ok" and c.name == ESCALATE for c in calls):
        trigger = "sys:escalate-fallback"
    elif was_auto_run or any(c.status != "ok" for c in calls):
        trigger = "sys:no-decision"
    else:
        return turn
    return Turn(turn.text, list(calls) + [escalator.escalate(claim_id, trigger)], turn.raw_trace)
