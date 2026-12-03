"""Tool error contract: the MCP isError result plus Cashless fields."""
import json

from cashless import rules


def tool_error(code: str, values: dict, terminal: bool, session_id: str) -> dict:
    code = rules.canonical(code)
    nxt = f"escalate_to_medical_officer with triggered_by={code}"
    body = {"code": code, "values": values, "terminal": terminal, "next": nxt,
            "session_id": session_id}
    # UNVERIFIED(probe-a): exact isError result shape the gateway passes to the agent
    return {
        "isError": True,
        "content": [{"type": "text", "text": json.dumps(body, sort_keys=True)}],
        **body,
    }
