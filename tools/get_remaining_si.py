"""get_remaining_si(claim_id): ledger policy_si#<policy_id> for the bound claim's policy.

IAM: GetItem on claims, ledger and sessions.
"""
from tools import _common as c

TOOL = "get_remaining_si"


@c.guarded(TOOL)
def handler(event, context):
    _, caller = c.start(event, context, TOOL)
    claim = c.load_claim(caller, TOOL)
    item = c.table("T_LEDGER").get_item(Key={"pk": f"policy_si#{claim.get('policy_id', '')}"}).get("Item")
    if not item or "remaining_si" not in item:
        raise c.fail("l:claim-not-found", {"claim_id": claim["claim_id"], "ledger": "missing"},
                     caller.session_id, tool=TOOL)
    remaining = c.plain(item["remaining_si"])
    c.log(caller.session_id, "ok", tool=TOOL, claim_id=claim["claim_id"])
    return {"claim_id": claim["claim_id"], "remaining_si": remaining}
