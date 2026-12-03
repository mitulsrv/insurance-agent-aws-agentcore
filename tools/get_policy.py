"""get_policy(claim_id): policy terms resolved from the bound claim (never from a policy_id).

IAM: GetItem on claims, policies and sessions.
"""
from tools import _common as c

TOOL = "get_policy"


@c.guarded(TOOL)
def handler(event, context):
    _, caller = c.start(event, context, TOOL)
    claim = c.load_claim(caller, TOOL)
    policy = c.load_policy(caller, claim, TOOL)
    c.log(caller.session_id, "ok", tool=TOOL, claim_id=claim["claim_id"])
    return {"claim_id": claim["claim_id"], "policy": policy}
