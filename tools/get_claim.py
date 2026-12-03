"""get_claim(claim_id): the authoritative intake record of the BOUND claim only.

IAM: GetItem on claims and sessions.
"""
from tools import _common as c

TOOL = "get_claim"


@c.guarded(TOOL)
def handler(event, context):
    _, caller = c.start(event, context, TOOL)
    claim = c.load_claim(caller, TOOL)
    c.log(caller.session_id, "ok", tool=TOOL, claim_id=claim["claim_id"])
    return {"claim": claim}
