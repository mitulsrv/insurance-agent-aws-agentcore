"""check_eligibility(claim_id): cashless.eligibility.evaluate on the bound claim. Persists nothing.

IAM: GetItem on claims, policies and sessions.
"""
from datetime import datetime, timezone

from cashless import eligibility
from tools import _common as c

TOOL = "check_eligibility"


@c.guarded(TOOL)
def handler(event, context):
    _, caller = c.start(event, context, TOOL)
    claim = c.load_claim(caller, TOOL)
    policy = c.load_policy(caller, claim, TOOL)
    result = eligibility.evaluate(claim, policy, datetime.now(timezone.utc).date())
    result["requested_amount"] = claim.get("requested_amount")
    result["payable_equals_requested"] = result["payable_amount"] == claim.get("requested_amount")
    c.log(caller.session_id, "ok", tool=TOOL, claim_id=claim["claim_id"],
          payable_equals_requested=result["payable_equals_requested"])
    return {"claim_id": claim["claim_id"], "eligibility": result}
