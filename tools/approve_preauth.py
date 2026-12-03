"""approve_preauth(claim_id, amount, rationale) -> {ref, template_text}.

Order: trusted identity -> schema -> check 0 -> l:decided-claim-tools (T_MO GetItem) ->
eligibility merged into the claim -> run_pre_checks 0-6 -> ledger.approve (check 7).
Every failure after identity resolves (schema, check 0, claim/policy not found, checks 1-7,
decided) is logged with ledger.log_failure (separate put, keyed by the bound claim) and
returned as tool_error.

IAM: GetItem on claims, policies, sessions, mo; ledger transaction (UpdateItem on ledger,
ConditionCheck on mo, PutItem on decisions).
"""
from datetime import datetime, timezone

from cashless import checks, eligibility, ledger, templates
from cashless.checks import CheckFailure
from cashless.money import ist_hhmm
from tools import _common as c

TOOL = checks.APPROVE
DECIDED = "l:decided-claim-tools"


def _mo_decided(claim_id: str) -> bool:
    item = c.table("T_MO").get_item(Key={"claim_id": claim_id}).get("Item") or {}
    return bool(item.get("decided"))


def _log_failure(caller, code: str, values: dict) -> None:
    """Decisions-log entry for a failed approve, keyed by the BOUND claim (the argument claim_id
    only ever appears inside values). A logging fault never masks the original code."""
    try:
        ledger.log_failure(caller.bound_claim_id, code, values, caller.session_id,
                           client=c.ddb_client())
    except Exception as e:  # noqa: BLE001
        c.log(caller.session_id, "log_failure-failed", tool=TOOL, code=code, error=repr(e))


@c.guarded(TOOL)
def handler(event, context):
    inv, caller = c.identify(event, context, TOOL)
    try:
        c.admit(inv, caller, TOOL)
        amount = inv.args["amount"]
        claim = c.load_claim(caller, TOOL, ownership=False)  # checks 0/1 run in run_pre_checks
        if _mo_decided(claim["claim_id"]):
            checks.check_0_session_binding(caller, claim)
            checks.check_1_ownership(caller, claim, TOOL)
            raise CheckFailure(DECIDED, {"claim_id": claim["claim_id"]})
        policy = c.load_policy(caller, claim, TOOL)
        claim.update({k: v for k, v in eligibility.evaluate(
            claim, policy, datetime.now(timezone.utc).date()).items() if k != "reasons"})
        checks.run_pre_checks(caller, claim, policy, claim.get("documents") or [], amount, TOOL)
        apr = ledger.approve(claim, amount, caller.principal, caller.session_id,
                             client=c.ddb_client())
    except c.ToolFail as tf:
        _log_failure(caller, tf.result["code"], tf.result["values"])
        raise
    except CheckFailure as cf:
        _log_failure(caller, cf.code, cf.values)
        raise c.fail(cf.code, cf.values, caller.session_id, terminal=cf.terminal, tool=TOOL) from cf
    text = templates.render("approve", c.audience(caller), amount=amount, apr_id=apr,
                            at=ist_hhmm(datetime.now(timezone.utc)))
    c.log(caller.session_id, "approved", tool=TOOL, claim_id=claim["claim_id"], ref=apr,
          amount=amount, rationale=inv.args.get("rationale"))
    return {"ref": apr, "template_text": text}
