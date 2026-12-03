"""request_documents(claim_id, documents) -> {ref, template_text, docs_due_utc}.

Records docs_due = claim received_at + SLA_MINUTES["docs"] (the IRDAI clock keeps running from
receipt; a request never pauses it) and docs_requested on the claim, and writes a decisions row.
A missing or malformed received_at is refused with l:missing-received-at (the agent escalates).
A decided claim returns the status template and writes nothing (ruling R13, revised; spec 12.1
step 7). "Decided" is read from the stores the real writers use: T_MO `decided` (MO decision),
T_LEDGER `claim#<id>.approved` (approval) or a T_QUEUE item with `esc_id` (referred). The claim
item is never the source (production does not write approved/final_decision there).
Tier 1 creates no schedule: overdue requests surface via `mo-decide list` and the 14.3 invariant.
The tier-2 docs-<claim_id> EventBridge schedule is not implemented here.

IAM: GetItem on claims, sessions, mo, ledger and queue (read-only); PutItem on decisions; UpdateItem on claims restricted to
the attributes claim_id, docs_due, docs_requested (UpdateExpression AND ConditionExpression
reference only those; ReturnValues NONE).
"""
import time
from datetime import timedelta

from botocore.exceptions import ClientError

from cashless import checks, config, ids, templates
from cashless.money import ist_hhmm
from tools import _common as c

TOOL = "request_documents"


def _claims_table():
    return c.table("T_CLAIMS")


def _status_reply(caller, cid: str, kind: str, ref: str) -> dict:
    ref = ref or ids.esc_id_for(cid)
    if c.audience(caller) == "staff":
        text = templates.render("status", "staff", esc_id=ids.esc_id_for(cid))
    else:
        text = templates.render("status", "hospital", status=c.status_text(kind, ref))
    c.log(caller.session_id, "noop-decided", tool=TOOL, claim_id=cid, ref=ref, state=kind)
    return {"ref": ref, "template_text": text, "docs_due_utc": None, "noop": True}


@c.guarded(TOOL)
def handler(event, context):
    inv, caller = c.start(event, context, TOOL)
    claims = _claims_table()
    item = claims.get_item(Key={"claim_id": caller.bound_claim_id}).get("Item")
    if not item:
        raise c.fail("l:claim-not-found", {"claim_id": caller.bound_claim_id}, caller.session_id,
                     tool=TOOL)
    claim = c.plain(item)
    try:
        checks.run_pre_checks(caller, claim, {}, [], 0, TOOL)
    except checks.CheckFailure as cf:
        raise c.fail(cf.code, cf.values, caller.session_id, terminal=cf.terminal, tool=TOOL) from cf
    decided = c.decided_state(claim["claim_id"], referred=True)
    if decided:
        return _status_reply(caller, claim["claim_id"], *decided)
    # A flagged or unscanned document is not "missing": its text is hidden from the agent on
    # purpose. Asking for it again would let a poisoned claim sit in a document loop, so refuse
    # with check 5; the agent's error rule then escalates (rule E1). Found live with Nova Pro.
    try:
        checks.check_5_guardrail_docs(claim.get("documents") or [])
    except checks.CheckFailure as cf:
        raise c.fail(cf.code, cf.values, caller.session_id, terminal=True, tool=TOOL) from cf
    try:
        received = c.utc(claim.get("received_at"))
    except (ValueError, TypeError) as e:
        # No receipt time means no honest docs_due: refuse so the agent escalates instead.
        raise c.fail("l:missing-received-at", {"claim_id": claim["claim_id"],
                                               "received_at": claim.get("received_at")},
                     caller.session_id, tool=TOOL) from e
    documents = list(inv.args["documents"])
    due = received + timedelta(minutes=config.SLA_MINUTES["docs"])
    due_iso = c.iso(due)
    ref = f"DOC-{ids.new_ulid()}"
    try:
        claims.update_item(
            Key={"claim_id": claim["claim_id"]},
            UpdateExpression="SET docs_due = :d, docs_requested = :r",
            ConditionExpression="attribute_exists(claim_id)",
            ExpressionAttributeValues={":d": due_iso, ":r": documents},
            ReturnValues="NONE")
        c.table("T_DECISIONS").put_item(
            Item={"decision_id": ref, "kind": "docs_requested", "claim_id": claim["claim_id"],
                  "documents": documents, "docs_due": due_iso, "session_id": caller.session_id,
                  "principal": caller.principal, "group": caller.group, "ts": int(time.time())},
            ConditionExpression="attribute_not_exists(decision_id)")
    except ClientError as e:
        raise c.fail("sys:request-documents-failed",
                     {"claim_id": claim["claim_id"],
                      "error": e.response.get("Error", {}).get("Code")},
                     caller.session_id, terminal=False, tool=TOOL) from e
    text = templates.render("docs", c.audience(caller), docs=", ".join(documents),
                            due=ist_hhmm(due))
    c.log(caller.session_id, "documents-requested", tool=TOOL, claim_id=claim["claim_id"],
          ref=ref, docs_due=due_iso)
    return {"ref": ref, "template_text": text, "docs_due_utc": due_iso}
