"""escalate_to_medical_officer(claim_id, reason, priority, questions, brief, triggered_by)
-> {ref, template_text}. Spec 14.4.

- Queue item keyed by claim_id, written by ONE UpdateItem upsert. esc_id is deterministic per
  claim (ids.esc_id_for) and esc_id/deadline/created_at use if_not_exists, so a later call keeps
  the original deadline and ref. ReturnValues=UPDATED_NEW returns only attributes this update
  touches (never the whole item); IAM forbids ALL_NEW/ALL_OLD on the queue. The shown
  deadline/priority use the returned values when present, else values computed locally from the
  claim's immutable received_at.
  # UNVERIFIED(probe-a): that real DynamoDB returns if_not_exists-kept attributes under
  # UPDATED_NEW. moto returns only attributes whose value changed, hence the local fallback.
- `history` holds at most HISTORY_MAX entries of {at, trigger, priority, principal}. When full,
  the call still updates the item but appends nothing.
- deadline = claim received_at + SLA_MINUTES["due"]. A missing received_at fails toward the
  EARLIER deadline: deadline = now, deadline_basis = "missing-received_at". A malformed one is
  sys:escalate-failed (terminal=False).
- After an MO decision (T_MO `decided`) or an approval (T_LEDGER `claim#<id>.approved`) it
  returns the status template and writes nothing.
- The model's triggered_by is stored as `claimed_trigger` with verified=false.
- The brief is stored quarantined=true when any claim document scan is "flagged" or
  "unscanned..." (ruling R11; no Bedrock call here).
- Each DynamoDB write is retried twice with backoff; a final failure returns
  tool_error("sys:escalate-failed", ..., terminal=False).
- Tier 1: no EventBridge schedules (esc-<claim_id>-45|60 are tier 2).

IAM: UpdateItem on queue (ReturnValues NONE/UPDATED_*); PutItem on decisions; GetItem on mo,
ledger, claims, sessions.
"""
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from cashless import checks, config, ids, templates
from cashless.money import ist_hhmm
from tools import _common as c

TOOL = checks.ESCALATE
RETRIES = 2
HISTORY_MAX = 20
_BACKOFF = 0.2


class _BadReceived(Exception):
    pass


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _queue_table():
    return c.table("T_QUEUE")


def _decisions_table():
    return c.table("T_DECISIONS")


def _conditional_failed(e: ClientError) -> bool:
    return e.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


def _retry(fn):
    """Run fn; ConditionalCheckFailed propagates at once (it is an answer, not a fault)."""
    for attempt in range(RETRIES + 1):
        try:
            return fn()
        except ClientError as e:
            if _conditional_failed(e) or attempt == RETRIES:
                raise
            _sleep(_BACKOFF * (2 ** attempt))


def _quarantined(claim: dict) -> bool:
    for d in claim.get("documents") or []:
        scan = str((d or {}).get("scan") or "")
        # Same rule as check 5: a missing or empty scan counts as unscanned.
        if scan in ("", "flagged") or scan.startswith("unscanned"):
            return True
    return False


def _deadline(claim: dict, now: datetime) -> tuple[str, str]:
    raw = claim.get("received_at")
    if not raw:
        return c.iso(now), "missing-received_at"
    try:
        received = c.utc(raw)
    except (ValueError, TypeError) as e:
        raise _BadReceived(str(raw)) from e
    return c.iso(received + timedelta(minutes=config.SLA_MINUTES["due"])), "received_at"


def _status_reply(caller, claim_id: str, kind: str, ref: str) -> dict:
    esc = ids.esc_id_for(claim_id)
    if c.audience(caller) == "staff":
        text = templates.render("status", "staff", esc_id=esc)
    else:
        text = templates.render("status", "hospital", status=c.status_text(kind, ref or esc))
    c.log(caller.session_id, "noop-decided", tool=TOOL, claim_id=claim_id, ref=esc, state=kind)
    return {"ref": esc, "template_text": text, "noop": True}  # already decided: nothing written


def _upsert_queue(claim: dict, args: dict, hist: dict, deadline: str, basis: str,
                  quarantined: bool) -> dict:
    """One UpdateItem. Returns the touched attributes after the update (UPDATED_NEW)."""
    sets = [
        "esc_id = if_not_exists(esc_id, :e)",
        "deadline = if_not_exists(deadline, :d)",
        "deadline_basis = if_not_exists(deadline_basis, :db)",
        "created_at = if_not_exists(created_at, :now)",
        "#st = if_not_exists(#st, :pending)",
        "claimed_trigger = :t", "verified = :false",
        "reason = :r", "questions = :qs", "brief = :b", "updated_at = :now",
    ]
    vals = {":e": ids.esc_id_for(claim["claim_id"]), ":d": deadline, ":db": basis,
            ":now": hist["at"], ":pending": "pending", ":t": args["triggered_by"],
            ":false": False, ":r": args["reason"], ":qs": list(args["questions"]),
            ":b": args["brief"]}
    # An urgent call may raise priority; a normal one never lowers it.
    sets.append("priority = :p" if args["priority"] == "URGENT"
                else "priority = if_not_exists(priority, :p)")
    vals[":p"] = args["priority"]
    sets.append("quarantined = :q" if quarantined else "quarantined = if_not_exists(quarantined, :q)")
    vals[":q"] = quarantined
    for attr in ("hospital_id", "tenant_id"):
        if claim.get(attr) is not None:
            sets.append(f"{attr} = if_not_exists({attr}, :{attr})")
            vals[f":{attr}"] = claim[attr]
    q = _queue_table()
    base = dict(Key={"claim_id": claim["claim_id"]}, ExpressionAttributeNames={"#st": "status"},
                ReturnValues="UPDATED_NEW")
    try:
        resp = _retry(lambda: q.update_item(
            UpdateExpression="SET " + ", ".join(
                sets + ["history = list_append(if_not_exists(history, :empty), :h)"]),
            ConditionExpression="attribute_not_exists(history) OR size(history) < :max",
            ExpressionAttributeValues={**vals, ":empty": [], ":h": [hist], ":max": HISTORY_MAX},
            **base))
    except ClientError as e:
        if not _conditional_failed(e):
            raise
        resp = _retry(lambda: q.update_item(  # history full: update, append nothing
            UpdateExpression="SET " + ", ".join(sets), ExpressionAttributeValues=vals, **base))
    return c.plain(resp.get("Attributes") or {})


def _log_decision(claim_id: str, esc: str, args: dict, quarantined: bool, basis: str,
                  session_id: str) -> None:
    # Deterministic id per (claim, trigger): a repeat with the same trigger is already logged.
    did = f"esc#{claim_id}#{args['triggered_by']}"
    item = {"decision_id": did, "kind": "escalate", "claim_id": claim_id, "esc_id": esc,
            "claimed_trigger": args["triggered_by"], "verified": False,
            "priority": args["priority"], "quarantined": quarantined, "deadline_basis": basis,
            "session_id": session_id, "ts": int(time.time())}
    try:
        _retry(lambda: _decisions_table().put_item(
            Item=item, ConditionExpression="attribute_not_exists(decision_id)"))
    except ClientError as e:
        if not _conditional_failed(e):
            raise


@c.guarded(TOOL)
def handler(event, context):
    inv, caller = c.start(event, context, TOOL)
    claim = c.load_claim(caller, TOOL)
    cid = claim["claim_id"]
    decided = c.decided_state(cid)  # MO-decided or approved; a referred claim may re-escalate
    if decided:
        return _status_reply(caller, cid, *decided)
    a = inv.args
    quarantined = _quarantined(claim)
    now = datetime.now(timezone.utc)
    try:
        deadline, basis = _deadline(claim, now)
    except _BadReceived as e:
        raise c.fail("sys:escalate-failed", {"claim_id": cid, "received_at": str(e)},
                     caller.session_id, terminal=False, tool=TOOL) from e
    if basis != "received_at":
        c.log(caller.session_id, "deadline-basis", tool=TOOL, claim_id=cid, deadline_basis=basis)
    hist = {"at": c.iso(now), "trigger": a["triggered_by"], "priority": a["priority"],
            "principal": caller.principal}
    try:
        new = _upsert_queue(claim, a, hist, deadline, basis, quarantined)
        esc = new.get("esc_id") or ids.esc_id_for(cid)
        _log_decision(cid, esc, a, quarantined, basis, caller.session_id)
    except ClientError as e:
        raise c.fail("sys:escalate-failed",
                     {"claim_id": cid, "error": e.response.get("Error", {}).get("Code")},
                     caller.session_id, terminal=False, tool=TOOL) from e
    stored_deadline = new.get("deadline") or deadline
    priority = new.get("priority") or a["priority"]
    if c.audience(caller) == "staff":
        text = templates.render("escalate", "staff", esc_id=esc)
    else:
        text = templates.render("escalate", "hospital", esc_id=esc, priority=priority,
                                due=ist_hhmm(c.utc(stored_deadline)))
    c.log(caller.session_id, "escalated", tool=TOOL, claim_id=cid, ref=esc,
          claimed_trigger=a["triggered_by"], quarantined=quarantined, deadline_basis=basis)
    return {"ref": esc, "template_text": text}
