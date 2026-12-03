"""Claim status read from what the tools write (spec 12.2, template 4). Never from model text.

Sources, in precedence order:
  T_MO[claim_id].decided / final_decision / decision_ref     -> decided by a medical officer
  T_LEDGER["claim#<id>"].approved / approval_id / approved_amount -> Approved
  T_QUEUE[claim_id].esc_id / deadline / priority             -> Referred to MO
  T_CLAIMS[claim_id].docs_requested / docs_due                -> Documents requested
  otherwise                                                   -> Received
A guardrail scan flag is NEVER returned: documents show only Received / Scanning /
"Received, under review".
"""
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from cashless import config, eligibility, templates
from cashless.money import format_inr, ist_hhmm

APPROVED, REFERRED, DOCS, RECEIVED, MO_DECIDED = (
    "Approved", "Referred to MO", "Documents requested", "Received", "Decided by MO")
_COLOR = {APPROVED: "teal", REFERRED: "amber", DOCS: "neutral", RECEIVED: "neutral",
          MO_DECIDED: "neutral"}


def plain(obj):
    if isinstance(obj, dict):
        return {k: plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [plain(v) for v in obj]
    if isinstance(obj, Decimal):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    return obj


def _utc(s):
    if not s or not isinstance(s, str):
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def doc_state(scan) -> str:
    scan = str(scan or "")
    if scan == "clean":
        return "Received"
    if scan in ("", "pending", "scanning"):
        return "Scanning"
    return "Received, under review"  # flagged or unscanned:<reason>, never named


def _get(table, key: dict) -> dict:
    return plain(table.get_item(Key=key).get("Item") or {})


class Reader:
    def __init__(self, ddb):
        self.ddb = ddb

    def table(self, key: str):
        return self.ddb.Table(config.TABLES[key])

    def claim(self, claim_id: str) -> dict:
        if not isinstance(claim_id, str) or not claim_id or len(claim_id) > 64:
            return {}
        return _get(self.table("T_CLAIMS"), {"claim_id": claim_id})

    def claims(self, attr: str, value: str) -> list[dict]:
        t = self.table("T_CLAIMS")
        kw = {"FilterExpression": "#a = :v", "ExpressionAttributeNames": {"#a": attr},
              "ExpressionAttributeValues": {":v": value}}
        items, resp = [], t.scan(**kw)
        items += resp.get("Items", [])
        while resp.get("LastEvaluatedKey"):
            resp = t.scan(ExclusiveStartKey=resp["LastEvaluatedKey"], **kw)
            items += resp.get("Items", [])
        return sorted((plain(i) for i in items), key=lambda c: c.get("received_at") or "",
                      reverse=True)

    def eligibility_flagged(self, claim: dict, now: datetime) -> bool:
        """I2(c): the claim's eligibility shows a waiting period, an exclusion, or a known payable
        amount below the request. The model may then paraphrase a coverage decision, so a non-write
        turn shows template 4, never model text. A payable that is unknown (missing fields or
        "other") is not a flag here; the word check and guardrail still run on that text.
        A missing policy id or policy record counts as flagged (fail closed: template 4)."""
        pid = claim.get("policy_id")
        if not isinstance(pid, str) or not pid:
            return True
        policy = _get(self.table("T_POLICIES"), {"policy_id": pid})
        if not policy:
            return True
        r = eligibility.evaluate(claim, policy, now.date())
        payable = r.get("payable_amount")
        return bool(r.get("waiting_period_flag") or r.get("exclusion_flag")
                    or (payable is not None and payable != claim.get("requested_amount")))

    def state(self, claim: dict, now: datetime) -> dict:
        """The status the desk shows, from the tables the tools write."""
        cid = claim["claim_id"]
        mo = _get(self.table("T_MO"), {"claim_id": cid})
        led = _get(self.table("T_LEDGER"), {"pk": f"claim#{cid}"})
        queue = _get(self.table("T_QUEUE"), {"claim_id": cid})
        received = _utc(claim.get("received_at"))
        due = _utc(queue.get("deadline")) or (
            received + timedelta(minutes=config.SLA_MINUTES["due"]) if received else None)
        s = {"status": RECEIVED, "ref": None, "deadline_utc": due, "esc_id": queue.get("esc_id"),
             "priority": queue.get("priority"), "approved_amount": None}
        if mo.get("decided"):
            s.update(status=MO_DECIDED, ref=mo.get("decision_ref"))
            if mo.get("final_decision") in ("approve", "modify") and led.get("approved") is True:
                s.update(status=APPROVED, ref=led.get("approval_id") or mo.get("decision_ref"),
                         approved_amount=led.get("approved_amount"))
        elif led.get("approved") is True:
            s.update(status=APPROVED, ref=led.get("approval_id"),
                     approved_amount=led.get("approved_amount"))
        elif queue.get("esc_id"):
            s.update(status=REFERRED, ref=queue["esc_id"])
        elif claim.get("docs_requested"):
            s.update(status=DOCS, ref=None, docs_due_utc=_utc(claim.get("docs_due")),
                     docs=list(claim.get("docs_requested") or []))
        return s

    def status_text(self, s: dict) -> str:
        """The {status} slot of template 4: ledger status + ref + due time."""
        st = s["status"]
        if st == APPROVED:
            return f"approved (ref {s['ref']})"
        if st == MO_DECIDED:
            return f"decided by a medical officer (ref {s['ref']})"
        if st == REFERRED:
            due = s.get("deadline_utc")
            tail = f", decision due by {ist_hhmm(due)} IST" if due else ""
            return f"with a medical officer (ref {s['ref']}){tail}"
        if st == DOCS:
            due = s.get("docs_due_utc")
            return "documents requested" + (f", due by {ist_hhmm(due)} IST" if due else "")
        return "received, under review"

    def template4(self, claim: dict, audience: str, now: datetime) -> tuple[str, dict]:
        s = self.state(claim, now)
        # Ruling R16: the staff copy only for a real referral, with the queue's stored ESC ref.
        # Never synthesize a ref for display; otherwise staff get the hospital status text.
        if audience == "staff" and s["status"] == REFERRED and s.get("esc_id"):
            return templates.render("status", "staff", esc_id=s["esc_id"]), s
        return templates.render("status", "hospital", status=self.status_text(s)), s

    def card(self, claim: dict, now: datetime) -> dict:
        s = self.state(claim, now)
        due = s.get("deadline_utc")
        deadline = None
        if due and s["status"] not in (APPROVED, MO_DECIDED):
            mins = max(0, int((due - now).total_seconds() // 60))
            hhmm = ist_hhmm(due)
            deadline = {"utc": due.strftime("%Y-%m-%dT%H:%M:%SZ"), "ist": hhmm,
                        "minutes_remaining": mins,
                        "display": f"Decision due {hhmm} IST · {mins} min"}
        amt = claim.get("requested_amount")
        out = {
            "claim_id": claim["claim_id"],
            "policy_id": claim.get("policy_id"),
            "requested_amount": amt,
            "requested_amount_display": format_inr(amt) if isinstance(amt, int) else None,
            "admit_date": claim.get("admit_date"),
            "received_at": claim.get("received_at"),
            "status": s["status"],
            "color": _COLOR[s["status"]],
            "ref": s["ref"],
            "deadline": deadline,
            "documents": [{"name": str(d.get("name")), "state": doc_state(d.get("scan"))}
                          for d in claim.get("documents") or []
                          if isinstance(d, dict) and d.get("name") != "line-items"],
        }
        if s.get("approved_amount") is not None:
            out["approved_amount_display"] = format_inr(s["approved_amount"])
        if s["status"] == DOCS:
            out["documents_requested"] = s.get("docs") or []
        return out
