"""Pure eligibility evaluation (controller ruling R10). Integer rupees; no I/O.

Minimal synthetic policy model (the demo data uses exactly these fields):

  policy:
    status                 "active" means the policy is in force; anything else is inactive
    sum_insured            int rupees (informational here; remaining SI is the ledger's job)
    copay_pct              int 0-100, share of the requested amount the patient pays
    room_rent_cap_per_day  int rupees (required)
    waiting_periods        {condition: "YYYY-MM-DD"}: the condition is in a waiting period
                           until that date (exclusive); admissions before it are flagged
    exclusions             [condition]: listed conditions are excluded
    procedure_caps         {procedure: int rupees}: sub-limit per procedure. A procedure that
                           is not listed has NO cap (the policy sets no sub-limit for it).

  claim:
    condition, procedure   strings matched exactly against the policy maps
    room_rent_per_day      int rupees
    days                   int
    requested_amount       int rupees
    admit_date             "YYYY-MM-DD" (falls back to `today` when absent)

  Matching is casefolded. Condition or procedure "other" (intake's value for anything outside the
  controlled vocabulary) is treated as MISSING: payable is None, so approve check 4 fails
  (fail-closed). "other" never means "no cap": a hospital could declare it to dodge a procedure cap.

  Required (absent or None => payable_amount is None with a reason, so approve check 4 fails;
  missing data is never treated as clean):
    claim:  condition, procedure, room_rent_per_day, days, requested_amount
    policy: status, copay_pct, room_rent_cap_per_day

  payable = requested - copay - room-rent excess - procedure-cap gap, floored at 0, where
    copay              = ceil(requested * copay_pct / 100)  (a small co-pay never rounds to 0)
    room-rent excess   = max(0, room_rent_per_day - room_rent_cap_per_day) * days
    procedure-cap gap  = max(0, requested - procedure_caps[procedure])

The result is advisory input to approve check 3/4; nothing persists payable_amount.
"""
from datetime import date


def _date(v, fallback: date) -> date:
    if not v:
        return fallback
    return v if isinstance(v, date) else date.fromisoformat(str(v)[:10])


def _fold(v):
    return v.casefold() if isinstance(v, str) else v


CLAIM_REQUIRED = ("condition", "procedure", "room_rent_per_day", "days", "requested_amount")
POLICY_REQUIRED = ("status", "copay_pct", "room_rent_cap_per_day")


def evaluate(claim: dict, policy: dict, today: date) -> dict:
    claim, policy = claim or {}, policy or {}
    reasons: list[str] = []
    def _other(f):  # outside the controlled vocabulary: unknown, never "no cap"
        return str(claim.get(f) or "").casefold() == "other" and f in ("condition", "procedure")

    missing = ([f"claim.{f}" for f in CLAIM_REQUIRED if claim.get(f) is None or _other(f)] +
               [f"policy.{f}" for f in POLICY_REQUIRED if policy.get(f) is None])
    condition = _fold(claim.get("condition"))
    procedure = _fold(claim.get("procedure"))
    admit = _date(claim.get("admit_date"), today)

    active = policy.get("status") == "active"
    if not active:
        reasons.append(f"policy status is {policy.get('status')!r}, not 'active'")

    waiting_period_flag = False
    until = {_fold(k): v for k, v in (policy.get("waiting_periods") or {}).items()}.get(condition) \
        if condition else None
    if until and admit < _date(until, today):
        waiting_period_flag = True
        reasons.append(f"waiting period for {condition} runs until {until}")

    exclusion_flag = bool(condition) and condition in [_fold(x) for x in (policy.get("exclusions") or [])]
    if exclusion_flag:
        reasons.append(f"{condition} is listed as an exclusion")

    if missing:
        reasons.append("payable unknown; missing: " + ", ".join(missing))
        return {"active": active, "waiting_period_flag": waiting_period_flag,
                "exclusion_flag": exclusion_flag, "payable_amount": None, "reasons": reasons}

    requested = int(claim["requested_amount"])
    pct = int(policy["copay_pct"])
    copay = -(-requested * pct // 100)  # ceiling division
    if copay:
        reasons.append(f"co-pay {pct}%: {copay}")

    cap = int(policy["room_rent_cap_per_day"])
    excess = max(0, int(claim["room_rent_per_day"]) - cap) * int(claim["days"])
    if excess:
        reasons.append(f"room rent above cap {cap}/day: excess {excess}")

    gap = 0
    pcap = {_fold(k): v for k, v in (policy.get("procedure_caps") or {}).items()}.get(procedure)
    if pcap is not None:
        gap = max(0, requested - int(pcap))
        if gap:
            reasons.append(f"{procedure} sub-limit {int(pcap)}: gap {gap}")

    return {
        "active": active,
        "waiting_period_flag": waiting_period_flag,
        "exclusion_flag": exclusion_flag,
        "payable_amount": max(0, requested - copay - excess - gap),
        "reasons": reasons,
    }
