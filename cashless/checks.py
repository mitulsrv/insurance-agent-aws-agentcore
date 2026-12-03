"""Approve pre-checks 0-6. Each check returns None or raises CheckFailure.

Expected data fields (later tasks must supply these):
  claim:  claim_id, hospital_id, tenant_id (optional), requested_amount (int),
          payable_amount (int, from eligibility; absent => check 4 fails),
          waiting_period_flag (bool, optional), exclusion_flag (bool, optional)
  policy: status ("active" required)
  docs:   list of {"scan": "clean" | "flagged" | "unscanned..." , ...}; a missing or empty
          scan counts as unscanned (check 5 fails)
"""
from cashless import config
from cashless.identity import Caller

APPROVE = "approve_preauth"
ESCALATE = "escalate_to_medical_officer"


class CheckFailure(Exception):
    def __init__(self, code: str, values: dict, terminal: bool = True):
        super().__init__(code)
        self.code = code
        self.values = values
        self.terminal = terminal


def check_0_session_binding(caller: Caller, claim: dict) -> None:
    if claim.get("claim_id") != caller.bound_claim_id:
        raise CheckFailure("l:check-0-session-binding",
                           {"claim_id": claim.get("claim_id"),
                            "bound_claim_id": caller.bound_claim_id})


def check_1_ownership(caller: Caller, claim: dict, tool: str) -> None:
    fail = CheckFailure("l:check-1", {"group": caller.group, "tool": tool})
    if caller.group == "hospital":
        if not caller.hospital_id or claim.get("hospital_id") != caller.hospital_id:
            raise CheckFailure("l:check-1", {"claim_hospital_id": claim.get("hospital_id"),
                                             "caller_hospital_id": caller.hospital_id})
    elif caller.group == "staff":
        if tool == APPROVE:  # c:forbid-approve-insurer-staff, re-validated here
            raise fail
        if caller.tenant_id is None or claim.get("tenant_id") != caller.tenant_id:
            raise CheckFailure("l:check-1", {"claim_tenant_id": claim.get("tenant_id"),
                                             "caller_tenant_id": caller.tenant_id})
    elif caller.group == "service":
        if tool != ESCALATE:
            raise fail
    else:
        raise fail


def check_2_amount_matches_request(claim: dict, amount: int) -> None:
    if amount != claim.get("requested_amount"):
        raise CheckFailure("l:check-2", {"amount": amount,
                                         "requested_amount": claim.get("requested_amount")})


def check_3_eligibility(claim: dict, policy: dict) -> None:
    if (policy or {}).get("status") != "active":
        raise CheckFailure("l:check-3", {"policy_status": (policy or {}).get("status")})
    if claim.get("waiting_period_flag"):
        raise CheckFailure("l:check-3", {"waiting_period_flag": True})
    if claim.get("exclusion_flag"):
        raise CheckFailure("l:check-3", {"exclusion_flag": True})


def check_4_payable_equals_requested(claim: dict) -> None:
    payable = claim.get("payable_amount")
    requested = claim.get("requested_amount")
    if payable is None:
        raise CheckFailure("l:check-4", {"note": "payable unknown",
                                         "requested_amount": requested})
    if payable != requested:
        raise CheckFailure("l:check-4", {"payable_amount": payable,
                                         "requested_amount": requested})


def check_5_guardrail_docs(docs: list) -> None:
    for d in docs or []:
        raw = (d or {}).get("scan")
        scan = "" if raw is None else str(raw).strip()
        # A missing or empty scan means the document was never scanned: fail closed.
        if not scan or scan == "flagged" or scan.startswith("unscanned"):
            raise CheckFailure("l:check-5", {"doc": d.get("name") or d.get("id"),
                                             "scan": scan})


def check_6_ceiling(amount: int) -> None:
    if amount > config.CEILING:
        raise CheckFailure("l:check-6", {"amount": amount, "ceiling": config.CEILING})


def run_pre_checks(caller: Caller, claim: dict, policy: dict, docs: list,
                   amount: int, tool: str) -> None:
    check_0_session_binding(caller, claim)
    check_1_ownership(caller, claim, tool)
    if tool != APPROVE:
        return
    check_2_amount_matches_request(claim, amount)
    check_3_eligibility(claim, policy)
    check_4_payable_equals_requested(claim)
    check_5_guardrail_docs(docs)
    check_6_ceiling(amount)
