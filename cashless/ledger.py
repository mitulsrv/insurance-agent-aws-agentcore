"""DynamoDB ledger (spec 14.2): one TransactWriteItems per approval.

Makes double payment, SI overdraw and split-admission bypass impossible: every
guard is a DynamoDB condition evaluated atomically with the writes.

Transaction item order (CancellationReasons index -> code):
  0 SI update        -> l:check-7a-si
  1 claim update     -> l:check-7b-already-approved
  2 admission update -> l:check-7c-admission-ceiling
  3 MO check         -> l:check-7d-mo-decided  (ConditionCheck for the agent; for an MO
                        approve/modify it is the Put on T_MO instead, since one item cannot
                        appear twice in a transaction)
  4 decision-log put -> sys:ledger-duplicate-decision. A fresh ULID collides only if the
                        id generator is broken, so it is NOT folded into 7b; it gets its own
                        clear error code.
Throttling / TransactionConflict -> CheckFailure(terminal=False).
"""
import time
import uuid
from typing import Literal

import boto3
from botocore.exceptions import ClientError

from cashless import config, ids
from cashless.checks import CheckFailure

CODE_7A = "l:check-7a-si"
CODE_7B = "l:check-7b-already-approved"
CODE_7C = "l:check-7c-admission-ceiling"
CODE_7D = "l:check-7d-mo-decided"
CODE_DUP = "sys:ledger-duplicate-decision"
CODE_TRANSIENT = "sys:ledger-throttled"

CODES = (CODE_7A, CODE_7B, CODE_7C, CODE_7D, CODE_DUP, CODE_TRANSIENT,
         "sys:ledger-unmapped-cancellation")

_BY_INDEX = {0: CODE_7A, 1: CODE_7B, 2: CODE_7C, 3: CODE_7D, 4: CODE_DUP}
_TRANSIENT_REASONS = {"TransactionConflict", "ThrottlingError", "ProvisionedThroughputExceeded"}
_TRANSIENT_ERRORS = {"ProvisionedThroughputExceededException", "ThrottlingException",
                     "RequestLimitExceeded", "TransactionInProgressException"}


def _decision_id() -> str:
    return ids.new_ulid()


def admission_key(claim: dict) -> str:
    # ids are stripped and upper-cased so "pat-1" and "PAT-1" are one admission; intake rejects '#'
    p, pt, h = (str(claim[k]).strip().upper() for k in ("policy_id", "patient_id", "hospital_id"))
    return f"admission#{p}#{pt}#{claim['admit_date']}#{h}"


def is_transient(reasons: list[dict]) -> bool:
    # UNVERIFIED(probe-a): CancellationReasons shape
    return any(r.get("Code") in _TRANSIENT_REASONS for r in reasons or [])


def map_cancellation(reasons: list[dict], index_map: dict | None = None) -> str:
    """Map AWS-shaped CancellationReasons to a code; the first failed item wins.

    # UNVERIFIED(probe-a): CancellationReasons shape
    """
    for i, r in enumerate(reasons or []):
        if r.get("Code") == "ConditionalCheckFailed":
            return (index_map or _BY_INDEX).get(i, CODE_DUP)
    if is_transient(reasons):
        return CODE_TRANSIENT
    return "sys:ledger-unmapped-cancellation"


def _c(client):
    return client or boto3.client("dynamodb")


def _n(v: int) -> dict:
    return {"N": str(int(v))}


def _s(v: str) -> dict:
    return {"S": v}


_DENY_INDEX = {0: CODE_7B, 1: CODE_7D, 2: CODE_DUP}


def _tx(client, items: list[dict], amount, claim_id: str, index_map: dict | None = None) -> None:
    values = {"claim_id": claim_id, "amount": amount}
    try:
        client.transact_write_items(TransactItems=items)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code == "TransactionCanceledException":
            reasons = e.response.get("CancellationReasons", [])
            if is_transient(reasons):
                raise CheckFailure(CODE_TRANSIENT, values, terminal=False) from e
            raise CheckFailure(map_cancellation(reasons, index_map), values, terminal=True) from e
        if code in _TRANSIENT_ERRORS:
            raise CheckFailure(CODE_TRANSIENT, values, terminal=False) from e
        raise


def _precheck(amount: int, enforce_ceiling: bool = True) -> None:
    if not isinstance(amount, int) or isinstance(amount, bool) or amount < 1:
        raise ValueError("amount must be a positive integer")
    if enforce_ceiling and amount > config.CEILING:
        raise CheckFailure(CODE_7C, {"amount": amount, "ceiling": config.CEILING})


def _items(claim: dict, amount: int, apr: str, actor: str, session_id: str,
           mo_item: dict, enforce_ceiling: bool = True, kind: str = "approve") -> list[dict]:
    T = config.TABLES
    adm_vals = {":zero": _n(0), ":amt": _n(amount)}
    adm = {"TableName": T["T_LEDGER"], "Key": {"pk": _s(admission_key(claim))},
           "UpdateExpression": "SET approved_total = if_not_exists(approved_total, :zero) + :amt"}
    if enforce_ceiling:  # agent path only; MO decisions are not bound by the ceiling (R8)
        adm["ConditionExpression"] = "attribute_not_exists(approved_total) OR approved_total <= :cm"
        adm_vals[":cm"] = _n(config.CEILING - amount)
    adm["ExpressionAttributeValues"] = adm_vals
    return [
        {"Update": {  # 0
            "TableName": T["T_LEDGER"],
            "Key": {"pk": _s(f"policy_si#{claim['policy_id']}")},
            "UpdateExpression": "SET remaining_si = remaining_si - :amt",
            "ConditionExpression": "remaining_si >= :amt",
            "ExpressionAttributeValues": {":amt": _n(amount)}}},
        {"Update": {  # 1
            "TableName": T["T_LEDGER"],
            "Key": {"pk": _s(f"claim#{claim['claim_id']}")},
            "UpdateExpression": "SET approved = :true, approved_amount = :amt, approval_id = :apr",
            "ConditionExpression": "attribute_not_exists(approved) OR approved = :false",
            "ExpressionAttributeValues": {":true": {"BOOL": True}, ":false": {"BOOL": False},
                                          ":amt": _n(amount), ":apr": _s(apr)}}},
        {"Update": adm},  # 2
        mo_item,  # 3
        {"Put": {  # 4
            "TableName": T["T_DECISIONS"],
            "Item": {"decision_id": _s(_decision_id()), "kind": _s(kind),
                     "approval_id": _s(apr), "claim_id": _s(claim["claim_id"]),
                     "amount": _n(amount), "actor": _s(actor), "session_id": _s(session_id),
                     "ts": _n(int(time.time()))},
            "ConditionExpression": "attribute_not_exists(decision_id)"}},
    ]


def approve(claim: dict, amount: int, actor: str, session_id: str, *, client=None) -> str:
    _precheck(amount)
    c = _c(client)
    apr = ids.apr_id()
    mo_check = {"ConditionCheck": {
        "TableName": config.TABLES["T_MO"], "Key": {"claim_id": _s(claim["claim_id"])},
        "ConditionExpression": "attribute_not_exists(decided)"}}
    _tx(c, _items(claim, amount, apr, actor, session_id, mo_check), amount, claim["claim_id"])
    return apr


FAILURE_VALUES_MAX = 4096  # bytes of repr(values) kept on a failure row
TRUNCATED_MARKER = "...[truncated]"


def _bounded_repr(values) -> str:
    text = repr(values)
    raw = text.encode()
    if len(raw) <= FAILURE_VALUES_MAX:
        return text
    keep = FAILURE_VALUES_MAX - len(TRUNCATED_MARKER.encode())
    return raw[:keep].decode(errors="ignore") + TRUNCATED_MARKER


def log_failure(claim_id: str, code: str, values: dict, session_id: str, *, client=None) -> None:
    """Separate put (a cancelled transaction writes nothing, so the failure is logged here).
    repr(values) is capped at FAILURE_VALUES_MAX bytes, ending in TRUNCATED_MARKER when cut."""
    _c(client).put_item(
        TableName=config.TABLES["T_DECISIONS"],
        Item={"decision_id": _s(str(uuid.uuid4())), "kind": _s("failure"),
              "claim_id": _s(claim_id), "code": _s(code),
              "values": _s(_bounded_repr(values)), "session_id": _s(session_id),
              "ts": _n(int(time.time()))},
        ConditionExpression="attribute_not_exists(decision_id)")


def mo_decide(claim: dict, action: Literal["approve", "modify", "deny"], amount: int | None,
              officer: str, reason: str | None, *, client=None) -> str:
    if action not in ("approve", "modify", "deny"):  # validate before building any client
        raise ValueError(f"unknown action {action!r}")
    c = _c(client)
    mod = ids.mod_id()
    T = config.TABLES
    mo_item = {"Put": {
        "TableName": T["T_MO"],
        "Item": {"claim_id": _s(claim["claim_id"]), "decided": {"BOOL": True},
                 "final_decision": _s(action), "officer": _s(officer),
                 "decision_ref": _s(mod), "ts": _n(int(time.time()))},
        "ConditionExpression": "attribute_not_exists(decided)"}}
    if action == "deny":
        if not reason:
            raise ValueError("reason is required to deny")
        mo_item["Put"]["Item"]["reason"] = _s(reason)
        claim_check = {"ConditionCheck": {
            "TableName": T["T_LEDGER"], "Key": {"pk": _s(f"claim#{claim['claim_id']}")},
            "ConditionExpression": "attribute_not_exists(approved) OR approved = :false",
            "ExpressionAttributeValues": {":false": {"BOOL": False}}}}
        log = {"Put": {  # 2: a deny writes a decisions-log row too
            "TableName": T["T_DECISIONS"],
            "Item": {"decision_id": _s(_decision_id()), "kind": _s("mo-deny"),
                     "approval_id": _s(mod), "claim_id": _s(claim["claim_id"]),
                     "actor": _s(officer), "reason": _s(reason), "session_id": _s("mo"),
                     "ts": _n(int(time.time()))},
            "ConditionExpression": "attribute_not_exists(decision_id)"}}
        _tx(c, [claim_check, mo_item, log], None, claim["claim_id"], _DENY_INDEX)
        return mod
    if amount is None:
        raise ValueError("amount is required for approve/modify")
    _precheck(amount, enforce_ceiling=False)
    mo_item["Put"]["Item"]["amount"] = _n(amount)
    if reason:
        mo_item["Put"]["Item"]["reason"] = _s(reason)
    _tx(c, _items(claim, amount, mod, officer, "mo", mo_item, enforce_ceiling=False,
                  kind=f"mo-{action}"), amount, claim["claim_id"])
    return mod
