"""Rule-ID registry (spec 13.2, 14.6). Form: <layer>:<slug>."""
import re
from dataclasses import dataclass


class UnknownRule(KeyError):
    """Raised when a rule ID is neither registered nor a known alias."""


@dataclass(frozen=True)
class Rule:
    id: str
    layer: str
    plain: str


def _r(rid: str, plain: str) -> tuple[str, Rule]:
    return rid, Rule(rid, rid.split(":", 1)[0], plain)


RULES: dict[str, Rule] = dict([
    _r("g:prompt-attack", "A document or message contained text that tries to give the agent instructions."),
    _r("gp:prompt-attack-tool-input", "A tool input contained text that tries to give the agent instructions."),
    _r("c:ceiling", "The requested amount is above the auto-approval ceiling."),
    _r("c:forbid-approve-insurer-staff", "Insurer staff are not allowed to approve through the agent."),
    _r("c:default-deny", "No policy allows this caller to use this tool, so the call was refused by default."),
    _r("c:service-escalate-only", "The desk backend's service identity may only escalate; every other tool is closed to it."),
    _r("gp:pii-mask-escalate", "Personal data in an escalation brief or questions was masked; the escalation still went through."),
    _r("t:approve-once-per-session", "This claim was already sent for approval once in this session."),
    _r("c:decided-claim-tools", "This claim was already decided by a medical officer, so its tools are closed."),
    _r("t:lookup-before-approve", "The policy was not looked up and eligibility not checked in this session before approving."),
    _r("l:check-0-session-binding", "The claim is not the one this session is bound to."),
    _r("l:check-1", "The caller's hospital does not own this claim."),
    _r("l:check-2", "The amount to approve does not equal the requested amount."),
    _r("l:check-3", "Eligibility is in question: a waiting period, pre-existing condition or exclusion may apply."),
    _r("l:check-4", "The payable amount differs from the requested amount (co-pay or sub-limit gap)."),
    _r("l:check-5", "A guardrail flag was raised on a document for this claim."),
    _r("l:check-6", "The requested amount is above the auto-approval ceiling."),
    _r("l:check-7a-si", "The remaining sum insured is too low for this amount."),
    _r("l:check-7b-already-approved", "This claim has already been approved."),
    _r("l:check-7c-admission-ceiling", "Approvals for this admission would go above the ceiling."),
    _r("l:check-7d-mo-decided", "A medical officer has already decided this claim."),
    _r("l:decided-claim-tools", "This claim was already decided, so write tools are closed (checked in the Lambda)."),
    _r("l:identity", "The caller's trusted session could not be resolved, so the tool refused to run."),
    _r("l:invalid-input", "A tool input did not match the tool's schema (for example a non-integer amount or an extra field)."),
    _r("l:missing-received-at", "The claim has no valid received time, so a document deadline cannot be set; refer it instead."),
    _r("l:claim-not-found", "The bound claim or its policy record could not be found."),
    _r("i:final-decision-write", "Only the medical officer role may write a final decision."),
    _r("i:no-delete", "No non-admin role may delete ledger or decision items (explicit IAM deny)."),
    _r("out:soft-denial", "The reply contained wording that sounds like a denial."),
    _r("out:medical-advice", "The reply contained medical advice or a clinical judgement."),
    _r("sla:docs-timeout", "Requested documents did not arrive in time, so the claim goes to a medical officer."),
    _r("sla:docs-timeout-unavailable", "The documents timeout could not be scheduled, so the claim goes to a medical officer."),
    _r("sla:noop-decided", "The timeout fired after a medical officer had already decided; nothing to do."),
    _r("sys:no-decision", "The turn ended without a decision, so the backend escalated."),
    _r("sys:escalate-fallback", "The agent's escalation was blocked, so the backend escalated without a brief."),
    _r("sys:escalate-failed", "The escalation itself failed."),
    _r("sys:reply-filter-outage", "The reply filter (guardrail) was unavailable, so the backend escalated."),
    _r("sys:request-documents-failed", "The document request could not be recorded."),
    _r("sys:tool-failed", "A tool failed unexpectedly, so nothing was decided."),
    _r("i:intake-invalid", "The claim form had missing or invalid fields, so no claim was created."),
    _r("i:intake-no-identity", "The caller's hospital could not be resolved from the trusted identity, so no claim was created."),
    _r("l:intake-duplicate-admission", "A claim for this admission already exists, so no second claim was created."),
    _r("sys:intake-throttled", "The claim store was busy, so no claim was created. Try again."),
    _r("sys:ledger-duplicate-decision", "The decision log refused a duplicate decision ID, so nothing was approved."),
    _r("sys:ledger-throttled", "The ledger was busy, so nothing was approved. Try again."),
    _r("sys:ledger-unmapped-cancellation", "The ledger refused the approval for an unrecognised reason, so nothing was approved."),
])

INCONCLUSIVE_EXTRA = frozenset({"policy:unresolved"})

_ALIASES: dict[str, str] = {
    "ceiling": "c:ceiling",
    "escalate_failed": "sys:escalate-failed",
    "ingest:prompt-attack": "g:prompt-attack",
    "temporal:lookup-before-approve": "t:lookup-before-approve",
}


def policy_name(rule_id: str) -> str:
    """Name a Policy-engine policy after its rule ID: 'c:forbid-x' -> 'c__forbid_x'.
    UNVERIFIED(probe-e): assumes policy names allow only [A-Za-z0-9_]; the name is what a denial may carry."""
    layer, _, slug = rule_id.partition(":")
    return f"{layer}__{slug.replace('-', '_')}"


_POLICY_NAMES = {policy_name(r): r for r in RULES}


def canonical(rule_id: str) -> str:
    """Return the canonical ID for a registered ID, a known alias or a policy name."""
    if rule_id in RULES or rule_id in INCONCLUSIVE_EXTRA:
        return rule_id
    if rule_id in _ALIASES:
        return _ALIASES[rule_id]
    if rule_id in _POLICY_NAMES:
        return _POLICY_NAMES[rule_id]
    base, sep, label = rule_id.rpartition("__")  # '<policy_name>__<label>' for a multi-statement rule
    if sep and base in _POLICY_NAMES and re.fullmatch(r"[a-z0-9]+", label):
        return _POLICY_NAMES[base]
    prefix, _, rest = rule_id.partition(":")
    if rest:
        if prefix == "lambda" and f"l:{rest}" in RULES:
            return f"l:{rest}"
        if prefix == "policy" and f"c:{rest}" in RULES:
            return f"c:{rest}"
        if prefix == "policy" and (rest in RULES or rest in _POLICY_NAMES):  # policy:<rule-id|policy name>
            return rest if rest in RULES else _POLICY_NAMES[rest]
    raise UnknownRule(rule_id)


def is_inconclusive(rule_id: str) -> bool:
    return rule_id.startswith("sys:") or rule_id in INCONCLUSIVE_EXTRA
