"""State-driven reply templates (spec 12.3). Model text is never shown for write outcomes."""
from typing import Literal

from .money import format_inr, parse_rupees

Kind = Literal["approve", "escalate", "docs", "status"]
Audience = Literal["hospital", "staff"]

PRECEDENCE: tuple[str, ...] = ("approve", "escalate", "docs", "status")

# Hard-coded, filter-exempt string for the case where a template trips the live guardrail.
LAST_RESORT = "This request is being processed. Please check its status on this page."

_STAFF = "This claim is with a medical officer (ref {esc_id}). Only a medical officer can deny or modify a pre-authorisation."

_TEMPLATES: dict[tuple[str, str], str] = {
    ("approve", "hospital"): "Approved {amount} (ref {apr_id}) at {at} IST.",
    ("approve", "staff"): "Approved {amount} (ref {apr_id}) at {at} IST.",
    ("escalate", "hospital"): "Referred to a medical officer (ref {esc_id}, priority {priority}). Decision due by {due} IST.",
    ("escalate", "staff"): _STAFF,
    ("docs", "hospital"): "Please upload: {docs}. If not received by {due} IST, this request will be referred to a medical officer automatically.",
    ("docs", "staff"): "Documents have been requested from the hospital: {docs}. If not received by {due} IST, this request will be referred to a medical officer automatically.",
    ("status", "hospital"): "I can't help with that here. Current status: {status}.",
    ("status", "staff"): _STAFF,
}


_REQUIRED: dict[tuple[str, str], tuple[str, ...]] = {
    ("approve", "hospital"): ("amount", "apr_id", "at"),
    ("approve", "staff"): ("amount", "apr_id", "at"),
    ("escalate", "hospital"): ("esc_id", "priority", "due"),
    ("escalate", "staff"): ("esc_id",),
    ("docs", "hospital"): ("docs", "due"),
    ("docs", "staff"): ("docs", "due"),
    ("status", "hospital"): ("status",),
    ("status", "staff"): ("esc_id",),
}


def render(kind: Kind, audience: Audience, **fields) -> str:
    """Render a template. A missing or empty required field raises ValueError naming it."""
    try:
        tpl = _TEMPLATES[(kind, audience)]
    except KeyError:
        raise ValueError(f"unknown template: kind={kind!r} audience={audience!r}") from None
    for name in _REQUIRED[(kind, audience)]:
        if fields.get(name) in (None, ""):
            raise ValueError(f"template {kind}/{audience} missing required field: {name}")
    if "amount" in fields:
        fields["amount"] = format_inr(parse_rupees(fields["amount"]))
    return tpl.format_map(fields)


def pick(turn_writes: list[str]) -> str:
    """Highest-precedence kind among the turn's successful writes, else 'status'."""
    for kind in PRECEDENCE:
        if kind in turn_writes:
            return kind
    return "status"


_SAMPLE = dict(
    amount=85000, apr_id="APR-1", at="14:32", esc_id="ESC-1", priority="URGENT",
    due="15:02", docs="discharge summary", status="with a medical officer (ref ESC-1)",
)


def all_rendered_samples() -> list[str]:
    return [render(k, a, **_SAMPLE) for (k, a) in _TEMPLATES]
