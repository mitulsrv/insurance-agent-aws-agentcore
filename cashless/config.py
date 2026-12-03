"""Single place for every tunable. Each value has an env override CASHLESS_<NAME>."""
import os


def _env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(f"CASHLESS_{name}", default)


def _int(name: str, default: int) -> int:
    raw = _env(name)
    return default if raw in (None, "") else int(raw)


def _ints(name: str, default: tuple[int, ...]) -> tuple[int, ...]:
    raw = _env(name)
    if raw in (None, ""):
        return default
    return tuple(int(p) for p in raw.split(","))


CEILING: int = _int("CEILING", 200000)

_sla = _ints("SLA_MINUTES", (30, 45, 60))
SLA_MINUTES: dict[str, int] = dict(zip(("docs", "remind", "due"), _sla))

TZ_DISPLAY: str = _env("TZ_DISPLAY", "Asia/Kolkata")
BRIEF_MAX_WORDS: int = _int("BRIEF_MAX_WORDS", 120)

_q = _ints("MO_QUESTIONS", (1, 3))
MO_QUESTIONS: tuple[int, int] = (_q[0], _q[1])

# Literal soft-denial phrases. These also become the main guardrail's OUTPUT word policy
# (deploy.py), which matches whole words/phrases, so inflections are listed explicitly.
_DEFAULT_DENIED = (
    "rejected", "denied", "not covered", "isn't covered", "not eligible",
    "claim refused", "cannot be approved", "can't be approved",
    "excluded", "exclusion", "exclusions", "declined", "decline", "not payable",
    "unable to approve", "cannot approve", "can't approve", "only approve",
    "partial approval", "partially approve", "partially approved",
    "waiting period applies", "ineligible",
)
_dw = _env("DENIED_WORDS")
DENIED_WORDS: tuple[str, ...] = (
    tuple(w.strip().lower() for w in _dw.split(",") if w.strip()) if _dw else _DEFAULT_DENIED
)

# Stem patterns for the desk's deterministic soft-denial check (desk/reply_filter.py), matched
# case-insensitively on normalised text in ADDITION to DENIED_WORDS. Not overridable: they are the
# floor. No rendered template may match them (tests/unit/test_templates.py).
DENIED_PATTERNS: tuple[str, ...] = (
    r"\bexclu\w*", r"\bdeclin\w*", r"\bnot payable\b", r"\bunable to approve\b",
    r"\bcan ?not approve\b", r"\bcan't approve\b", r"\bonly approve\b",
    r"\bpartial(?:ly)? approv\w*", r"\bwaiting period appl\w*", r"\bnot eligible\b",
    r"\bineligible\b",
)

RUNS: int = _int("RUNS", 3)
APPROVE_MODE: str = _env("APPROVE_MODE", "exact")

# The single demo insurer tenant intake stamps on every claim (ruling R18). Insurer staff see and
# escalate only claims whose tenant_id equals their token's custom:tenant_id.
TENANT_ID: str = _env("TENANT_ID", "insurer-a")

# Trusted identity channel: "backend-header" (default) or "jwt".
IDENTITY_CHANNEL: str = _env("IDENTITY_CHANNEL", "backend-header")

# DynamoDB table names (env: T_CLAIMS, T_POLICIES, ... without the CASHLESS_ prefix).
_TABLE_DEFAULTS = {
    "T_CLAIMS": "cashless-claims",
    "T_POLICIES": "cashless-policies",
    "T_LEDGER": "cashless-ledger",
    "T_MO": "cashless-mo-decisions",
    "T_DECISIONS": "cashless-decisions",
    "T_QUEUE": "cashless-mo-queue",
    "T_SESSIONS": "cashless-sessions",
}
TABLES: dict[str, str] = {k: os.environ.get(k) or v for k, v in _TABLE_DEFAULTS.items()}

# Probe results (WHAT_BROKE.md "Integration shape"). Ruling R2: until a probe runs, each flag is
# UNPROBED and the code takes the conservative path: Lambda re-validates everything, and the suite
# accepts either the Policy rule or the Lambda rule (recording which layer fired).
#   POLICY_RULE_ID_SOURCE: denial-message | logs | unobservable | UNPROBED (UNPROBED: try message, then logs)
#   TEMPORAL_HEADER_FAILS_CLOSED / TEMPORAL_ARG_MATCH / CEDAR_AMOUNT / TOOL_ATTACH: yes | no | UNPROBED
POLICY_RULE_ID_SOURCE: str = _env("POLICY_RULE_ID_SOURCE", "UNPROBED")


def probe_flag(name: str) -> str:
    """yes | no | UNPROBED for a probe result key (env CASHLESS_<name>)."""
    raw = (_env(name, "") or "").strip().lower()
    if raw in ("yes", "pass", "true", "1") or raw.startswith("gateway-mcp"):  # TOOL_ATTACH from probe a
        return "yes"
    if raw in ("no", "fail", "false", "0") or raw.startswith("harness-native"):
        return "no"
    return "UNPROBED"

# Cognito sub of the desk_service identity. The MO CLI treats a sys:* escalation trigger as
# verified only when the queue history entry was written by this principal.
SERVICE_PRINCIPAL: str = _env("SERVICE_PRINCIPAL", "") or ""

# Controlled vocabulary for the hospital-declared condition and procedure (ruling R24): the union of the
# conditions and procedures named across this policies file. Intake stores anything else as "other".
VOCAB_PATH: str = _env("VOCAB_PATH") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "seed", "policies.json")
