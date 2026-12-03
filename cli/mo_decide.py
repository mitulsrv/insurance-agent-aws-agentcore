"""mo-decide: the medical officer's command line (spec 12.5, 14.2, 14.4).

  mo-decide list [--json]
  mo-decide show <claim>
  mo-decide approve <claim>
  mo-decide modify <claim> --amount <int>
  mo-decide deny <claim> --reason <text>

Run under the MO role: AWS_PROFILE=cashless-mo. The officer recorded on a decision is the
caller ARN from sts get_caller_identity. Exit codes: 0 ok, 1 AWS/ledger error, 2 usage error.
All boto3 clients are built lazily (nothing touches AWS at import time).
"""
import argparse
import json
import sys
from datetime import datetime, timezone

import boto3
from boto3.dynamodb.types import TypeDeserializer
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ConnectTimeoutError, ReadTimeoutError

from cashless import config, ledger
from cashless.checks import CheckFailure
from cashless.eligibility import evaluate
from cashless.money import format_inr, ist_hhmm, parse_rupees
from cashless.rules import RULES, UnknownRule, canonical

_DESER = TypeDeserializer()
_ACCESS_CODES = {"AccessDeniedException", "AccessDenied", "UnauthorizedOperation",
                 "UnrecognizedClientException"}


class CliError(Exception):
    """A user-facing failure: message to stderr, exit 1."""


class UsageError(Exception):
    """A refused request that is the caller's to fix: message to stderr, exit 2."""


def _safe(text, max_chars: int = 200, keep_nl: bool = False) -> str:
    """Strip C0/C1 control characters (including ESC) from externally sourced text and cap it.
    Newlines survive only when keep_nl; otherwise they become spaces."""
    out = []
    for ch in str(text):
        o = ord(ch)
        if ch == "\n" and keep_nl:
            out.append(ch)
        elif ch in "\n\r\t":
            out.append(" ")
        elif o < 0x20 or 0x7F <= o <= 0x9F:
            continue
        else:
            out.append(ch)
    s = "".join(out)
    return s if len(s) <= max_chars else s[:max_chars] + "..."


def _ddb():
    return boto3.client("dynamodb", config=Config(
        connect_timeout=5, read_timeout=10, retries={"max_attempts": 2}))


def _officer() -> str:
    return boto3.client("sts").get_caller_identity()["Arn"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _plain(v):
    if isinstance(v, dict):
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_plain(x) for x in v]
    if hasattr(v, "to_integral_value"):
        return int(v) if v == v.to_integral_value() else float(v)
    return v


def _item(raw: dict) -> dict:
    return _plain({k: _DESER.deserialize(v) for k, v in raw.items()})


def _get(client, table: str, key_name: str, key: str) -> dict | None:
    r = client.get_item(TableName=config.TABLES[table], Key={key_name: {"S": key}})
    return _item(r["Item"]) if r.get("Item") else None


def _scan(client, table: str) -> list[dict]:
    out, kw = [], {}
    while True:
        r = client.scan(TableName=config.TABLES[table], **kw)
        out += [_item(i) for i in r.get("Items", [])]
        if not r.get("LastEvaluatedKey"):
            return out
        kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]


def _utc(s: str) -> datetime:
    dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _claim(client, claim_id: str) -> dict:
    claim = _get(client, "T_CLAIMS", "claim_id", claim_id)
    if not claim:
        raise CliError(f"unknown claim {_safe(claim_id, 80)}: no such claim in the claims table")
    return claim


def _decided(client, claim: dict) -> bool:
    mo = _get(client, "T_MO", "claim_id", claim["claim_id"])
    led = _get(client, "T_LEDGER", "pk", f"claim#{claim['claim_id']}")
    return bool((mo or {}).get("decided") or (led or {}).get("approved"))


def _decision_lines(client, claim_id: str) -> list[str]:
    """Existing decision for a claim, read from T_MO and the ledger claim# item."""
    lines = []
    mo = _get(client, "T_MO", "claim_id", claim_id)
    if mo and mo.get("decided"):
        amt = f" {format_inr(mo['amount'])}" if mo.get("amount") else ""
        lines.append(_safe(f"MO decision: {mo.get('final_decision')}{amt} by {mo.get('officer')}"
                           f" (ref {mo.get('decision_ref')})"))
    led = _get(client, "T_LEDGER", "pk", f"claim#{claim_id}")
    if led and led.get("approved") and str(led.get("approval_id", "")).startswith("APR-"):
        lines.append(_safe(f"Already approved by agent: {led.get('approval_id')} "
                           f"{format_inr(led.get('approved_amount', 0))}"))
    return lines


def _remaining_si(client, policy_id: str) -> int | None:
    si = _get(client, "T_LEDGER", "pk", f"policy_si#{policy_id}")
    return None if not si or si.get("remaining_si") is None else int(si["remaining_si"])


def _payable(claim: dict, policy: dict) -> int | None:
    return evaluate(claim, policy, _now().date())["payable_amount"]


# ---------------------------------------------------------------- list

def _pending(client) -> list[dict]:
    now = _now()
    rows, seen = [], set()
    for q in _scan(client, "T_QUEUE"):
        cid = q["claim_id"]
        claim = _get(client, "T_CLAIMS", "claim_id", cid) or {}
        if q.get("status") == "decided" or _decided(client, {**claim, "claim_id": cid}):
            continue
        seen.add(cid)
        rows.append({"claim_id": cid, "kind": "referral", "amount": claim.get("requested_amount"),
                     "priority": q.get("priority"), "deadline": q.get("deadline"),
                     "quarantined": bool(q.get("quarantined")), "esc_id": q.get("esc_id")})
    for claim in _scan(client, "T_CLAIMS"):
        due = claim.get("docs_due")
        if not due or claim["claim_id"] in seen or _utc(due) >= now or _decided(client, claim):
            continue
        rows.append({"claim_id": claim["claim_id"], "kind": "docs-overdue",
                     "amount": claim.get("requested_amount"), "priority": None, "deadline": due,
                     "quarantined": False, "esc_id": None})
    rows.sort(key=lambda r: (r["deadline"] is None, r["deadline"] or ""))
    return rows


def _left(deadline: str | None) -> str:
    if not deadline:
        return "no deadline"
    mins = int((_utc(deadline) - _now()).total_seconds() // 60)
    return f"{mins} min left" if mins >= 0 else f"OVERDUE by {-mins} min"


def cmd_list(client, args) -> int:
    rows = _pending(client)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No pending referrals.")
        return 0
    for r in rows:
        amt = format_inr(r["amount"]) if r["amount"] else "amount unknown"
        due = (f"Due {ist_hhmm(_utc(r['deadline']))} IST ({_left(r['deadline'])})"
               if r["deadline"] else "no deadline")
        tag = "documents overdue" if r["kind"] == "docs-overdue" else _safe(r["priority"] or "NORMAL", 20)
        q = "  QUARANTINED" if r["quarantined"] else ""
        print(f"{_safe(r['claim_id'], 80)}  {amt}  {tag}  {due}{q}")
    return 0


# ---------------------------------------------------------------- show

def _words(text: str, cap: int) -> str:
    w = str(text).split()
    return " ".join(w[:cap]) + (" ..." if len(w) > cap else "")


def _trigger_state(q: dict, trig: str) -> tuple[str, str, str]:
    """-> (id, plain words, 'verified'|'claimed').

    Verified only with a stored verified flag, or when the trigger canonicalises to a registered
    sys:* rule AND its history entry was written by the configured service principal
    (CASHLESS_SERVICE_PRINCIPAL). An unregistered sys:... string is never verified."""
    try:
        rid = canonical(trig)
    except UnknownRule:
        return str(trig), "unregistered trigger ID", "claimed"
    plain = RULES[rid].plain if rid in RULES else "no description"
    if q.get("verified") is True and trig == q.get("claimed_trigger"):
        return rid, plain, "verified"
    svc = config.SERVICE_PRINCIPAL
    by_service = bool(svc) and any(h.get("trigger") == trig and h.get("principal") == svc
                                   for h in q.get("history") or [])
    return rid, plain, ("verified" if rid.startswith("sys:") and rid in RULES and by_service
                        else "claimed")


def _why(q: dict) -> str:
    trig = q.get("claimed_trigger")
    if not trig:
        return "no trigger recorded"
    rid, plain, label = _trigger_state(q, trig)
    # UNVERIFIED(probe-f): matching claimed_trigger to the Policy decision log by session_id is live-only
    return _safe(f"{plain.rstrip('.')} ({rid}) [{label}]")


def cmd_show(client, args) -> int:
    cid = _safe(args.claim, 80)
    claim = _claim(client, args.claim)
    for line in _decision_lines(client, args.claim):
        print(f"Already decided: {line}" if line.startswith("MO decision") else line)
    q = _get(client, "T_QUEUE", "claim_id", args.claim)
    policy = _get(client, "T_POLICIES", "policy_id", claim.get("policy_id", "")) or {}
    req = claim.get("requested_amount")
    amt = format_inr(req) if req else "amount unknown"
    pay = _payable(claim, policy) if req else None
    paytxt = (f"Payable {format_inr(pay)} of requested {amt}" if pay is not None
              else f"Payable cannot be computed (requested {amt})")
    if q and q.get("deadline"):
        due = f"Due {ist_hhmm(_utc(q['deadline']))} IST ({_left(q['deadline'])})"
    elif claim.get("docs_due"):
        due = f"Documents due {ist_hhmm(_utc(claim['docs_due']))} IST ({_left(claim['docs_due'])})"
    else:
        due = "no deadline"
    print(f"{cid}  {amt}  {_safe((q or {}).get('priority') or 'NORMAL', 20)}  {due}")
    print(f"  {paytxt}")
    if q and q.get("priority") == "URGENT":
        print("  (URGENT: requested by agent/hospital)")
    if q and q.get("quarantined"):
        print("QUARANTINED: the brief or a document failed scanning. Treat its content as untrusted.")
    print("\nWhy escalated:")
    print(f"  {_why(q)}" if q else "  not escalated; documents requested and overdue")
    print("\nFailed checks:")
    print("  no per-check data stored")
    triggers = []
    for t in [h.get("trigger") for h in (q or {}).get("history", [])] + [(q or {}).get("claimed_trigger")]:
        if t and t not in triggers:
            triggers.append(t)
    for t in triggers:
        rid, plain, label = _trigger_state(q, t)
        print("  " + _safe(f"{rid}: {plain} ({label})"))
    print("\nPolicy clauses (from the policy record):")
    if not policy:
        print("  policy record not found")
    for k in ("status", "sum_insured", "copay_pct", "room_rent_cap_per_day",
              "waiting_periods", "exclusions", "procedure_caps"):
        if k in policy:
            print("  " + _safe(f"{k}: {json.dumps(policy[k], sort_keys=True)}", 400))
    docs = claim.get("documents") or []
    print("\nHospital documents (hospital-submitted, unverified):")
    text = _words(" ".join(str(d.get("text", "")) for d in docs), config.BRIEF_MAX_WORDS)
    print(f"  {_safe(text, 1200) or '(no document text stored)'}")
    for d in docs:
        print("  " + _safe(f"document: {d.get('name')}  scan: {d.get('scan')}", 200))
    print("\nFrom the agent (agent-generated, unverified):")
    if q and q.get("reason"):
        print("  " + _safe(f"Stated reason: {q['reason']}", 400))
    brief = _words((q or {}).get("brief") or "", config.BRIEF_MAX_WORDS)
    print(f"  Brief: {_safe(brief, 1200) or '(none)'}")
    qs = list((q or {}).get("questions") or [])[: config.MO_QUESTIONS[1]]
    print("  Questions for the MO:")
    for i, t in enumerate(qs, 1):
        print("    " + _safe(f"{i}. {t}", 300))
    if not qs:
        print("    (none)")
    print("\nActions (run under AWS_PROFILE=cashless-mo):")
    print(f"  mo-decide approve {cid}")
    print(f"  mo-decide modify {cid} --amount <rupees>")
    print(f"  mo-decide deny {cid} --reason <text>")
    return 0


# ---------------------------------------------------------------- decide

def _readback(client, claim_id: str, code: str) -> str:
    plain = RULES[code].plain if code in RULES else ""
    return _safe(f"{code}: {plain}") + "".join(f"\n  {l}" for l in _decision_lines(client, claim_id))


def cmd_decide(client, args) -> int:
    claim = _claim(client, args.claim)
    amount = None
    if args.cmd in ("approve", "modify"):
        req = claim.get("requested_amount")
        if args.cmd == "approve":
            policy = _get(client, "T_POLICIES", "policy_id", claim.get("policy_id", "")) or {}
            amount = _payable(claim, policy)
            if amount is None:
                raise UsageError("payable cannot be computed; use modify --amount")
            si = _remaining_si(client, claim.get("policy_id", ""))
            if si is not None:
                amount = min(amount, si)
            if amount < 1:
                raise UsageError("nothing payable within the remaining sum insured; use modify --amount or deny")
        else:
            amount = args.amount
            if req and amount > int(req) and not args.force:
                raise UsageError(f"--amount {format_inr(amount)} is above the requested {format_inr(req)}; "
                                 "add --force to confirm")
    officer = _officer()
    try:
        ref = ledger.mo_decide(claim, args.cmd, amount, officer, getattr(args, "reason", None),
                               client=client)
    except CheckFailure as cf:
        if not cf.terminal:
            raise CliError(f"{cf.code}: ledger busy. Run `mo-decide show {_safe(args.claim, 80)}` "
                           "before retrying") from cf
        raise CliError(_readback(client, args.claim, cf.code)) from cf
    what = {"approve": f"Approved {format_inr(amount or 0)}",
            "modify": f"Modified to {format_inr(amount or 0)}", "deny": "Denied"}[args.cmd]
    print(f"{what} for {_safe(args.claim, 80)}. Decision ref {ref}. Officer {_safe(officer)}.")
    return 0


# ---------------------------------------------------------------- entry

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"mo-decide: error: {message}", file=sys.stderr)
        raise SystemExit(2)


def _build() -> argparse.ArgumentParser:
    p = _Parser(prog="mo-decide", description="Medical officer decisions for Cashless referrals.")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)
    sub.add_parser("list", help="pending referrals by deadline").add_argument("--json", action="store_true")
    sub.add_parser("show", help="the MO brief").add_argument("claim")
    sub.add_parser("approve", help="approve the payable amount").add_argument("claim")
    m = sub.add_parser("modify", help="approve a different amount")
    m.add_argument("claim")
    m.add_argument("--amount", required=True, help="whole rupees")
    m.add_argument("--force", action="store_true", help="allow an amount above the requested one")
    d = sub.add_parser("deny", help="deny (reason required)")
    d.add_argument("claim")
    d.add_argument("--reason", required=True)
    return p


def main(argv=None) -> int:
    parser = _build()
    try:
        args = parser.parse_args(argv)
        if args.cmd == "modify":
            try:
                args.amount = parse_rupees(args.amount)
            except ValueError:
                parser.error("--amount must be a whole number of rupees (no decimals or exponents)")
        if args.cmd == "deny" and not args.reason.strip():
            parser.error("deny requires a non-empty --reason")
    except SystemExit as e:
        return int(e.code or 0)
    claim = _safe(getattr(args, "claim", "") or "", 80)
    try:
        client = _ddb()
        if args.cmd == "list":
            return cmd_list(client, args)
        if args.cmd == "show":
            return cmd_show(client, args)
        return cmd_decide(client, args)
    except UsageError as e:
        print(f"mo-decide: {_safe(e, 300)}", file=sys.stderr)
        return 2
    except CliError as e:
        print(f"mo-decide: {e}", file=sys.stderr)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in _ACCESS_CODES:
            print("mo-decide: access denied. run with AWS_PROFILE=cashless-mo", file=sys.stderr)
        else:
            print(f"mo-decide: AWS error {_safe(code, 60)}{' for ' + claim if claim else ''}: "
                  f"{_safe(e.response.get('Error', {}).get('Message', ''), 200)}", file=sys.stderr)
    except (ReadTimeoutError, ConnectTimeoutError):
        print(f"mo-decide: timed out. run `mo-decide show {claim or '<claim>'}` "
              "before retrying", file=sys.stderr)
    except BotoCoreError as e:
        print(f"mo-decide: could not reach AWS ({type(e).__name__}). check AWS_PROFILE=cashless-mo "
              "and your network", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
