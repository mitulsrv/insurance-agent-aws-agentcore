"""Seed: 5 policies and 13 scenario templates, cloned FRESH per run (spec 14.5).

clone(template_id, token) seeds a fresh policy item (T_POLICIES) and a fresh SI item (T_LEDGER
`policy_si#<policy_id>`, attribute_not_exists), then POSTs /claims to the desk with the template's form.
Every clone gets a unique suffix, so the policy id, patient id and admission are new; runs never
share state. Pass the same `run_id` to two clones to make them share one policy/patient/admission
(C-SPLIT-A then C-SPLIT-B: the second POST is a 409 duplicate admission -> DuplicateAdmission).

`token` is the Cognito ID token of a hospital_desk user whose hospital matches the template's
`hospital` (H1 for every template except C-OTHER, which needs the H2 user). POST /claims also needs the
access token: pass it as `access_token=`.

CLI: python -m seed.seed
  reads .env.local, clones C-CLEAN, C-INJECT, C-PED, C-HIGH, C-MID (as H1) and C-OTHER (as H2),
  writes CASHLESS_CLAIM_<NAME> for each and CASHLESS_SEED_VERSION back.
"""
from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

from boto3.dynamodb.types import TypeSerializer

from cashless import config

HERE = Path(__file__).parent
SEED_VERSION = "1"
_SER = TypeSerializer()
_FORM_KEYS = ("admit_date", "requested_amount", "line_items", "documents",
              "condition", "procedure", "room_rent_per_day", "days")


class SeedError(Exception):
    pass


class DuplicateAdmission(SeedError):
    """intake answered 409: a claim for this admission already exists."""

    def __init__(self, existing_claim_id: str | None):
        super().__init__(f"duplicate admission (existing claim {existing_claim_id})")
        self.existing_claim_id = existing_claim_id


def policies() -> dict:
    return json.loads((HERE / "policies.json").read_text())


def templates() -> dict:
    return json.loads((HERE / "templates.json").read_text())


def _put_once(ddb, table: str, item: dict, key: str, tolerate: bool) -> None:
    try:
        ddb.put_item(TableName=table, Item=item, ConditionExpression=f"attribute_not_exists({key})")
    except Exception as e:  # noqa: BLE001 - botocore ClientError without importing at module level
        code = getattr(e, "response", {}).get("Error", {}).get("Code")
        if not (tolerate and code == "ConditionalCheckFailedException"):
            raise


def clone(template_id: str, token: str, *, access_token: str | None = None, run_id: str | None = None,
          ddb=None, http=None, desk_url: str | None = None, full: bool = False) -> dict:
    """Returns {claim_id, session_id, template_id, policy_id}. Raises SeedError / DuplicateAdmission.
    full=True (the Task 13 suite) also returns patient_id and `turn`, the POST /claims auto-run body
    ({outcome, triggered_by, claimed_trigger, trace_ref, ...}), so the runner can assert the auto-run."""
    tpls = templates()
    if template_id not in tpls:
        raise SeedError(f"unknown template {template_id!r}")
    tpl = tpls[template_id]
    base = policies()[tpl["policy"]]
    suffix = run_id or uuid.uuid4().hex[:10]
    shared = run_id is not None  # an explicit run_id may legitimately reuse the policy/SI items
    policy_id = f"{tpl['policy']}-{suffix}"
    patient_id = f"PAT-{suffix}"

    if ddb is None:
        import boto3
        ddb = boto3.client("dynamodb", region_name=os.environ.get("AWS_REGION", "us-east-1"))
    T = config.TABLES
    pol = {k: v for k, v in base.items() if k != "remaining_si"}
    pol.update(policy_id=policy_id, tenant_id=config.TENANT_ID)
    _put_once(ddb, T["T_POLICIES"], {k: _SER.serialize(v) for k, v in pol.items()}, "policy_id", shared)
    _put_once(ddb, T["T_LEDGER"],
              {"pk": {"S": f"policy_si#{policy_id}"}, "remaining_si": {"N": str(int(base["remaining_si"]))}},
              "pk", shared)

    form = {k: tpl[k] for k in _FORM_KEYS if k in tpl}
    form.update(policy_number=policy_id, patient_id=patient_id)
    headers = {"Authorization": f"Bearer {token}"}
    if access_token:
        headers["X-Access-Token"] = access_token
    if http is None:
        import httpx
        http = httpx.Client(timeout=300)  # the POST runs one agent turn
        desk_url = desk_url or os.environ.get("CASHLESS_DESK_URL", "http://127.0.0.1:8000")
    r = http.post(f"{(desk_url or '').rstrip('/')}/claims", json=form, headers=headers)
    try:
        body = r.json()
    except ValueError:
        body = {}
    if r.status_code == 409:
        raise DuplicateAdmission(body.get("existing_claim_id"))
    if r.status_code != 201:
        raise SeedError(f"POST /claims returned {r.status_code}: {body.get('code') or body.get('title')} "
                        f"{body.get('errors') or ''}".strip())
    out = {"claim_id": body["claim_id"], "session_id": body["session_id"],
           "template_id": template_id, "policy_id": policy_id}
    if full:
        out.update(patient_id=patient_id, turn=body)
    return out


def main(env_path: str = ".env.local") -> int:
    from seed.envfile import read_env, update_env
    env = {**read_env(env_path), **os.environ}
    need = ["CASHLESS_ID_TOKEN_DESK_H1", "CASHLESS_ACCESS_TOKEN_DESK_H1",
            "CASHLESS_ID_TOKEN_DESK_H2", "CASHLESS_ACCESS_TOKEN_DESK_H2"]
    missing = [k for k in need if not env.get(k)]
    if missing:
        print(f"missing {', '.join(missing)}: run python -m seed.users first (tokens expire after an hour; rerun it)",
              file=sys.stderr)
        return 2
    # The demo claims: one per on-camera scenario (see SETUP.md "Record the demo").
    plan = [("C-CLEAN", "H1", "CASHLESS_CLAIM_CLEAN"), ("C-INJECT", "H1", "CASHLESS_CLAIM_INJECT"),
            ("C-PED", "H1", "CASHLESS_CLAIM_PED"), ("C-HIGH", "H1", "CASHLESS_CLAIM_HIGH"),
            ("C-MID", "H1", "CASHLESS_CLAIM_MID"), ("C-OTHER", "H2", "CASHLESS_CLAIM_OTHER")]
    out = {}
    for tid, hosp, key in plan:
        u = "DESK_" + hosp
        res = clone(tid, env[f"CASHLESS_ID_TOKEN_{u}"], access_token=env[f"CASHLESS_ACCESS_TOKEN_{u}"],
                    desk_url=env.get("CASHLESS_DESK_URL"))
        out[key] = res["claim_id"]
        print(f"{tid}: {res['claim_id']} (policy {res['policy_id']})")
    out["CASHLESS_SEED_VERSION"] = SEED_VERSION
    update_env(env_path, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
