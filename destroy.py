"""Delete everything agentcore.py and deploy.py created. Deletes all demo data.

    .venv/bin/python destroy.py
"""
import sys
import time

import boto3
from botocore.exceptions import ClientError

import agentcore
import deploy
from cashless import config


def _gone(fn, *a, **kw) -> None:
    try:
        fn(*a, **kw)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code not in ("ResourceNotFoundException", "NoSuchEntity", "NoSuchEntityException"):
            raise


def destroy_agentcore(s: boto3.Session) -> None:
    """Harness, then policies, targets, Gateway and policy engine (each needs the next gone first)."""
    cp = s.client("bedrock-agentcore-control", region_name=deploy.REGION)
    for h in agentcore._all(cp, "list_harnesses", "harnesses"):
        if h["harnessName"] == agentcore.HARNESS_NAME:
            _gone(cp.delete_harness, harnessId=h["harnessId"])
            print(f"  harness {h['harnessName']}")
    engines = [e for e in agentcore._all(cp, "list_policy_engines", "policyEngines")
               if e["name"] == agentcore.ENGINE_NAME]
    for e in engines:
        for p in agentcore._all(cp, "list_policies", "policies", policyEngineId=e["policyEngineId"]):
            _gone(cp.delete_policy, policyEngineId=e["policyEngineId"], policyId=p["policyId"])
            print(f"  policy {p['name']}")
    for g in agentcore._all(cp, "list_gateways", "items"):
        if g["name"] != agentcore.GATEWAY_NAME:
            continue
        for t in agentcore._all(cp, "list_gateway_targets", "items", gatewayIdentifier=g["gatewayId"]):
            _gone(cp.delete_gateway_target, gatewayIdentifier=g["gatewayId"], targetId=t["targetId"])
            print(f"  target {t['name']}")
        _wait_gone(lambda: agentcore._all(cp, "list_gateway_targets", "items", gatewayIdentifier=g["gatewayId"]))
        _gone(cp.delete_gateway, gatewayIdentifier=g["gatewayId"])
        print(f"  gateway {g['name']}")
    for e in engines:
        _wait_gone(lambda: agentcore._all(cp, "list_policies", "policies", policyEngineId=e["policyEngineId"]))
        _wait_gone(lambda: [g for g in agentcore._all(cp, "list_gateways", "items")
                            if g["name"] == agentcore.GATEWAY_NAME])
        _gone(cp.delete_policy_engine, policyEngineId=e["policyEngineId"])
        print(f"  policy engine {e['name']}")


def _wait_gone(listing, timeout: int = 300) -> None:
    start = time.time()
    while listing() and time.time() - start < timeout:
        time.sleep(5)


def destroy(session: boto3.Session | None = None) -> None:
    s = session or boto3.Session(region_name=deploy.REGION)
    destroy_agentcore(s)
    lam, iam = s.client("lambda", region_name=deploy.REGION), s.client("iam")

    for tool in deploy.TOOLS:
        fn = f"cashless-{deploy.camel(tool).lower()}"
        _gone(lam.delete_function, FunctionName=fn)
        print(f"  lambda {fn}")

    for name in [deploy.camel(t) for t in deploy.TOOLS] + ["Gateway", "AgentRuntime", "Mo"]:
        role = f"{deploy.PREFIX}{name}Role"
        _gone(iam.delete_role_policy, RoleName=role, PolicyName="least-privilege")
        _gone(iam.delete_role, RoleName=role)
        print(f"  role {role}")

    ddb = s.client("dynamodb", region_name=deploy.REGION)
    for name in config.TABLES.values():
        _gone(ddb.delete_table, TableName=name)
        print(f"  table {name}")

    cog = s.client("cognito-idp", region_name=deploy.REGION)
    for page in cog.get_paginator("list_user_pools").paginate(MaxResults=60):
        for p in page["UserPools"]:
            if p["Name"] == deploy.POOL_NAME:
                cog.delete_user_pool(UserPoolId=p["Id"])
                print(f"  user pool {p['Name']}")

    bedrock = s.client("bedrock", region_name=deploy.REGION)
    # cashless-pii-mask: created by earlier versions of deploy.py
    names = {deploy.guardrail_spec(deploy.ROOT / "infra" / "agentcore" / "guardrail.json")["name"],
             "cashless-pii-mask"}
    for page in bedrock.get_paginator("list_guardrails").paginate():
        for g in page["guardrails"]:
            if g["name"] in names:
                _gone(bedrock.delete_guardrail, guardrailIdentifier=g["id"])
                print(f"  guardrail {g['name']}")


if __name__ == "__main__":
    if input("This deletes every Cashless resource and all demo data. Type 'destroy': ") != "destroy":
        sys.exit("Cancelled.")
    destroy()
    print("Done.")
