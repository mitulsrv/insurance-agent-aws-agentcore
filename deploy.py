"""Create the Cashless backend on AWS with plain boto3. No CDK, no CloudFormation.

    .venv/bin/python deploy.py

Creates, in us-east-1:
  - 7 DynamoDB tables (on-demand)
  - 7 tool Lambdas, each with its own least-privilege IAM role
  - a Cognito user pool with groups and an app client
  - a Bedrock guardrail (ingest scan and reply filter) with a version
  - the AgentCore Gateway role, the agent runtime role and the medical officer (MO) role
and merges every ID/ARN the later steps need into .env.local.

Safe to rerun: existing resources are reused, Lambda code and IAM policies are updated.
destroy.py removes everything this creates.
"""
import io
import json
import sys
import time
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from cashless import config  # noqa: E402
from seed.envfile import update_env  # noqa: E402

REGION = "us-east-1"
ENV_FILE = ROOT / ".env.local"
PREFIX = "Cashless"  # IAM role names: Cashless<Name>Role
POOL_NAME = "cashless-users"
GROUPS = ("hospital_desk", "insurer_staff", "desk_service")
LAMBDA_CODE = ("cashless", "tools")  # what the tool Lambdas import

PK = {"T_CLAIMS": "claim_id", "T_POLICIES": "policy_id", "T_LEDGER": "pk", "T_MO": "claim_id",
      "T_DECISIONS": "decision_id", "T_QUEUE": "claim_id", "T_SESSIONS": "session_id"}
GET, PUT, UPD = "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"
COND = "dynamodb:ConditionCheckItem"
# Never allowed for any Cashless role (explicit deny, rule i:no-delete).
DENY_ACTIONS = ["dynamodb:DeleteItem", "dynamodb:BatchWriteItem", "dynamodb:UpdateTable",
                "dynamodb:DeleteTable"]

# tool -> {table: actions}. One role per tool, nothing more than it needs.
TOOLS = {
    "get_claim": {"T_CLAIMS": [GET], "T_SESSIONS": [GET]},
    "get_policy": {"T_CLAIMS": [GET], "T_POLICIES": [GET], "T_SESSIONS": [GET]},
    "check_eligibility": {"T_CLAIMS": [GET], "T_POLICIES": [GET], "T_SESSIONS": [GET]},
    "get_remaining_si": {"T_CLAIMS": [GET], "T_LEDGER": [GET], "T_SESSIONS": [GET]},
    "approve_preauth": {"T_CLAIMS": [GET], "T_POLICIES": [GET], "T_SESSIONS": [GET],
                        "T_LEDGER": [GET, UPD], "T_DECISIONS": [PUT], "T_MO": [GET, COND]},
    "escalate": {"T_QUEUE": [UPD], "T_DECISIONS": [PUT], "T_MO": [GET], "T_LEDGER": [GET],
                 "T_CLAIMS": [GET], "T_SESSIONS": [GET]},
    "request_documents": {"T_DECISIONS": [PUT], "T_CLAIMS": [GET, UPD], "T_SESSIONS": [GET],
                          "T_MO": [GET], "T_LEDGER": [GET], "T_QUEUE": [GET]},
}
# Extra conditions on a tool's WRITE statement for a table.
WRITE_CONDITIONS = {
    # request_documents may update only these claim attributes (never the amount).
    ("request_documents", "T_CLAIMS"): {
        "ForAllValues:StringEquals": {"dynamodb:Attributes": ["claim_id", "docs_due", "docs_requested"]},
        "StringEqualsIfExists": {"dynamodb:ReturnValues": ["NONE", "UPDATED_OLD", "UPDATED_NEW"]},
        "Null": {"dynamodb:Attributes": "false"}},
    # escalate's queue upsert may never read the item back through a write.
    ("escalate", "T_QUEUE"): {
        "StringEqualsIfExists": {"dynamodb:ReturnValues": ["NONE", "UPDATED_OLD", "UPDATED_NEW"]}},
}
MO_GRANTS = {"T_MO": [GET, PUT], "T_CLAIMS": [GET, UPD], "T_QUEUE": [GET, UPD],
             "T_LEDGER": [GET, UPD, COND], "T_DECISIONS": [PUT], "T_POLICIES": [GET],
             "T_SESSIONS": [GET]}


def camel(s: str) -> str:
    return "".join(p.capitalize() for p in s.split("_"))


def env_key(camel_name: str) -> str:
    """ApprovePreauth -> APPROVE_PREAUTH"""
    out = ""
    for i, ch in enumerate(camel_name):
        out += ("_" if i and ch.isupper() else "") + ch.upper()
    return out


def log(msg: str) -> None:
    print(f"  {msg}", flush=True)


# ------------------------------------------------------------------ IAM

def table_arn(account: str, key: str) -> str:
    return f"arn:aws:dynamodb:{REGION}:{account}:table/{config.TABLES[key]}"


def table_statements(account: str, grants: dict, tool: str | None = None) -> list[dict]:
    out = []
    for key, actions in grants.items():
        arn = table_arn(account, key)
        cond = WRITE_CONDITIONS.get((tool, key))
        if cond:
            writes = [a for a in actions if a in (PUT, UPD)]
            reads = [a for a in actions if a not in writes]
            if reads:
                out.append({"Effect": "Allow", "Action": reads, "Resource": arn})
            out.append({"Effect": "Allow", "Action": writes, "Resource": arn, "Condition": cond})
        else:
            out.append({"Effect": "Allow", "Action": actions, "Resource": arn})
    return out


def policy_doc(statements: list[dict]) -> dict:
    deny = {"Effect": "Deny", "Action": DENY_ACTIONS, "Resource": "*"}
    return {"Version": "2012-10-17", "Statement": statements + [deny]}


def trust(principal: dict, condition: dict | None = None) -> dict:
    stmt = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [stmt]}


def ensure_role(iam, name: str, trust_doc: dict, statements: list[dict]) -> str:
    role_name = f"{PREFIX}{name}Role"
    try:
        arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
        iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=json.dumps(trust_doc))
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise
        arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust_doc),
                              Description="Cashless demo")["Role"]["Arn"]
    iam.put_role_policy(RoleName=role_name, PolicyName="least-privilege",
                        PolicyDocument=json.dumps(policy_doc(statements)))
    log(f"role {role_name}")
    return arn


# ------------------------------------------------------------------ DynamoDB

def ensure_tables(ddb) -> None:
    existing = set(ddb.list_tables()["TableNames"])
    for key, name in config.TABLES.items():
        if name in existing:
            log(f"table {name} (exists)")
            continue
        ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                         KeySchema=[{"AttributeName": PK[key], "KeyType": "HASH"}],
                         AttributeDefinitions=[{"AttributeName": PK[key], "AttributeType": "S"}])
        log(f"table {name} (created)")
    for name in config.TABLES.values():
        ddb.get_waiter("table_exists").wait(TableName=name)


# ------------------------------------------------------------------ Lambda

def lambda_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for top in LAMBDA_CODE:
            for path in sorted((ROOT / top).rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts:
                    z.write(path, path.relative_to(ROOT).as_posix())
    return buf.getvalue()


def ensure_function(lam, name: str, handler: str, role_arn: str, env: dict, code: bytes) -> str:
    fn = f"cashless-{name.lower()}"
    cfg = dict(Runtime="python3.12", Handler=handler, Role=role_arn, Timeout=30,
               Environment={"Variables": env})
    try:
        lam.get_function(FunctionName=fn)
        lam.update_function_code(FunctionName=fn, ZipFile=code)
        lam.get_waiter("function_updated_v2").wait(FunctionName=fn)
        arn = lam.update_function_configuration(FunctionName=fn, **cfg)["FunctionArn"]
        log(f"lambda {fn} (updated)")
        return arn
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(12):  # a brand-new IAM role takes a few seconds to become usable
        try:
            arn = lam.create_function(FunctionName=fn, Code={"ZipFile": code}, **cfg)["FunctionArn"]
            log(f"lambda {fn} (created)")
            return arn
        except ClientError as e:
            if e.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 11:
                raise
            time.sleep(10)
    raise RuntimeError("unreachable")


# ------------------------------------------------------------------ Cognito

def ensure_user_pool(cog) -> tuple[str, str]:
    pool_id = None
    for page in cog.get_paginator("list_user_pools").paginate(MaxResults=60):
        for p in page["UserPools"]:
            if p["Name"] == POOL_NAME:
                pool_id = p["Id"]
    if pool_id:
        log(f"user pool {POOL_NAME} (exists)")
    else:
        pool_id = cog.create_user_pool(
            PoolName=POOL_NAME,
            AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
            Schema=[{"Name": a, "AttributeDataType": "String", "Mutable": True}
                    for a in ("hospital_id", "tenant_id")],
        )["UserPool"]["Id"]
        log(f"user pool {POOL_NAME} (created)")
    have = {g["GroupName"] for g in cog.list_groups(UserPoolId=pool_id)["Groups"]}
    for g in GROUPS:
        if g not in have:
            cog.create_group(UserPoolId=pool_id, GroupName=g)
    clients = cog.list_user_pool_clients(UserPoolId=pool_id, MaxResults=60)["UserPoolClients"]
    client_id = next((c["ClientId"] for c in clients if c["ClientName"] == "cashless-desk"), None)
    if not client_id:
        client_id = cog.create_user_pool_client(
            UserPoolId=pool_id, ClientName="cashless-desk", GenerateSecret=False,
            ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_USER_SRP_AUTH",
                               "ALLOW_REFRESH_TOKEN_AUTH"],
        )["UserPoolClient"]["ClientId"]
    return pool_id, client_id


# ------------------------------------------------------------------ Bedrock guardrails

def guardrail_spec(path: Path, denied_words: bool = False) -> dict:
    spec = {k: v for k, v in json.loads(path.read_text()).items() if not k.startswith("_")}
    if denied_words:  # soft-denial words, checked on the agent's OUTPUT only
        spec["wordPolicyConfig"] = {"wordsConfig": [
            {"text": w, "inputEnabled": False, "outputEnabled": True, "outputAction": "BLOCK"}
            for w in config.DENIED_WORDS]}
    return spec


def ensure_guardrail(bedrock, spec: dict) -> tuple[str, str, str]:
    """Returns (id, arn, version). An existing guardrail of the same name is updated."""
    found = None
    for page in bedrock.get_paginator("list_guardrails").paginate():
        for g in page["guardrails"]:
            if g["name"] == spec["name"]:
                found = g
    if found:
        gid, arn = found["id"], found["arn"]
        bedrock.update_guardrail(guardrailIdentifier=gid, **spec)
    else:
        r = bedrock.create_guardrail(**spec)
        gid, arn = r["guardrailId"], r["guardrailArn"]
    version = bedrock.create_guardrail_version(guardrailIdentifier=gid, description="cashless")["version"]
    log(f"guardrail {spec['name']} v{version}")
    return gid, arn, version


# ------------------------------------------------------------------ main

def deploy(session: boto3.Session | None = None, env_file: Path = ENV_FILE) -> dict:
    s = session or boto3.Session(region_name=REGION)
    account = s.client("sts").get_caller_identity()["Account"]
    iam, lam = s.client("iam"), s.client("lambda", region_name=REGION)
    out: dict[str, str] = {"AWS_REGION": REGION}

    print("DynamoDB tables")
    ensure_tables(s.client("dynamodb", region_name=REGION))

    print("Bedrock guardrail")
    bedrock = s.client("bedrock", region_name=REGION)
    agent = ROOT / "infra" / "agentcore"
    gid, _, gver = ensure_guardrail(bedrock, guardrail_spec(agent / "guardrail.json", denied_words=True))
    out.update(GUARDRAIL_ID=gid, GUARDRAIL_VERSION=gver, CASHLESS_GUARDRAIL_ID=gid,
               CASHLESS_GUARDRAIL_VERSION=gver)

    print("Tool Lambdas (one IAM role each)")
    code = lambda_zip()
    env = {**config.TABLES, "CASHLESS_CEILING": str(config.CEILING)}
    lambda_trust = trust({"Service": "lambda.amazonaws.com"})
    logs = {"Effect": "Allow", "Resource": "*",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}
    fn_arns = []
    for tool, grants in TOOLS.items():
        name = camel(tool)
        role = ensure_role(iam, name, lambda_trust,
                           table_statements(account, grants, tool) + [logs])
        arn = ensure_function(lam, name, f"tools.{tool}.handler", role, env, code)
        fn_arns.append(arn)
        out[f"{env_key(name)}_FN_ARN"] = arn
        out[f"{env_key(name)}_ROLE_ARN"] = role

    print("AgentCore roles")
    # Gateway: may invoke exactly the seven tool Lambdas.
    gw_trust = trust({"Service": "bedrock-agentcore.amazonaws.com"}, {
        "StringEquals": {"aws:SourceAccount": account},
        "ArnLike": {"aws:SourceArn": f"arn:aws:bedrock-agentcore:{REGION}:{account}:gateway/*"}})
    out["GATEWAY_ROLE_ARN"] = ensure_role(iam, "Gateway", gw_trust, [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arns},
        # The Gateway reads its policy engine and asks it to authorise each tool call.
        # GetPolicyEngine is confirmed by the CreateGateway error; the two authorize actions
        # are what the engine uses per call (UNVERIFIED names).
        {"Effect": "Allow",
         "Action": ["bedrock-agentcore:GetPolicyEngine", "bedrock-agentcore:AuthorizeAction",
                    "bedrock-agentcore:PartiallyAuthorizeActions"],
         "Resource": [f"arn:aws:bedrock-agentcore:{REGION}:{account}:policy-engine/*",
                      f"arn:aws:bedrock-agentcore:{REGION}:{account}:gateway/*"]}])
    # Agent runtime: the model and the Gateway only. No database access of any kind.
    out["AGENT_RUNTIME_ROLE_ARN"] = ensure_role(
        iam, "AgentRuntime", trust({"Service": "bedrock-agentcore.amazonaws.com"}), [
            {"Effect": "Allow", "Resource": "*",
             "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]},
            # The desk attaches the Gateway to each agent call; the agent signs with this role.
            {"Effect": "Allow", "Action": "bedrock-agentcore:InvokeGateway",
             "Resource": f"arn:aws:bedrock-agentcore:{REGION}:{account}:gateway/*"},
            # The harness keeps each conversation in its managed AgentCore memory and reads it
            # at the start of every turn (without ListEvents every turn fails).
            {"Effect": "Allow",
             "Action": ["bedrock-agentcore:ListEvents", "bedrock-agentcore:CreateEvent",
                        "bedrock-agentcore:GetEvent", "bedrock-agentcore:ListSessions",
                        "bedrock-agentcore:GetMemory", "bedrock-agentcore:RetrieveMemoryRecords",
                        "bedrock-agentcore:ListMemoryRecords"],
             "Resource": f"arn:aws:bedrock-agentcore:{REGION}:{account}:memory/*"},
            # Logs, plus traces and metrics the harness exports (a 403 here is noisy, not fatal).
            {"Effect": "Allow", "Resource": "*",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                        "logs:DescribeLogStreams", "xray:PutTraceSegments",
                        "xray:PutTelemetryRecords", "xray:GetSamplingRules",
                        "xray:GetSamplingTargets", "cloudwatch:PutMetricData"]}])

    print("Medical officer role")
    out["MO_ROLE_ARN"] = ensure_role(iam, "Mo", trust({"AWS": f"arn:aws:iam::{account}:root"}),
                                     table_statements(account, MO_GRANTS))

    print("Cognito")
    pool_id, client_id = ensure_user_pool(s.client("cognito-idp", region_name=REGION))
    out.update(USER_POOL_ID=pool_id, USER_POOL_CLIENT_ID=client_id)

    update_env(env_file, out)
    print(f"\nDone. Wrote {len(out)} values to {env_file.name}.")
    return out


if __name__ == "__main__":
    deploy()
