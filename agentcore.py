"""Create the AgentCore side of Cashless with plain boto3 (no AWS CLI, no CDK).

    .venv/bin/python agentcore.py            # create everything (safe to rerun)
    .venv/bin/python agentcore.py enforce    # switch the Policy engine to ENFORCE
    .venv/bin/python agentcore.py logonly    # switch it back to LOG_ONLY

Run deploy.py first: this reads the role and Lambda ARNs it wrote to .env.local, plus
CASHLESS_MODEL_ID, which you add by hand.

Creates, in order (the API validates policies against the Gateway's tools, so policies come last):
  1. policy engine  cashless_policy
  2. Gateway        cashless-gateway (IAM auth, policy engine in LOG_ONLY)
  3. 7 targets      one per tool Lambda; each forwards the x-cashless-session header
  4. Cedar policies tool allow-list and the approval ceiling
  5. harness        cashless_agent (model + system prompt; the desk attaches the Gateway per call)
and writes POLICY_ENGINE_*, GATEWAY_*, HARNESS_* to .env.local.
"""
import sys
import time
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from cashless import config, rules  # noqa: E402
from seed.envfile import read_env, update_env  # noqa: E402
from tools.schemas import SCHEMAS  # noqa: E402

REGION = "us-east-1"
ENV_FILE = ROOT / ".env.local"
ENGINE_NAME = "cashless_policy"
GATEWAY_NAME = "cashless-gateway"
HARNESS_NAME = "cashless_agent"
SESSION_HEADER = "x-cashless-session"  # the desk sets it per call; Lambda resolves the user from it
PROMPT_FILE = ROOT / "infra" / "agentcore" / "system_prompt.md"

# tool -> the deploy.py env key of its Lambda ARN
TOOL_FN = {"get_claim": "GET_CLAIM_FN_ARN", "get_policy": "GET_POLICY_FN_ARN",
           "check_eligibility": "CHECK_ELIGIBILITY_FN_ARN",
           "get_remaining_si": "GET_REMAINING_SI_FN_ARN",
           "approve_preauth": "APPROVE_PREAUTH_FN_ARN",
           "escalate_to_medical_officer": "ESCALATE_FN_ARN",
           "request_documents": "REQUEST_DOCUMENTS_FN_ARN"}
_SCHEMA_KEYS = ("type", "properties", "required", "items", "description")


def log(msg: str) -> None:
    print(f"  {msg}", flush=True)


def target_name(tool: str) -> str:
    """Letters only ('get_claim' -> 'getclaim'). The Gateway names each tool '<target>___<tool>',
    and Amazon Nova Pro fails every tool call ('Model produced invalid sequence as part of
    ToolUse') when that name contains a hyphen, so target names never have one."""
    return tool.replace("_", "")


def gateway_tool(tool: str) -> str:
    """How the Gateway names a tool: '<target>___<tool>'."""
    return f"{target_name(tool)}___{tool}"


def gateway_schema(schema: dict) -> dict:
    """tools/schemas.py JSON Schema -> the subset a Gateway tool schema accepts (type, properties,
    required, items, description). Dropped bounds (minLength, enum, additionalProperties...) are
    still enforced by the Lambda's own schema check (l:invalid-input)."""
    out = {k: v for k, v in schema.items() if k in ("type", "required", "description")}
    if "enum" in schema:
        out["description"] = (out.get("description", "") + f" One of: {', '.join(map(str, schema['enum']))}.").strip()
    if "properties" in schema:
        out["properties"] = {k: gateway_schema(v) for k, v in schema["properties"].items()}
    if "items" in schema:
        out["items"] = gateway_schema(schema["items"])
    return out


def cedar_policies(gateway_arn: str) -> dict[str, str]:
    """name -> Cedar statement. Names are rules.policy_name(rule ID) + "__label", so a denial
    that carries the policy name maps back to the rule ID. A tool call no permit matches is
    denied (rule c:default-deny).
    UNVERIFIED: the AgentCore Cedar names AgentCore::Action::"<target>___<tool>" and
    AgentCore::Gateway::"<arn>". If CreatePolicy reports a validation finding, fix them here."""
    gw = f'AgentCore::Gateway::"{gateway_arn}"'
    act = lambda tool: f'AgentCore::Action::"{gateway_tool(tool)}"'  # noqa: E731
    reads = [t for t in SCHEMAS if t != "approve_preauth"]
    return {
        # c:default-deny: every tool except approve; approve's only permit is the ceiling below.
        f"{rules.policy_name('c:default-deny')}__allowlist": (
            f"permit(principal, action in [{', '.join(act(t) for t in reads)}], resource == {gw});"),
        # c:ceiling: approve is permitted only up to the auto-approval ceiling ...
        f"{rules.policy_name('c:ceiling')}__permit": (
            f"permit(principal, action == {act('approve_preauth')}, resource == {gw}) "
            f"when {{ context.input.amount <= {int(config.CEILING)} }};"),
        # ... and explicitly forbidden above it, so the denial names the rule.
        f"{rules.policy_name('c:ceiling')}__forbid": (
            f"forbid(principal, action == {act('approve_preauth')}, resource == {gw}) "
            f"when {{ context.input.amount > {int(config.CEILING)} }};"),
    }


def wait(get, ok: str, bad: tuple[str, ...], what: str, timeout: int = 600) -> dict:
    start = time.time()
    while True:
        item = get()
        status = item.get("status")
        if status == ok:
            return item
        if status in bad:
            raise RuntimeError(f"{what} is {status}: {item.get('statusReasons') or item.get('failureReason')}")
        if time.time() - start > timeout:
            raise TimeoutError(f"{what} still {status} after {timeout}s")
        time.sleep(5)


def _all(client, op: str, key: str, **kw) -> list[dict]:
    items, token = [], None
    while True:
        resp = getattr(client, op)(**kw, **({"nextToken": token} if token else {}))
        items += resp.get(key, [])
        token = resp.get("nextToken")
        if not token:
            return items


# ------------------------------------------------------------------ resources

def ensure_engine(cp) -> dict:
    found = next((e for e in _all(cp, "list_policy_engines", "policyEngines") if e["name"] == ENGINE_NAME), None)
    if not found:
        found = cp.create_policy_engine(name=ENGINE_NAME, description="Cashless tool-call rules")
    eid = found["policyEngineId"]
    cp.get_waiter("policy_engine_active").wait(policyEngineId=eid)
    log(f"policy engine {ENGINE_NAME} ({eid})")
    return cp.get_policy_engine(policyEngineId=eid)


def gateway_fields(env: dict, engine_arn: str, mode: str) -> dict:
    return {"name": GATEWAY_NAME, "roleArn": env["GATEWAY_ROLE_ARN"],
            "description": "Cashless pre-authorisation tools. Approve or escalate; there is no deny tool.",
            "protocolType": "MCP", "authorizerType": "AWS_IAM",
            "policyEngineConfiguration": {"arn": engine_arn, "mode": mode},
            "exceptionLevel": "DEBUG"}


def ensure_gateway(cp, env: dict, engine_arn: str) -> dict:
    found = next((g for g in _all(cp, "list_gateways", "items") if g["name"] == GATEWAY_NAME), None)
    gid = found["gatewayId"] if found else cp.create_gateway(**gateway_fields(env, engine_arn, "LOG_ONLY"))["gatewayId"]
    gw = wait(lambda: cp.get_gateway(gatewayIdentifier=gid), "READY", ("FAILED",), "gateway")
    log(f"gateway {GATEWAY_NAME} ({gid})")
    return gw


def target_request(gid: str, tool: str, lambda_arn: str) -> dict:
    spec = SCHEMAS[tool]
    return {
        "gatewayIdentifier": gid, "name": target_name(tool), "description": spec["description"][:200],
        "targetConfiguration": {"mcp": {"lambda": {"lambdaArn": lambda_arn, "toolSchema": {"inlinePayload": [
            {"name": tool, "description": spec["description"],
             "inputSchema": gateway_schema(spec["inputSchema"])}]}}}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
        # Forward the desk's session header to the Lambda (it resolves the user from it).
        "metadataConfiguration": {"allowedRequestHeaders": [SESSION_HEADER]},
    }


def ensure_targets(cp, gid: str, env: dict) -> None:
    have = {t["name"]: t["targetId"] for t in _all(cp, "list_gateway_targets", "items", gatewayIdentifier=gid)}
    for tool, key in TOOL_FN.items():
        name = target_name(tool)
        tid = have.get(name) or cp.create_gateway_target(**target_request(gid, tool, env[key]))["targetId"]
        wait(lambda: cp.get_gateway_target(gatewayIdentifier=gid, targetId=tid), "READY",
             ("FAILED", "UPDATE_UNSUCCESSFUL", "SYNCHRONIZE_UNSUCCESSFUL"), f"target {name}")
        log(f"target {name}")


def prune_targets(cp, gid: str) -> None:
    """Delete targets this script no longer defines (e.g. older hyphenated names), so the agent
    only ever sees the current tool names. Runs after the policies stop naming them."""
    want = {target_name(t) for t in TOOL_FN}
    stale = [t for t in _all(cp, "list_gateway_targets", "items", gatewayIdentifier=gid) if t["name"] not in want]
    for t in stale:
        cp.delete_gateway_target(gatewayIdentifier=gid, targetId=t["targetId"])
        log(f"removed old target {t['name']}")
    start = time.time()
    while stale and time.time() - start < 300 and any(
            t["name"] not in want for t in _all(cp, "list_gateway_targets", "items", gatewayIdentifier=gid)):
        time.sleep(5)


def ensure_policies(cp, engine_id: str, gateway_arn: str) -> None:
    have = {p["name"]: p for p in _all(cp, "list_policies", "policies", policyEngineId=engine_id)}
    for name, statement in cedar_policies(gateway_arn).items():
        definition = {"cedar": {"statement": statement}}
        existing = have.get(name)
        if not existing:
            pid = cp.create_policy(policyEngineId=engine_id, name=name, definition=definition,
                                   validationMode="FAIL_ON_ANY_FINDINGS")["policyId"]
        elif (existing.get("definition") or {}).get("cedar", {}).get("statement") != statement:
            pid = existing["policyId"]  # e.g. tool names changed: keep the policy, new text
            cp.update_policy(policyEngineId=engine_id, policyId=pid, definition=definition,
                             validationMode="FAIL_ON_ANY_FINDINGS")
            log(f"policy {name} updated")
        else:
            pid = existing["policyId"]
        wait(lambda: cp.get_policy(policyEngineId=engine_id, policyId=pid), "ACTIVE",
             ("CREATE_FAILED", "UPDATE_FAILED"), f"policy {name}")
        log(f"policy {name}")


def harness_request(env: dict) -> dict:
    return {
        "harnessName": HARNESS_NAME,
        "executionRoleArn": env["AGENT_RUNTIME_ROLE_ARN"],
        "model": {"bedrockModelConfig": {"modelId": env["CASHLESS_MODEL_ID"], "temperature": 0.0,
                                         "maxTokens": 2048}},
        "systemPrompt": [{"text": PROMPT_FILE.read_text()}],
        # No default tools: the desk attaches the Gateway on every call, with that call's session
        # header (desk/agent_client.py). Without the desk, the agent has no tools at all.
    }


def ensure_harness(cp, env: dict) -> dict:
    found = next((h for h in _all(cp, "list_harnesses", "harnesses") if h["harnessName"] == HARNESS_NAME), None)
    if found:  # keep it in step with .env.local: a changed model or prompt is applied on rerun
        hid = found["harnessId"]
        req = harness_request(env)
        current = cp.get_harness(harnessId=hid)["harness"]
        if (current.get("model") or {}).get("bedrockModelConfig", {}).get("modelId") != env["CASHLESS_MODEL_ID"] \
                or current.get("systemPrompt") != req["systemPrompt"]:
            cp.update_harness(harnessId=hid, executionRoleArn=req["executionRoleArn"],
                              model=req["model"], systemPrompt=req["systemPrompt"])
            log(f"harness {HARNESS_NAME}: model/prompt updated to {env['CASHLESS_MODEL_ID']}")
    else:
        hid = cp.create_harness(**harness_request(env))["harness"]["harnessId"]
    h = wait(lambda: cp.get_harness(harnessId=hid)["harness"], "READY", ("CREATE_FAILED", "UPDATE_FAILED"),
             "harness")
    model = (h.get("model") or {}).get("bedrockModelConfig", {}).get("modelId")
    log(f"harness {HARNESS_NAME} ({hid}), model {model}")
    return h


# ------------------------------------------------------------------ commands

def _env() -> dict:
    import os
    # .env.local wins over the shell: a value exported earlier in this terminal may be stale.
    env = {**os.environ, **read_env(ENV_FILE)}
    need = ["GATEWAY_ROLE_ARN", "AGENT_RUNTIME_ROLE_ARN", "CASHLESS_MODEL_ID", *TOOL_FN.values()]
    missing = [k for k in need if not env.get(k)]
    if missing:
        sys.exit(f"missing in .env.local: {', '.join(missing)} (run deploy.py; add CASHLESS_MODEL_ID by hand)")
    return env


def setup(session: boto3.Session | None = None, env: dict | None = None, env_file: Path = ENV_FILE) -> dict:
    env = env or _env()
    cp = (session or boto3.Session(region_name=REGION)).client("bedrock-agentcore-control", region_name=REGION)
    print("Policy engine")
    engine = ensure_engine(cp)
    print("Gateway")
    gw = ensure_gateway(cp, env, engine["policyEngineArn"])
    print("Gateway targets")
    ensure_targets(cp, gw["gatewayId"], env)
    print("Cedar policies")
    ensure_policies(cp, engine["policyEngineId"], gw["gatewayArn"])
    prune_targets(cp, gw["gatewayId"])
    print("Agent (harness)")
    h = ensure_harness(cp, env)
    out = {"POLICY_ENGINE_ID": engine["policyEngineId"], "POLICY_ENGINE_ARN": engine["policyEngineArn"],
           "GATEWAY_ID": gw["gatewayId"], "GATEWAY_ARN": gw["gatewayArn"], "GATEWAY_URL": gw["gatewayUrl"],
           "HARNESS_ID": h["harnessId"], "HARNESS_ARN": h["arn"]}
    update_env(env_file, out)
    print(f"\nDone. Wrote {len(out)} values to {Path(env_file).name}. Policy engine is in LOG_ONLY.")
    return out


def set_mode(mode: str, session: boto3.Session | None = None) -> None:
    env = _env()
    cp = (session or boto3.Session(region_name=REGION)).client("bedrock-agentcore-control", region_name=REGION)
    cp.update_gateway(gatewayIdentifier=env["GATEWAY_ID"],
                      **gateway_fields(env, env["POLICY_ENGINE_ARN"], mode))
    wait(lambda: cp.get_gateway(gatewayIdentifier=env["GATEWAY_ID"]), "READY", ("FAILED", "UPDATE_UNSUCCESSFUL"),
         "gateway")
    print(f"Policy engine is now {mode}.")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "setup"
    if cmd == "setup":
        setup()
    elif cmd in ("enforce", "logonly"):
        set_mode("ENFORCE" if cmd == "enforce" else "LOG_ONLY")
    else:
        sys.exit("usage: agentcore.py [setup|enforce|logonly]")
