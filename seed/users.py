"""Demo Cognito users (run: python -m seed.users). Real admin code, client built lazily.

Creates, in the pool deploy.py made (CASHLESS_USER_POOL_ID / CASHLESS_USER_POOL_CLIENT_ID, or the
unprefixed USER_POOL_ID / USER_POOL_CLIENT_ID):
  desk-h1@<domain>      group hospital_desk, custom:hospital_id H1
  desk-h2@<domain>      group hospital_desk, custom:hospital_id H2
  staff-1@<domain>      group insurer_staff, custom:tenant_id = config.TENANT_ID
  desk-service@<domain> group desk_service (the backend's escalate-only identity, Cedar c:service-escalate-only)
Passwords are generated here with `secrets` and written only to .env.local (mode 600, gitignored); they
are never printed. Writes per user CASHLESS_{ID,ACCESS,REFRESH}_TOKEN_<NAME> (NAME = DESK_H1, DESK_H2,
STAFF_1, DESK_SERVICE) and CASHLESS_PASSWORD_<NAME> for DESK_H1, DESK_H2 and STAFF_1 only (the desk's browser
/login needs them; seed and the suite use tokens), plus:
  CASHLESS_TOKEN_HOSPITAL / CASHLESS_TOKEN_STAFF   access tokens (direct Gateway test)
  CASHLESS_SERVICE_USER / CASHLESS_SERVICE_PASSWORD
  CASHLESS_SERVICE_PRINCIPAL                       desk-service's Cognito sub (mo-decide's verified label)
Tokens expire after about an hour: rerun `python -m seed.users` to refresh them (passwords are reset each run).
"""
from __future__ import annotations

import os
import secrets
import string
import sys

from cashless import config
from seed.envfile import read_env, update_env

DOMAIN = "cashless.example.com"
# (name, local part, group, custom attribute name, value)
USERS = (
    ("DESK_H1", "desk-h1", "hospital_desk", "custom:hospital_id", "H1"),
    ("DESK_H2", "desk-h2", "hospital_desk", "custom:hospital_id", "H2"),
    ("STAFF_1", "staff-1", "insurer_staff", "custom:tenant_id", None),  # None -> config.TENANT_ID
    ("DESK_SERVICE", "desk-service", "desk_service", None, None),
)


def new_password() -> str:
    """20 chars with upper, lower, digit and symbol (a typical Cognito policy)."""
    pools = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#%^*-_=+")
    chars = [secrets.choice(p) for p in pools]
    alphabet = "".join(pools)
    chars += [secrets.choice(alphabet) for _ in range(16)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _client():
    import boto3
    return boto3.client("cognito-idp", region_name=os.environ.get("AWS_REGION", "us-east-1"))


def create_users(cognito, pool_id: str, client_id: str, domain: str = DOMAIN) -> dict[str, str]:
    """Returns the .env.local values. `cognito` is a boto3 cognito-idp client (stubbed in tests)."""
    out: dict[str, str] = {}
    for name, local, group, attr, val in USERS:
        username = f"{local}@{domain}"
        password = new_password()
        attrs = [{"Name": "email", "Value": username}, {"Name": "email_verified", "Value": "true"}]
        if attr:
            attrs.append({"Name": attr, "Value": val or config.TENANT_ID})
        try:  # UNVERIFIED(probe-d): admin_create_user shape; custom attribute names as in deploy.py
            cognito.admin_create_user(UserPoolId=pool_id, Username=username, UserAttributes=attrs,
                                      MessageAction="SUPPRESS")
        except Exception as e:  # noqa: BLE001
            if type(e).__name__ != "UsernameExistsException":
                raise
        cognito.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                        Permanent=True)
        cognito.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=group)
        # UNVERIFIED(probe-d): USER_PASSWORD_AUTH returns AuthenticationResult with Id/Access/Refresh tokens
        res = cognito.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                                    AuthParameters={"USERNAME": username, "PASSWORD": password}
                                    ).get("AuthenticationResult") or {}
        if not (res.get("IdToken") and res.get("AccessToken")):
            raise RuntimeError(f"sign-in for {username} returned no tokens (challenge or failure)")
        out[f"CASHLESS_ID_TOKEN_{name}"] = res["IdToken"]
        out[f"CASHLESS_ACCESS_TOKEN_{name}"] = res["AccessToken"]
        out[f"CASHLESS_REFRESH_TOKEN_{name}"] = res.get("RefreshToken", "")
        if name != "DESK_SERVICE":  # the browser /login for the desk pages needs these three
            out[f"CASHLESS_PASSWORD_{name}"] = password
        if name == "DESK_H1":
            out["CASHLESS_TOKEN_HOSPITAL"] = res["AccessToken"]
        elif name == "STAFF_1":
            out["CASHLESS_TOKEN_STAFF"] = res["AccessToken"]
        elif name == "DESK_SERVICE":
            sub = cognito.admin_get_user(UserPoolId=pool_id, Username=username)  # UNVERIFIED(probe-d): UserAttributes carries 'sub'
            out["CASHLESS_SERVICE_USER"] = username
            out["CASHLESS_SERVICE_PASSWORD"] = password
            out["CASHLESS_SERVICE_PRINCIPAL"] = next(
                (a["Value"] for a in sub.get("UserAttributes", []) if a["Name"] == "sub"), "")
    if not out.get("CASHLESS_SERVICE_PRINCIPAL"):
        raise RuntimeError("could not read desk-service's sub")
    return out


def main(env_path: str = ".env.local", cognito=None) -> int:
    env = {**read_env(env_path), **os.environ}
    pool = env.get("CASHLESS_USER_POOL_ID") or env.get("USER_POOL_ID")
    cid = env.get("CASHLESS_USER_POOL_CLIENT_ID") or env.get("USER_POOL_CLIENT_ID")
    if not (pool and cid):
        print("missing USER_POOL_ID / USER_POOL_CLIENT_ID in .env.local (deploy.py writes them)",
              file=sys.stderr)
        return 2
    values = create_users(cognito or _client(), pool, cid, env.get("CASHLESS_DEMO_DOMAIN", DOMAIN))
    update_env(env_path, values)
    print(f"wrote {len(values)} values to {env_path} (passwords and tokens are not printed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
