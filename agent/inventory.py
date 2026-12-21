"""Deterministic pre-passes: account facts, Regions with resources, IAM simulation."""
import json

from agent import timebox
import logging
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

import boto3
from botocore.config import Config

log = logging.getLogger("inventory")
CFG = Config(retries={"max_attempts": 6, "mode": "adaptive"}, connect_timeout=10, read_timeout=40)
REGION_PROBE_LIMIT_S = 90

# Sensitive actions from the assessment prompt, Stage 3.
SENSITIVE = {
    "admin_privesc": [
        "iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
        "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:PutUserPolicy",
        "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AddUserToGroup",
        "iam:UpdateAssumeRolePolicy", "iam:DeleteRolePermissionsBoundary",
    ],
    "passrole_compute": [
        "iam:PassRole", "ec2:RunInstances", "lambda:CreateFunction", "lambda:UpdateFunctionConfiguration",
        "lambda:UpdateFunctionCode", "cloudformation:CreateStack", "ecs:RunTask", "glue:CreateDevEndpoint",
        "codebuild:CreateProject", "sagemaker:CreateNotebookInstance", "states:CreateStateMachine",
    ],
    "lateral": [
        "ssm:SendCommand", "ssm:StartSession", "ec2-instance-connect:SendSSHPublicKey",
        "ec2:ModifyInstanceAttribute", "sts:AssumeRole",
    ],
    "data": [
        "secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
        "kms:Decrypt", "s3:GetObject", "dynamodb:Scan", "rds:CreateDBSnapshot", "rds:ModifyDBSnapshotAttribute",
        "ec2:CreateSnapshot", "ec2:ModifySnapshotAttribute", "ec2:GetPasswordData",
    ],
    "defense_evasion": [
        "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:PutEventSelectors",
        "guardduty:DeleteDetector", "guardduty:UpdateDetector", "config:StopConfigurationRecorder",
        "logs:DeleteLogGroup",
    ],
    "destruction": [
        "ec2:TerminateInstances", "rds:DeleteDBInstance", "s3:DeleteBucket", "kms:ScheduleKeyDeletion",
        "backup:DeleteRecoveryPoint",
    ],
}
COMPUTE = set(SENSITIVE["passrole_compute"]) - {"iam:PassRole"}


def account_facts(sess: boto3.Session) -> dict:
    ident = sess.client("sts", config=CFG).get_caller_identity()
    try:
        aliases = sess.client("iam", config=CFG).list_account_aliases()["AccountAliases"]
    except Exception:  # noqa: BLE001
        aliases = []
    return {"account_id": ident["Account"], "identity_arn": ident["Arn"],
            "alias": aliases[0] if aliases else ""}


def _region_has_resources(sess: boto3.Session, region: str) -> bool:
    checks = [
        ("ec2", lambda c: c.describe_instances(MaxResults=5)["Reservations"]),
        ("lambda", lambda c: c.list_functions(MaxItems=1)["Functions"]),
        ("rds", lambda c: c.describe_db_instances(MaxRecords=20)["DBInstances"]),
        ("elbv2", lambda c: c.describe_load_balancers(PageSize=1)["LoadBalancers"]),
        ("ecs", lambda c: c.list_clusters(maxResults=1)["clusterArns"]),
        ("eks", lambda c: c.list_clusters(maxResults=1)["clusters"]),
        ("dynamodb", lambda c: c.list_tables(Limit=1)["TableNames"]),
        ("apigateway", lambda c: c.get_rest_apis(limit=1)["items"]),
        ("apigatewayv2", lambda c: c.get_apis(MaxResults="1")["Items"]),
    ]
    for svc, fn in checks:
        try:
            if fn(sess.client(svc, region_name=region, config=timebox.FAST)):
                return True
        except Exception:  # noqa: BLE001  (service not in Region, opt-in, etc.)
            continue
    return False


def regions_with_resources(sess: boto3.Session, home: str) -> list[str]:
    ec2 = sess.client("ec2", region_name=home, config=CFG)
    enabled = [r["RegionName"] for r in ec2.describe_regions(
        Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}])["Regions"]]
    res = timebox.map_limited(lambda r: _region_has_resources(sess, r), enabled, 8,
                              REGION_PROBE_LIMIT_S, "region probe")
    slow = [r for r, _, err in res if err]
    if slow:
        log.warning("regions skipped (no answer in %ds): %s", REGION_PROBE_LIMIT_S, slow)
    active = sorted({r for r, flag, _ in res if flag} | {home, "us-east-1"})
    log.info("regions enabled=%d with resources=%s", len(enabled), active)
    return active


def _expected(arn: str, path: str, own_roles: set) -> tuple[str, bool]:
    """(label, hidden). Only roles nobody in the account can create or change are hidden:
    AWS service-linked and SSO-reserved paths, and this scanner's own roles by exact ARN.
    Name patterns are labels only, because anyone can name a role like that."""
    name = arn.rsplit("/", 1)[-1]
    if path.startswith("/aws-service-role/"):
        return "service-linked role", True
    if path.startswith("/aws-reserved/sso.amazonaws.com/"):
        return "AWS-reserved SSO role", True
    if arn in own_roles:
        return "this scanner's own role", True
    if name.startswith("cdk-") and "-cfn-exec-role-" in name:
        return "looks like a CDK bootstrap role (by name only; still shown)", False
    return "", False


def _simulate(iam, arn: str) -> dict:
    actions = sorted({a for v in SENSITIVE.values() for a in v})
    allowed, blocked = set(), set()
    for i in range(0, len(actions), 25):
        resp = iam.simulate_principal_policy(PolicySourceArn=arn, ActionNames=actions[i:i + 25],
                                             ResourceArns=["*"])
        for r in resp["EvaluationResults"]:
            act = r["EvalActionName"]
            if r["EvalDecision"] == "allowed":
                allowed.add(act)
            elif r.get("MatchedStatements") and (
                    (r.get("OrganizationsDecisionDetail") or {}).get("AllowedByOrganizations") is False
                    or (r.get("PermissionsBoundaryDecisionDetail") or {}).get("AllowedByPermissionsBoundary") is False):
                blocked.add(act)
    groups = {g: sorted(set(acts) & allowed) for g, acts in SENSITIVE.items()}
    groups = {g: v for g, v in groups.items() if v}
    if "iam:PassRole" in allowed and allowed & COMPUTE:
        groups["passrole_escalation"] = sorted(allowed & COMPUTE)
    return {"allowed": groups, "granted_but_blocked_by_scp_or_boundary": sorted(blocked)}


def external_trusts(doc, own_account: str) -> list[dict]:
    """Principals outside this account that a role trusts (for cross-account attack paths)."""
    if isinstance(doc, str):
        doc = json.loads(urllib.parse.unquote(doc))
    out = []
    stmts = doc.get("Statement", []) if doc else []
    for st in stmts if isinstance(stmts, list) else [stmts]:
        if st.get("Effect") != "Allow":
            continue
        prin = st.get("Principal", {})
        cond = st.get("Condition") or {}
        guarded = any(k in json.dumps(cond) for k in ("sts:ExternalId", "aws:PrincipalOrgID", "aws:PrincipalOrgPaths"))
        if prin == "*":
            out.append({"kind": "any", "principal": "*", "guarded": guarded})
            continue
        for kind in ("AWS", "Federated"):
            vals = prin.get(kind, []) if isinstance(prin, dict) else []
            for v in [vals] if isinstance(vals, str) else vals:
                acct = v if v.isdigit() else (v.split(":")[4] if v.startswith("arn:") and len(v.split(":")) > 4 else "")
                if kind == "AWS" and (v == "*" or (acct and acct != own_account)):
                    out.append({"kind": "account", "principal": v, "account": acct or "*", "guarded": guarded})
                elif kind == "Federated":
                    out.append({"kind": "federated", "principal": v, "guarded": bool(cond)})
    return out


def iam_simulation(sess: boto3.Session, own_roles: set, own_account: str = "") -> list[dict]:
    iam = sess.client("iam", config=CFG)
    principals, trusts = [], {}
    for page in iam.get_paginator("list_roles").paginate():
        principals += [("role", r["Arn"], r.get("Path", "/")) for r in page["Roles"]]
        for r in page["Roles"]:
            t = external_trusts(r.get("AssumeRolePolicyDocument"), own_account)
            if t:
                trusts[r["Arn"]] = t
    for page in iam.get_paginator("list_users").paginate():
        principals += [("user", u["Arn"], u.get("Path", "/")) for u in page["Users"]]
    log.info("iam simulation: %d principals", len(principals))

    def one(p):
        kind, arn, path = p
        label, hidden = _expected(arn, path, own_roles)
        row = {"type": kind, "arn": arn, "expected": label, "hidden": hidden}
        if arn in trusts:
            row["external_trust"] = trusts[arn]
        try:
            row.update(_simulate(iam, arn))
        except Exception as e:  # noqa: BLE001
            row["error"] = str(e)[:200]
        return row

    done = {"n": 0}

    def tracked(p):
        row = one(p)
        done["n"] += 1
        if done["n"] % 100 == 0 or done["n"] == len(principals):
            log.info("iam simulation: %d/%d principals", done["n"], len(principals))
        return row

    with ThreadPoolExecutor(6) as pool:
        rows = list(pool.map(tracked, principals))
    for r in rows:
        if r.get("allowed") and r["type"] == "role":
            try:
                last = iam.get_role(RoleName=r["arn"].rsplit("/", 1)[-1])["Role"].get("RoleLastUsed", {})
                r["last_used"] = str(last.get("LastUsedDate", "never"))
            except Exception:  # noqa: BLE001
                pass
    return rows


def assumed_session(role_arn: str, external_id: str, region: str) -> boto3.Session:
    """Session on a member account role that refreshes itself.

    Role chaining (task role -> member role) caps sessions at one hour, and a scan
    runs for hours, so the credentials must renew on their own.
    """
    from botocore.credentials import DeferredRefreshableCredentials
    from botocore.session import get_session

    sts = boto3.client("sts", region_name=region, config=CFG)

    def refresh():
        c = sts.assume_role(RoleArn=role_arn, RoleSessionName="attackpath-scan",
                            ExternalId=external_id, DurationSeconds=3600)["Credentials"]
        return {"access_key": c["AccessKeyId"], "secret_key": c["SecretAccessKey"],
                "token": c["SessionToken"], "expiry_time": c["Expiration"].isoformat()}

    bs = get_session()
    bs._credentials = DeferredRefreshableCredentials(refresh_using=refresh, method="assume-role")
    bs.set_config_variable("region", region)
    return boto3.Session(botocore_session=bs, region_name=region)
