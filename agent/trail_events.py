"""Look for traces attackers leave, in the last 90 days of CloudTrail management events.

Uses cloudtrail:LookupEvents (free, read-only, always on, no trail needed). It is rate
limited to about 2 calls per second per Region, so calls in one Region run one at a time.
"""
import logging
import time

import boto3
from botocore.config import Config

log = logging.getLogger("trail")
CFG = Config(retries={"max_attempts": 6, "mode": "adaptive"}, connect_timeout=10, read_timeout=40)
REGION_LIMIT_S = 600
CAP = 50  # events kept per name per Region

# event name -> (category, why it matters)
EVENTS = {
    "StopLogging": ("logging_tampering", "CloudTrail logging stopped"),
    "DeleteTrail": ("logging_tampering", "trail deleted"),
    "UpdateTrail": ("logging_tampering", "trail changed (bucket, Regions, validation)"),
    "PutEventSelectors": ("logging_tampering", "events dropped from a trail"),
    "DeleteFlowLogs": ("logging_tampering", "VPC Flow Logs deleted"),
    "DeleteLogGroup": ("logging_tampering", "log group deleted"),
    "StopConfigurationRecorder": ("logging_tampering", "AWS Config stopped"),
    "DeleteConfigurationRecorder": ("logging_tampering", "AWS Config deleted"),
    "DeleteDetector": ("detection_tampering", "GuardDuty detector deleted"),
    "UpdateDetector": ("detection_tampering", "GuardDuty detector changed or disabled"),
    "DisassociateFromAdministratorAccount": ("detection_tampering", "GuardDuty member left its administrator"),
    "DisableSecurityHub": ("detection_tampering", "Security Hub disabled"),
    "ScheduleKeyDeletion": ("kms_backup", "KMS key scheduled for deletion (ransom or destruction)"),
    "DisableKey": ("kms_backup", "KMS key disabled"),
    "PutKeyPolicy": ("kms_backup", "KMS key policy changed"),
    "DeleteBackupVault": ("kms_backup", "backup vault deleted"),
    "DeleteRecoveryPoint": ("kms_backup", "backup recovery point deleted"),
    "DeleteBackupVaultLockConfiguration": ("kms_backup", "Backup Vault Lock removed"),
    "CreateAccessKey": ("persistence", "new long-lived access key"),
    "CreateUser": ("persistence", "new IAM user"),
    "CreateLoginProfile": ("persistence", "console password added to a user"),
    "UpdateAssumeRolePolicy": ("persistence", "role trust policy changed (possible backdoor)"),
    "PutRolePolicy": ("privilege", "inline policy added to a role"),
    "AttachRolePolicy": ("privilege", "managed policy attached to a role"),
    "ModifySnapshotAttribute": ("exfiltration", "snapshot sharing changed"),
    "ModifyImageAttribute": ("exfiltration", "AMI sharing changed"),
    "ModifyDBSnapshotAttribute": ("exfiltration", "RDS snapshot sharing changed"),
    "PutBucketPolicy": ("exfiltration", "bucket policy changed"),
    "DeleteBucketPolicy": ("exfiltration", "bucket policy removed"),
    "LeaveOrganization": ("detection_tampering", "account tried to leave the Organization"),
}
GLOBAL_ONLY = {"CreateAccessKey", "CreateUser", "CreateLoginProfile", "UpdateAssumeRolePolicy",
               "PutRolePolicy", "AttachRolePolicy", "LeaveOrganization"}  # IAM/Organizations log in us-east-1


def _row(e: dict, region: str, cat: str, why: str) -> dict:
    import json
    try:
        ct = json.loads(e.get("CloudTrailEvent") or "{}")
    except ValueError:
        ct = {}
    ident = ct.get("userIdentity") or {}
    return {
        "event": e.get("EventName"), "category": cat, "why": why, "region": region,
        "time": str(e.get("EventTime")), "user_type": ident.get("type"),
        "principal": ident.get("arn") or e.get("Username"),
        "access_key": ident.get("accessKeyId", ""), "source_ip": ct.get("sourceIPAddress"),
        "user_agent": (ct.get("userAgent") or "")[:120], "error": ct.get("errorCode", ""),
        "resources": [r.get("ResourceName") for r in e.get("Resources", [])][:5],
    }


def _lookup(ct, attrs: list[dict], cap: int) -> list[dict]:
    out, token = [], None
    while len(out) < cap:
        kw = {"LookupAttributes": attrs, "MaxResults": 50}
        if token:
            kw["NextToken"] = token
        resp = ct.lookup_events(**kw)
        out += resp.get("Events", [])
        token = resp.get("NextToken")
        time.sleep(0.6)
        if not token:
            break
    return out[:cap]


def _region(sess, region: str) -> tuple[list[dict], dict]:
    ct = sess.client("cloudtrail", region_name=region, config=CFG)
    rows = []
    try:
        for name, (cat, why) in EVENTS.items():
            if name in GLOBAL_ONLY and region != "us-east-1":
                continue
            for e in _lookup(ct, [{"AttributeKey": "EventName", "AttributeValue": name}], CAP):
                rows.append(_row(e, region, cat, why))
        # Any use of the root user (console logins and API calls).
        for e in _lookup(ct, [{"AttributeKey": "Username", "AttributeValue": "root"}], CAP):
            rows.append(_row(e, region, "root_use", "root user activity"))
        return rows, {"region": region, "status": "ok", "events": len(rows)}
    except Exception as e:  # noqa: BLE001
        return rows, {"region": region, "status": f"error: {str(e)[:150]}", "events": len(rows)}


def _session_prefix(role_arn: str) -> str:
    """arn:aws:iam::1:role/X -> arn:aws:sts::1:assumed-role/X/"""
    try:
        acct = role_arn.split(":")[4]
        name = role_arn.rsplit("/", 1)[-1]
        return f"arn:aws:sts::{acct}:assumed-role/{name}/"
    except IndexError:
        return role_arn


def collect(sess: boto3.Session, regions: list[str], own_roles: set = frozenset()) -> tuple[list[dict], list[dict]]:
    regions = sorted(set(regions) | {"us-east-1"})
    from agent import timebox
    out = []
    for region, res, err in timebox.map_limited(lambda r: _region(sess, r), regions, 4, REGION_LIMIT_S, "cloudtrail"):
        out.append(res if res else ([], {"region": region, "status": f"error: {err}", "events": 0}))
    rows = [x for r, _ in out for x in r]
    # Label (never drop) events made by this scanner's own roles, matched by exact role ARN.
    for r in rows:
        p = r.get("principal") or ""
        if any(p == o or p.startswith(_session_prefix(o)) for o in own_roles):
            r["expected"] = "made by this scanner's own role"
    rows.sort(key=lambda r: r["time"], reverse=True)
    log.info("trail events: %d in %d Regions", len(rows), len(regions))
    return rows, [c for _, c in out]
