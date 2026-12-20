"""Run Prowler one service at a time, a few in parallel, each with a timeout.

A single all-Region Prowler run can stall for an hour and write nothing, so the
assessment prompt asks for this pattern: keep finished services, retry failed
ones once with a longer timeout, and report what never finished.
"""
import json
import logging
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

log = logging.getLogger("prowler")

FALLBACK_SERVICES = [
    "accessanalyzer", "account", "acm", "apigateway", "apigatewayv2", "appsync", "athena",
    "autoscaling", "awslambda", "backup", "cloudformation", "cloudfront", "cloudtrail",
    "cloudwatch", "codebuild", "cognito", "config", "dms", "documentdb", "dynamodb", "ec2",
    "ecr", "ecs", "efs", "eks", "elasticache", "elasticbeanstalk", "elb", "elbv2", "emr",
    "eventbridge", "glue", "guardduty", "iam", "inspector2", "kms", "lightsail", "macie",
    "opensearch", "organizations", "rds", "redshift", "route53", "s3", "sagemaker",
    "secretsmanager", "securityhub", "ses", "shield", "sns", "sqs", "ssm", "stepfunctions",
    "transfer", "vpc", "waf", "wafv2",
]


def list_services() -> list[str]:
    try:
        out = subprocess.run(["prowler", "aws", "--list-services", "--no-banner"],
                             capture_output=True, text=True, timeout=120).stdout
        svcs = re.findall(r"^\s*-\s*([a-z0-9][a-z0-9_\-]*)\s*$", out, re.M)
        if len(svcs) > 10:
            return sorted(set(svcs))
    except Exception as e:  # noqa: BLE001
        log.warning("could not list prowler services: %s", e)
    return FALLBACK_SERVICES


_DONE = {"n": 0, "total": 0}


def _run_one(svc: str, regions: list[str], out_root: Path, timeout_s: int, role: list[str]) -> dict:
    t0 = time.time()
    r = _run_one_inner(svc, regions, out_root, timeout_s, role)
    _DONE["n"] += 1
    log.info("prowler: %s %s in %ds (%d/%d done)", svc, r["status"], time.time() - t0, _DONE["n"], _DONE["total"])
    return r


def _run_one_inner(svc: str, regions: list[str], out_root: Path, timeout_s: int, role: list[str]) -> dict:
    out_dir = out_root / svc
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = ["prowler", "aws", "--service", svc, "-M", "csv", "json-ocsf",
           "-o", str(out_dir), "-F", svc, "--no-banner", "--ignore-exit-code-3"]
    cmd += role
    if regions:
        cmd += ["-f", *regions]
    with open(out_dir / "prowler.log", "w") as logf:
        try:
            rc = subprocess.run(cmd, stdout=logf, stderr=subprocess.STDOUT, timeout=timeout_s).returncode
        except subprocess.TimeoutExpired:
            return {"service": svc, "status": "timeout", "timeout_s": timeout_s}
    if rc != 0:
        return {"service": svc, "status": "failed", "rc": rc}
    # Prowler exits 0 and writes no file when the service has nothing to check.
    if not list(out_dir.rglob("*.ocsf.json")):
        return {"service": svc, "status": "ok", "note": "no resources"}
    return {"service": svc, "status": "ok"}


def run_all(regions: list[str], out_root: Path, parallel: int = 4,
            timeout_s: int = 600, retry_timeout_s: int = 1500,
            role_arn: str = "", external_id: str = "", skip: set | None = None,
            on_done=None) -> list[dict]:
    # Prowler assumes the member role itself and refreshes the credentials on long runs.
    role = ["-R", role_arn, "-I", external_id, "-T", "3600"] if role_arn else []
    skip = skip or set()
    all_services = list_services()
    services = [s for s in all_services if s not in skip]
    if skip:
        log.info("prowler: %d services already done in an earlier attempt", len(all_services) - len(services))
    _DONE.update(n=0, total=len(services))

    def run(svc, t):
        r = _run_one(svc, regions, out_root, t, role)
        if r["status"] == "ok" and on_done:
            try:
                on_done(svc, out_root / svc)
            except Exception as e:  # noqa: BLE001
                log.warning("checkpoint for %s failed: %s", svc, e)
        return r
    log.info("prowler: %d services, %d in parallel, regions=%s", len(services), parallel, regions or "all")
    with ThreadPoolExecutor(parallel) as pool:
        results = list(pool.map(lambda s: run(s, timeout_s), services))
    failed = [r["service"] for r in results if r["status"] != "ok"]
    if failed:
        log.info("prowler: retrying %d services once: %s", len(failed), failed)
        _DONE.update(n=0, total=len(failed))
        with ThreadPoolExecutor(parallel) as pool:
            retried = {r["service"]: r for r in pool.map(
                lambda s: run(s, retry_timeout_s), failed)}
        results = [retried.get(r["service"], r) for r in results]
        for r in results:
            if r["service"] in retried:
                r["retried"] = True
    return [{"service": s, "status": "ok", "note": "earlier attempt"} for s in sorted(skip)] + results


def load_findings(out_root: Path) -> list[dict]:
    """Flatten OCSF findings into small rows."""
    rows = []
    for f in out_root.rglob("*.ocsf.json"):
        svc_dir = f.relative_to(out_root).parts[0]
        try:
            data = json.loads(f.read_text() or "[]")
        except json.JSONDecodeError:
            continue
        for x in data:
            res = (x.get("resources") or [{}])[0]
            rows.append({
                "status": x.get("status_code"),
                "severity": (x.get("severity") or "").lower(),
                "check_id": (x.get("metadata") or {}).get("event_code"),
                "title": (x.get("finding_info") or {}).get("title"),
                "service": (res.get("group") or {}).get("name") or svc_dir,
                "region": res.get("region") or (x.get("cloud") or {}).get("region"),
                "resource": res.get("uid") or res.get("name"),
                "detail": (x.get("status_detail") or "")[:400],
                "remediation": ((x.get("remediation") or {}).get("desc") or "")[:300],
            })
    return rows
