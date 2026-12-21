"""Collect active findings from AWS security services and consolidate them with Prowler.

Sources, per scanned Region:
  - GuardDuty: every active (not archived) finding
  - Security Hub: active findings with workflow NEW or NOTIFIED, except those Security Hub
    imported from GuardDuty, Inspector or Prowler (collected directly, so not counted twice)
  - Inspector: active findings (EC2, ECR, Lambda, Lambda code)
  - IAM Access Analyzer: active external-access and unused-access findings

Consolidation groups every finding (including Prowler FAILs) by the resource it is about,
so the agent sees one row per resource with every source that flagged it.
"""
import logging
import re
from collections import defaultdict

import boto3
from botocore.config import Config

log = logging.getLogger("native")
CFG = Config(retries={"max_attempts": 6, "mode": "adaptive"}, connect_timeout=10, read_timeout=40)
JOB_LIMIT_S = 600  # one source in one Region
CAP = 5000  # per source per Region, so a noisy account cannot stall the run
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "": 5}
_ID = re.compile(r"\b((?:i|sg|vpc|subnet|ami|snap|vol|eni|igw|nat|lt|acl)-[0-9a-f]{8,17})\b")


def resource_key(res: str) -> str:
    """Stable key so the same resource matches across sources (ARN vs bare ID)."""
    if not res:
        return ""
    m = _ID.search(res)
    if m:
        return m.group(1)
    res = res.strip().lower()
    if res.startswith("arn:"):
        parts = res.split(":", 5)
        tail = parts[5] if len(parts) > 5 else res
        # arn:aws:s3:::bucket -> bucket ; role/x -> role/x ; function:name -> function:name
        return f"{parts[2]}:{tail}"
    return res


def _gd_sev(x: float) -> str:
    return "critical" if x >= 9 else "high" if x >= 7 else "medium" if x >= 4 else "low"


def _guardduty(sess, region) -> list[dict]:
    gd = sess.client("guardduty", region_name=region, config=CFG)
    rows = []
    for det in gd.list_detectors().get("DetectorIds", []):
        ids = []
        crit = {"Criterion": {"service.archived": {"Eq": ["false"]}}}
        for page in gd.get_paginator("list_findings").paginate(DetectorId=det, FindingCriteria=crit):
            ids += page["FindingIds"]
            if len(ids) >= CAP:
                break
        for i in range(0, len(ids[:CAP]), 50):
            for f in gd.get_findings(DetectorId=det, FindingIds=ids[i:i + 50])["Findings"]:
                r = f.get("Resource", {})
                inst = (r.get("InstanceDetails") or {}).get("InstanceId")
                key = (r.get("AccessKeyDetails") or {})
                res = inst or key.get("UserName") or (r.get("S3BucketDetails") or [{}])[0].get("Arn") \
                    or (r.get("EksClusterDetails") or {}).get("Arn") or (r.get("LambdaDetails") or {}).get("FunctionArn") \
                    or r.get("ResourceType", "")
                svc = f.get("Service", {})
                rows.append({
                    "source": "guardduty", "region": region, "severity": _gd_sev(f.get("Severity", 0)),
                    "type": f.get("Type"), "title": f.get("Title"), "resource": res,
                    "resource_type": r.get("ResourceType"), "count": svc.get("Count", 1),
                    "first_seen": svc.get("EventFirstSeen"), "last_seen": svc.get("EventLastSeen"),
                    "detail": (f.get("Description") or "")[:400], "id": f.get("Id"),
                    "access_key": key.get("AccessKeyId", ""),
                })
    return rows


def _securityhub(sess, region) -> list[dict]:
    sh = sess.client("securityhub", region_name=region, config=CFG)
    try:
        sh.describe_hub()
    except Exception:  # noqa: BLE001  (not enabled)
        return []
    filters = {
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}, {"Value": "NOTIFIED", "Comparison": "EQUALS"}],
        "ProductName": [{"Value": p, "Comparison": "NOT_EQUALS"} for p in ("GuardDuty", "Inspector", "Prowler")],
    }
    rows = []
    for page in sh.get_paginator("get_findings").paginate(Filters=filters, PaginationConfig={"PageSize": 100}):
        for f in page["Findings"]:
            if (f.get("Compliance") or {}).get("Status") == "PASSED":
                continue
            res = (f.get("Resources") or [{}])[0]
            rows.append({
                "source": "securityhub", "product": f.get("ProductName"), "region": f.get("Region", region),
                "severity": ((f.get("Severity") or {}).get("Label") or "").lower(),
                "type": (f.get("Compliance") or {}).get("SecurityControlId") or ",".join(f.get("Types", [])[:2]),
                "title": f.get("Title"), "resource": res.get("Id"), "resource_type": res.get("Type"),
                "first_seen": f.get("FirstObservedAt"), "last_seen": f.get("LastObservedAt"),
                "detail": (f.get("Description") or "")[:400], "id": f.get("Id"),
            })
        if len(rows) >= CAP:
            break
    return rows


def _inspector(sess, region) -> list[dict]:
    ins = sess.client("inspector2", region_name=region, config=CFG)
    rows = []
    crit = {"findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}]}
    for page in ins.get_paginator("list_findings").paginate(filterCriteria=crit):
        for f in page["findings"]:
            res = (f.get("resources") or [{}])[0]
            vuln = f.get("packageVulnerabilityDetails") or {}
            rows.append({
                "source": "inspector", "region": region, "severity": (f.get("severity") or "").lower(),
                "type": f.get("type"), "title": f.get("title"), "resource": res.get("id"),
                "resource_type": res.get("type"), "first_seen": f.get("firstObservedAt"),
                "last_seen": f.get("lastObservedAt"), "id": f.get("findingArn"),
                "detail": f"{vuln.get('vulnerabilityId', '')} exploit={f.get('exploitAvailable', '')} "
                          f"fix={f.get('fixAvailable', '')} score={f.get('inspectorScore', '')}",
            })
        if len(rows) >= CAP:
            break
    return rows


def _access_analyzer(sess, region) -> list[dict]:
    aa = sess.client("accessanalyzer", region_name=region, config=CFG)
    rows = []
    for an in aa.list_analyzers().get("analyzers", []):
        arn, kind = an["arn"], an.get("type", "")
        flt = {"status": {"eq": ["ACTIVE"]}}
        for page in aa.get_paginator("list_findings_v2").paginate(analyzerArn=arn, filter=flt):
            for f in page["findings"]:
                ftype = f.get("findingType", "ExternalAccess")
                public = "public" in str(f).lower() and ftype == "ExternalAccess"
                sev = "low" if ftype.startswith("Unused") else ("high" if public else "medium")
                rows.append({
                    "source": "accessanalyzer", "region": region, "severity": sev, "type": ftype,
                    "title": f"{ftype} on {f.get('resourceType', '')}", "resource": f.get("resource"),
                    "resource_type": f.get("resourceType"), "first_seen": f.get("createdAt"),
                    "last_seen": f.get("updatedAt"), "id": f.get("id"),
                    "detail": f"analyzer={kind} owner={f.get('resourceOwnerAccount', '')}",
                })
            if len(rows) >= CAP:
                break
    return rows


SOURCES = {"guardduty": _guardduty, "securityhub": _securityhub,
           "inspector": _inspector, "accessanalyzer": _access_analyzer}


def collect(sess: boto3.Session, regions: list[str]) -> tuple[list[dict], list[dict]]:
    """Returns (findings, coverage). Coverage records per Region and source: rows or the error."""
    jobs = [(src, r) for r in regions for src in SOURCES]

    def run(job):
        src, region = job
        try:
            rows = SOURCES[src](sess, region)
            return rows, {"source": src, "region": region, "findings": len(rows), "status": "ok"}
        except Exception as e:  # noqa: BLE001
            return [], {"source": src, "region": region, "findings": 0, "status": f"error: {str(e)[:150]}"}

    from agent import timebox
    out = []
    for job, res, err in timebox.map_limited(run, jobs, 8, JOB_LIMIT_S, "security service"):
        out.append(res if res else ([], {"source": job[0], "region": job[1], "findings": 0,
                                         "status": f"error: {err}"}))
    findings = [f for rows, _ in out for f in rows]
    # Security Hub with cross-Region aggregation returns the same finding in several Regions.
    seen, unique = set(), []
    for f in findings:
        k = (f["source"], f.get("id"))
        if f.get("id") and k in seen:
            continue
        seen.add(k)
        f["severity"] = f["severity"] if f["severity"] in SEV_ORDER else "informational"
        unique.append(f)
    log.info("native findings: %d from %d jobs", len(unique), len(jobs))
    return unique, [c for _, c in out]


def consolidate(native: list[dict], prowler: list[dict]) -> list[dict]:
    """One row per resource, with every source and finding type that flagged it."""
    groups: dict[str, dict] = defaultdict(lambda: {"sources": set(), "items": [], "regions": set()})
    for f in native:
        groups[resource_key(f.get("resource") or "")]["items"].append(f)
    for f in prowler:
        if f.get("status") == "FAIL":
            groups[resource_key(f.get("resource") or "")]["items"].append(
                {**f, "source": "prowler", "type": f.get("check_id")})
    rows = []
    for key, g in groups.items():
        items = g["items"]
        sev = min((i.get("severity", "") for i in items), key=lambda s: SEV_ORDER.get(s, 5))
        by_src = defaultdict(set)
        for i in items:
            by_src[i["source"]].add(i.get("type") or i.get("title") or "")
        rows.append({
            "resource_key": key or "(account-level)",
            "resource": next((i.get("resource") for i in items if i.get("resource")), ""),
            "max_severity": sev,
            "sources": sorted(by_src),
            "finding_types": {s: sorted(t)[:15] for s, t in by_src.items()},
            "counts": {s: sum(1 for i in items if i["source"] == s) for s in by_src},
            "threat": any(i["source"] == "guardduty" for i in items),
            "regions": sorted({i.get("region") or "" for i in items} - {""}),
        })
    rows.sort(key=lambda r: (SEV_ORDER.get(r["max_severity"], 5), not r["threat"], -len(r["sources"]),
                             -sum(r["counts"].values())))
    return rows
