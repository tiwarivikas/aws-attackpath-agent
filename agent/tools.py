"""Tools the agent may call.

There is no shell and no network tool on purpose. Account data (tags, names,
policies) can contain text written by an attacker. Without a shell or an HTTP
tool, such text cannot make the agent change anything or send data out.
AWS access is read-only twice over: the task role, and guard.is_allowed().
"""
import json
import re
import time
from collections import Counter
from pathlib import Path

import boto3
from botocore.config import Config
from strands import tool

from agent import guard

CFG = Config(retries={"max_attempts": 10, "mode": "adaptive"}, read_timeout=120)
MAX_OUT = 14000  # about 4k tokens per tool reply


class State:
    work: Path
    findings: list = []
    iam_sim: list = []
    native: list = []
    consolidated: list = []
    coverage: list = []
    trail: list = []
    trail_coverage: list = []
    paths: list = []
    prev: dict | None = None
    findex: list = []
    run_id: str = ""
    session: boto3.Session
    home_region: str = "us-east-1"
    deadline: float = 0.0
    sections: dict = {}
    summary: dict = {}
    learnings: list = []
    calls: int = 0
    persist = None  # set by main: saves sections, paths, summary, learnings to the checkpoint
    account_id: str = ""
    budget_note: str = ""  # set by the budget hook when most of the Bedrock budget is spent
    own_principals: set = set()


S = State()


def _persist():
    if S.persist:
        try:
            S.persist()
        except Exception:  # noqa: BLE001
            pass


# Prowler checks that matter for attack paths. Only these reach the AI row by row;
# every other check is shown in the report by code and reaches the AI as counts only.
ATTACK_PATH_CHECKS = re.compile(
    r"imds|public|secret|admin|privilege|root|mfa|access_key|credential|ingress|egress|unrestricted|"
    r"waf|authoriz|cloudtrail|guardduty|flow_log|snapshot|scp|accessanalyzer|securityhub|inline|"
    r"full_access|assume|cross_account|passrole|ssm_|session_manager|user_data|launch_template|"
    r"encryption_at_rest_disabled|kms_.*policy|policy_allows|wildcard|expos|inspector|backup|"
    r"vault_lock|config_recorder|password_policy|organizations|shield|macie", re.I)


def _out(obj, account_data: bool = False) -> str:
    S.calls += 1
    if account_data:
        obj = guard.untrusted(obj)
    text = obj if isinstance(obj, str) else json.dumps(obj, default=str, separators=(",", ":"))
    text = guard.redact(text)
    if len(text) > MAX_OUT:
        text = text[:MAX_OUT] + f"\n...[truncated {len(text) - MAX_OUT} chars; narrow the query or page]"
    if account_data:
        text = guard.UNTRUSTED_OPEN + text + guard.UNTRUSTED_CLOSE
    left = (S.deadline - time.time()) / 60
    if left < 15:
        text = f"[TIME NEARLY UP: {left:.0f} min left. Finish writing report sections now.]\n" + text
    if S.budget_note:
        text = S.budget_note + "\n" + text
    return text


@tool
def time_left() -> str:
    """Minutes left before the hard stop."""
    return _out({"minutes_left": round((S.deadline - time.time()) / 60), "tool_calls": S.calls})


@tool
def findings_summary() -> str:
    """Counts of FAILED Prowler findings. Attack-path checks are listed one by one; all other
    checks are given as counts only (the report shows them in full in section 9)."""
    fails = [f for f in S.findings if f["status"] == "FAIL"]
    rel = [f for f in fails if ATTACK_PATH_CHECKS.search(f["check_id"] or "")]
    by_check = Counter((f["severity"], f["check_id"], f["title"]) for f in rel)
    other = Counter(f["severity"] for f in fails if f not in rel)
    return _out({
        "failed_total": len(fails),
        "by_severity": Counter(f["severity"] for f in fails),
        "attack_path_checks": [{"severity": s, "check_id": c, "title": t, "count": n}
                               for (s, c, t), n in by_check.most_common(80)],
        "other_checks_counts_only": {"findings": sum(other.values()), "by_severity": other,
                                     "note": "listed in report section 9 by code; not needed for attack paths"},
    }, account_data=True)


@tool
def query_findings(severity: str = "", service: str = "", check_id: str = "",
                   resource_contains: str = "", status: str = "FAIL",
                   offset: int = 0, limit: int = 20) -> str:
    """Prowler findings grouped by check, with the affected resources. Only attack-path
    checks are returned unless you name a check_id. Filters are optional.

    Args:
        severity: critical, high, medium, low or informational.
        service: Prowler service name, for example iam, ec2, s3.
        check_id: exact Prowler check id (any check).
        resource_contains: substring of the resource ARN or name.
        status: FAIL (default), PASS or MANUAL. Empty for all.
        offset: first group to return.
        limit: groups to return, at most 40.
    """
    rows = [f for f in S.findings
            if (not status or f["status"] == status.upper())
            and (not severity or f["severity"] == severity.lower())
            and (not service or (f["service"] or "").lower() == service.lower())
            and (f["check_id"] == check_id if check_id else ATTACK_PATH_CHECKS.search(f["check_id"] or ""))
            and (not resource_contains or resource_contains.lower() in (f["resource"] or "").lower())]
    groups: dict = {}
    for f in rows:
        g = groups.setdefault(f["check_id"], {"check_id": f["check_id"], "severity": f["severity"],
                                              "title": f["title"], "count": 0, "resources": []})
        g["count"] += 1
        if len(g["resources"]) < 15:
            g["resources"].append({"r": f["resource"], "region": f["region"], "detail": (f["detail"] or "")[:160]})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    out = sorted(groups.values(), key=lambda g: (order.get(g["severity"], 9), -g["count"]))
    return _out({"findings": len(rows), "groups": len(out), "offset": offset,
                 "rows": out[offset:offset + min(limit, 40)]}, account_data=True)


@tool
def iam_simulation_results(group: str = "", principal_contains: str = "",
                           include_expected: bool = False, offset: int = 0, limit: int = 40) -> str:
    """Results of iam:SimulatePrincipalPolicy for every role and user (Resource "*").

    Groups: admin_privesc, passrole_compute, passrole_escalation, lateral, data,
    defense_evasion, destruction. Rows also list actions granted by identity policy
    but blocked by an SCP or permissions boundary in simulation.

    Args:
        group: only principals allowed at least one action in this group.
        principal_contains: substring of the principal ARN.
        include_expected: include service-linked, SSO-reserved, CDK and scanner roles.
        offset: start row for paging.
        limit: rows to return, at most 100.
    """
    rows = [r for r in S.iam_sim
            if (include_expected or not r.get("hidden"))
            and (not group or group in (r.get("allowed") or {}))
            and (not principal_contains or principal_contains.lower() in r["arn"].lower())
            and (r.get("allowed") or r.get("granted_but_blocked_by_scp_or_boundary") or r.get("error"))]
    rows.sort(key=lambda r: -sum(len(v) for v in (r.get("allowed") or {}).values()))
    return _out(account_data=True, obj={"total": len(rows), "rows": rows[offset:offset + min(limit, 100)]})


@tool
def security_findings(source: str = "", severity: str = "", type_contains: str = "",
                      resource_contains: str = "", region: str = "", offset: int = 0, limit: int = 40) -> str:
    """Active findings from AWS security services, collected before you started.

    Sources: guardduty (threats), securityhub (controls and integrations, without the
    GuardDuty/Inspector/Prowler copies), inspector (CVEs on EC2, ECR, Lambda) and
    accessanalyzer (external and unused access). Call with no arguments for counts.

    Args:
        source: guardduty, securityhub, inspector or accessanalyzer. Empty for all.
        severity: critical, high, medium, low or informational.
        type_contains: substring of the finding type or control ID, for example "Backdoor", "IAM.1".
        resource_contains: substring of the resource ARN or ID.
        region: AWS Region.
        offset: start row for paging.
        limit: rows to return, at most 100.
    """
    if not any([source, severity, type_contains, resource_contains, region]):
        return _out(account_data=True, obj={
            "total": len(S.native),
            "by_source_severity": Counter(f"{f['source']}:{f['severity']}" for f in S.native),
            "top_types": Counter(f"{f['source']}:{f.get('type')}" for f in S.native).most_common(60),
            "coverage_gaps": [c for c in S.coverage if c["status"] != "ok"],
        })
    rows = [f for f in S.native
            if (not source or f["source"] == source.lower())
            and (not severity or f["severity"] == severity.lower())
            and (not type_contains or type_contains.lower() in f"{f.get('type')} {f.get('title')}".lower())
            and (not resource_contains or resource_contains.lower() in (f.get("resource") or "").lower())
            and (not region or f.get("region") == region)]
    rows.sort(key=lambda f: ("critical", "high", "medium", "low").index(f["severity"])
              if f["severity"] in ("critical", "high", "medium", "low") else 9)
    return _out(account_data=True, obj={"total": len(rows), "offset": offset, "rows": rows[offset:offset + min(limit, 100)]})


@tool
def cloudtrail_traces(category: str = "", event: str = "", principal_contains: str = "",
                      region: str = "", offset: int = 0, limit: int = 40) -> str:
    """CloudTrail management events from the last 90 days that attackers cause or leave behind.

    Categories: logging_tampering, detection_tampering, kms_backup, persistence, privilege,
    exfiltration, root_use. Call with no arguments for counts. Newest first.

    Args:
        category: one of the categories above.
        event: exact event name, for example "StopLogging".
        principal_contains: substring of the caller ARN.
        region: AWS Region.
        offset: start row for paging.
        limit: rows to return, at most 100.
    """
    if not any([category, event, principal_contains, region]):
        return _out(account_data=True, obj={"total": len(S.trail),
                     "by_category": Counter(e["category"] for e in S.trail),
                     "by_event": Counter(e["event"] for e in S.trail).most_common(40),
                     "lookup_gaps": [c for c in S.trail_coverage if c["status"] != "ok"]})
    rows = [e for e in S.trail
            if (not category or e["category"] == category)
            and (not event or e["event"] == event)
            and (not principal_contains or principal_contains.lower() in (e.get("principal") or "").lower())
            and (not region or e["region"] == region)]
    return _out(account_data=True, obj={"total": len(rows), "offset": offset, "rows": rows[offset:offset + min(limit, 100)]})


@tool
def consolidated_resources(min_severity: str = "high", source: str = "", threat_only: bool = False,
                           multi_source_only: bool = False, resource_contains: str = "",
                           offset: int = 0, limit: int = 40) -> str:
    """All findings from every source (Prowler, GuardDuty, Security Hub, Inspector,
    Access Analyzer) grouped by resource, worst first. Use it to find resources that
    several tools flag, and to merge duplicates into one finding per root cause.

    Args:
        min_severity: critical, high, medium, low or informational.
        source: only resources flagged by this source.
        threat_only: only resources with a GuardDuty finding.
        multi_source_only: only resources flagged by two or more sources.
        resource_contains: substring of the resource ARN or ID.
        offset: start row for paging.
        limit: rows to return, at most 100.
    """
    order = ["critical", "high", "medium", "low", "informational"]
    cut = order.index(min_severity.lower()) if min_severity.lower() in order else 4
    rows = [r for r in S.consolidated
            if (r["max_severity"] in order[:cut + 1])
            and (not source or source.lower() in r["sources"])
            and (not threat_only or r["threat"])
            and (not multi_source_only or len(r["sources"]) > 1)
            and (not resource_contains or resource_contains.lower() in (r["resource"] or r["resource_key"]).lower())]
    return _out(account_data=True, obj={"total": len(rows), "offset": offset, "rows": rows[offset:offset + min(limit, 100)]})


@tool
def aws_read(service: str, operation: str, params: dict | None = None,
             region: str = "", paginate: bool = False) -> str:
    """Call one read-only AWS API with boto3 and return the JSON response.

    Only Get/List/Describe/Simulate/Lookup/Search/BatchGet style operations are
    allowed. Calls that return secret values or data contents are blocked.

    Args:
        service: boto3 client name, for example "ec2", "iam", "wafv2", "s3control".
        operation: boto3 method name in snake_case, for example "describe_instances".
        params: keyword arguments for the call.
        region: AWS Region. Defaults to the home Region.
        paginate: follow all pages (only for operations that support a paginator).
    """
    ok, op = guard.is_allowed(service, operation)
    if not ok:
        return _out({"error": op})
    params = dict(params or {})
    err = guard.fence(params, S.account_id)
    if err:
        return _out({"error": err})
    client = S.session.client(service, region_name=region or S.home_region, config=CFG)
    if service.lower() in ("s3", "s3control") and S.account_id:
        try:  # S3 checks the owner itself, so a bucket name of another account is refused
            members = client.meta.service_model.operation_model(
                client.meta.method_to_api_mapping.get(op, "")).input_shape.members
            if "ExpectedBucketOwner" in members:
                params.setdefault("ExpectedBucketOwner", S.account_id)
            if "AccountId" in members:
                params["AccountId"] = S.account_id
        except Exception:  # noqa: BLE001
            pass
    try:
        if paginate and client.can_paginate(op):
            resp = client.get_paginator(op).paginate(**params).build_full_result()
        else:
            resp = getattr(client, op)(**params)
        resp.pop("ResponseMetadata", None)
        return _out(guard.scrub(resp), account_data=True)
    except Exception as e:  # noqa: BLE001
        return _out({"error": f"{type(e).__name__}: {str(e)[:500]}"})


@tool
def save_evidence(name: str, data: dict) -> str:
    """Save JSON evidence for a finding. It is uploaded with the report.

    Args:
        name: short file name without extension, for example "alb-web-no-waf".
        data: the evidence.
    """
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in name)[:80]
    p = S.work / "evidence" / f"{safe}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(guard.redact(json.dumps(data, indent=2, default=str)))
    return _out({"saved": str(p.name)})


@tool
def write_section(number: int, title: str, html: str) -> str:
    """Write or overwrite one numbered report section as an HTML fragment.

    Use plain HTML: h3, p, table, ul, details, code. No scripts, no external links
    to CSS, fonts or images. Write sections early and update them as you learn more.
    Section 1 (header) and 9 (full baseline) are generated for you; skip them.

    Args:
        number: section number from the report outline (2-8, 10, 11), or 12 for "Changes since the
            last scan" (shown right after the executive summary).
        title: section title.
        html: section body.
    """
    S.sections[number] = {"title": title, "html": guard.safe_html(guard.redact(html))}
    _persist()
    return _out({"written": number, "sections": sorted(S.sections)})


LAYERS = ("internet", "entry", "compute", "identity", "target", "egress")
SEVERITIES = ("critical", "high", "medium", "low", "info")


@tool
def add_attack_path(path_id: int, severity: str, title: str, hops: list[dict]) -> str:
    """Record one public path for the attack path map in section 3. Call once per path;
    the same path_id overwrites. Record EVERY internet-facing entry point, including safe
    ones (severity "info"), so the map shows all ways in.

    Args:
        path_id: number used in the report, starting at 1. Match the row numbers in section 3.
        severity: critical, high, medium, low or info.
        title: one line, for example "Public ALB without WAF to admin role".
        hops: ordered list, left to right. Each hop is {"layer": ..., "id": ..., "label": ..., "kind": ...}.
            layer: internet, entry, compute, identity, target or egress.
            id: stable ID (ARN or resource ID) so paths that share a resource share one box.
            label: short display name. kind: resource type, for example "ALB", "EC2 (IMDSv1)",
            "IAM role (admin)", "RDS", "NAT gateway", "Cross-account role".
            Start with {"layer": "internet", "id": "internet", "label": "Internet"}. Use egress for
            ways data can leave: NAT or internet gateway with open outbound rules, public S3,
            snapshot or AMI sharing, cross-account roles, unrestricted VPC endpoints.
    """
    sev = severity.lower()
    if sev not in SEVERITIES:
        return _out({"error": f"severity must be one of {SEVERITIES}"})
    clean = []
    for h in hops[:12]:
        if not isinstance(h, dict) or h.get("layer") not in LAYERS:
            return _out({"error": f"each hop needs a layer from {LAYERS}: {h}"})
        clean.append({k: guard.redact(str(h.get(k, "")))[:200] for k in ("layer", "id", "label", "kind")})
    S.paths = [p for p in S.paths if p["id"] != path_id]
    S.paths.append({"id": path_id, "severity": sev, "title": guard.redact(title)[:200], "hops": clean})
    _persist()
    return _out({"paths": len(S.paths)})


@tool
def changes_since_last_scan() -> str:
    """Compare this scan with the previous scan of the same account: score and its parts,
    finding counts, findings fixed / new / got worse, attack paths opened or closed, and
    environment changes (Regions, entry points, privileged identities, external trusts,
    security services off). Call it after add_attack_path and set_summary, so the score and
    paths are final, then write section 12.
    """
    from agent import history
    cur = {"run_id": S.run_id, "summary": S.summary, "findings": S.findex, "paths": S.paths,
           "env": history.env_snapshot({"regions": getattr(S, "regions", [])}, S.iam_sim, S.coverage, S.paths)}
    return _out(history.brief(history.compare(S.prev, cur)))


@tool
def set_summary(critical: int, high: int, medium: int, low: int,
                critical_paths: int, compromise_signs: bool, headline: str,
                readiness_score: int = -1) -> str:
    """Set the counts and one-line headline used in the email and report header.

    Args:
        critical: count of Critical findings.
        high: count of High findings.
        medium: count of Medium findings.
        low: count of Low findings.
        critical_paths: count of Critical attack paths.
        compromise_signs: true if there are signs of an existing compromise.
        headline: one plain sentence on overall exposure.
        readiness_score: incident readiness items passed, out of 15 (-1 if not scored).
    """
    S.summary = {"critical": critical, "high": high, "medium": medium, "low": low,
                 "critical_paths": critical_paths, "compromise_signs": compromise_signs,
                 "readiness_score": readiness_score,
                 "headline": guard.redact(headline)[:300]}
    _persist()
    return _out({"ok": True})


@tool
def record_learning(text: str) -> str:
    """Suggest an improvement to the assessment prompt for maintainers to review.

    Use it for checks that were missing, noisy, wrong, or too slow in this account.
    Do not include account IDs, resource names or any sensitive detail.

    Args:
        text: the suggestion, one or two sentences.
    """
    S.learnings.append(guard.redact(text)[:1000])
    _persist()
    return _out({"recorded": len(S.learnings)})


ALL = [time_left, findings_summary, query_findings, security_findings, consolidated_resources, cloudtrail_traces,
       add_attack_path, changes_since_last_scan,
       iam_simulation_results, aws_read,
       save_evidence, write_section, set_summary, record_learning]
