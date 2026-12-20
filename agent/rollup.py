"""Organization roll-up: runs once after every account scan in an Organization run.

Reads each account's summary and IAM data from S3, finds cross-account attack paths
(a role in one account that trusts another account with a critical path or active
threats), checks Organization-level controls, and writes one index report and email.
"""
import html
import json
import logging
import os
import sys

import boto3
from botocore.config import Config

from agent import guard

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stdout)
log = logging.getLogger("rollup")
ENV = os.environ.get
CFG = Config(retries={"max_attempts": 10, "mode": "adaptive"})
PRIV = ("admin_privesc", "passrole_escalation")


def _get_json(s3, bucket, key, default=None):
    try:
        return json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    except Exception:  # noqa: BLE001
        return default


def cross_account_paths(accounts: dict, sims: dict, org_ids: set) -> list[dict]:
    """Edges source account -> trusting role in target account, rated by risk."""
    out = []
    for target, rows in sims.items():
        for r in rows or []:
            for t in r.get("external_trust", []):
                src = t.get("account") or t.get("principal")
                priv = sorted(g for g in PRIV if g in (r.get("allowed") or {}))
                src_sum = accounts.get(src, {}).get("summary", {})
                if t["kind"] == "federated":
                    continue
                if src == "*" or t["kind"] == "any":
                    risk, why = ("critical" if priv else "high"), "trusts any AWS principal"
                    if t.get("guarded"):
                        risk, why = "medium", "trusts any principal, limited by a condition"
                elif src not in org_ids:
                    risk = "high" if priv and not t.get("guarded") else "medium"
                    why = "trusts an account outside the Organization" + ("" if not t.get("guarded") else " (with condition)")
                elif src_sum.get("critical_paths") or src_sum.get("compromise_signs"):
                    risk = "critical" if priv else "high"
                    why = "trusted account has critical paths or active threats"
                elif priv:
                    risk, why = "medium", "privileged role reachable from another account"
                else:
                    continue
                out.append({"risk": risk, "why": why, "source": src, "target_account": target,
                            "role": r["arn"], "privileged": priv, "guarded": t.get("guarded", False),
                            "principal": t.get("principal")})
    order = {"critical": 0, "high": 1, "medium": 2}
    return sorted(out, key=lambda x: order[x["risk"]])


def org_controls(sess) -> dict:
    org = sess.client("organizations", config=CFG)
    out = {}
    try:
        out["organization"] = org.describe_organization()["Organization"]
    except Exception as e:  # noqa: BLE001
        out["organization_error"] = str(e)[:200]
    try:
        scps = org.list_policies(Filter="SERVICE_CONTROL_POLICY")["Policies"]
        out["scps"] = [{"name": p["Name"], "aws_managed": p.get("AwsManaged")} for p in scps]
    except Exception:  # noqa: BLE001
        out["scps_error"] = "not readable from this account (needs management or Organizations delegated admin)"
    try:
        admins = {}
        for svc in ("guardduty.amazonaws.com", "securityhub.amazonaws.com", "inspector2.amazonaws.com",
                    "access-analyzer.amazonaws.com", "config.amazonaws.com", "macie.amazonaws.com"):
            d = org.list_delegated_administrators(ServicePrincipal=svc).get("DelegatedAdministrators", [])
            admins[svc.split(".")[0]] = [a["Id"] for a in d]
        out["delegated_admins"] = admins
    except Exception as e:  # noqa: BLE001
        out["delegated_admins_error"] = str(e)[:200]
    return out


def narrative(digest: dict) -> str:
    """One Bedrock call for a short Organization-level summary. Optional."""
    try:
        from strands import Agent
        from strands.models import BedrockModel
        from agent import prompt_loader
        text, _ = prompt_loader.load(ENV("PROMPT_SOURCE", "bundled"), ENV("PROMPT_REPO", ""),
                                     ENV("PROMPT_REF", "main"), files=["rollup.md"])
        model = BedrockModel(model_id=ENV("MODEL_ID"), region_name=ENV("BEDROCK_REGION") or ENV("AWS_REGION"),
                             max_tokens=6000)
        agent = Agent(model=model, system_prompt=text, tools=[], callback_handler=None)
        return guard.safe_html(guard.redact(str(agent(json.dumps(digest, default=str)[:150000]))))
    except Exception as e:  # noqa: BLE001
        log.warning("narrative skipped: %s", e)
        return ""


def _org_score(accounts: dict) -> str:
    """Organization score = the average of account scores, shown with the weakest account."""
    from agent import score
    vals = [(a["summary"].get("security_readiness"), aid) for aid, a in accounts.items()
            if isinstance(a.get("summary", {}).get("security_readiness"), int)]
    if not vals:
        return ""
    avg = round(sum(v for v, _ in vals) / len(vals))
    worst = min(vals)
    grade = next(g for g in score.GRADES if avg >= g[0])
    return (f"<div style='border:2px solid {grade[3]};border-radius:10px;padding:12px 18px;margin:12px 0'>"
            f"<div style='font-size:13px;color:#5f6b7a;text-transform:uppercase'>Security Readiness Score (average of {len(vals)} accounts)</div>"
            f"<div style='font-size:30px;font-weight:700;color:{grade[3]}'>{avg} / 100 · {grade[1]} {grade[2]}</div>"
            f"<p>Weakest account: <code>{html.escape(worst[1])}</code> at {worst[0]}. An attacker needs only one weak account.</p></div>")


def _org_stats(accounts: dict) -> str:
    rows, tot_s, tot_in, tot_out, tot_usd = "", 0, 0, 0, 0.0
    for aid, a in sorted(accounts.items()):
        st = (a.get("summary") or {}).get("run_stats") or {}
        u, c = st.get("usage") or {}, st.get("cost") or {}
        tot_s += st.get("total_seconds") or 0
        tot_in += u.get("input") or 0
        tot_out += u.get("output") or 0
        tot_usd += c.get("total_usd") or 0
        rows += (f"<tr><td><code>{html.escape(aid)}</code></td><td>{round((st.get('total_seconds') or 0) / 60)} min</td>"
                 f"<td>{u.get('input', 0):,}</td><td>{u.get('output', 0):,}</td><td>${c.get('total_usd', 0):,.2f}</td></tr>")
    return (f"<p>Approx. cost from AWS list prices, without discounts or tax. Accounts run {html.escape(os.environ.get('MAX_CONCURRENCY', 'a few'))} at a time, "
            "so wall-clock time is shorter than the sum.</p>"
            f"<table style='width:auto'><tr><th>Account</th><th>Time</th><th>Input tokens</th><th>Output tokens</th><th>Approx. cost</th></tr>{rows}"
            f"<tr><td><b>Total</b></td><td><b>{round(tot_s / 60)} min</b></td><td><b>{tot_in:,}</b></td><td><b>{tot_out:,}</b></td>"
            f"<td><b>${tot_usd:,.2f}</b></td></tr></table>")


def build_html(run_id, accounts, skipped, paths, controls, story, bucket, region) -> str:
    e = html.escape
    tot = {k: sum((a.get("summary") or {}).get(k) or 0 for a in accounts.values())
           for k in ("critical", "high", "medium", "low", "critical_paths")}
    threats = [a for a in accounts.values() if (a.get("summary") or {}).get("compromise_signs")]
    rows = ""
    for aid, a in sorted(accounts.items(), key=lambda kv: (kv[1].get("summary") or {}).get("security_readiness", 101)):
        s = a.get("summary") or {}
        link = (f"https://s3.console.aws.amazon.com/s3/buckets/{bucket}?prefix=reports/{aid}/{run_id}/&region={region}")
        rows += (f"<tr><td><code>{e(aid)}</code></td><td>{e(a.get('name', ''))}</td><td>{e(s.get('status', 'NO REPORT'))}</td>"
                 f"<td><b>{s.get('security_readiness', '')}</b> {e(s.get('grade', ''))}</td>"
                 + "".join(f"<td>{s.get(k, '')}</td>" for k in ("critical_paths", "critical", "high", "medium", "low"))
                 + f"<td>{(str(s['readiness_score']) + '/15') if isinstance(s.get('readiness_score'), int) and s['readiness_score'] >= 0 else ''}</td>"
                 + f"<td>{'YES' if s.get('compromise_signs') else ''}</td><td>{e(s.get('headline', ''))}</td>"
                 f"<td><a href='{e(link)}'>report</a></td></tr>")
    prow = "".join(
        f"<tr><td><span class='sev {p['risk']}'>{p['risk']}</span></td><td><code>{e(p['source'])}</code></td>"
        f"<td><code>{e(p['role'])}</code></td><td>{e(', '.join(p['privileged']) or '-')}</td>"
        f"<td>{'yes' if p['guarded'] else 'no'}</td><td>{e(p['why'])}</td></tr>" for p in paths[:300])
    sk = "".join(f"<tr><td><code>{e(x['id'])}</code></td><td>{e(x.get('name', ''))}</td><td>{e(x['reason'])}</td></tr>"
                 for x in skipped)
    da = controls.get("delegated_admins") or {}
    da_rows = "".join(f"<tr><td>{e(k)}</td><td>{e(', '.join(v) or 'none')}</td></tr>" for k, v in da.items())
    scps = controls.get("scps")
    scp_html = (f"<p>{len(scps)} SCPs: {e(', '.join(x['name'] for x in scps))}</p>" if scps is not None
                else f"<p>{e(controls.get('scps_error', ''))}</p>")
    csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
    from agent.report import CSS
    return f"""<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='Content-Security-Policy' content="{csp}">
<title>CONFIDENTIAL - Organization attack path summary {e(run_id)}</title><style>{CSS}</style></head><body><main>
<p><span class="conf">CONFIDENTIAL</span> &nbsp; read-only scan</p>
<h1>Organization attack path summary</h1>
{_org_score(accounts)}
<table class="meta"><tr><td>Run</td><td>{e(run_id)}</td></tr>
<tr><td>Organization</td><td>{e((controls.get('organization') or {}).get('Id', ''))}</td></tr>
<tr><td>Accounts scanned</td><td>{len(accounts)} (skipped {len(skipped)})</td></tr></table>
<div class="cards">{''.join(f"<div class='card'><span class='sev {k}'>{k}</span><b>{tot[k]}</b></div>" for k in ('critical', 'high', 'medium', 'low'))}
<div class='card'>Critical paths<b>{tot['critical_paths']}</b></div><div class='card'>Cross-account paths<b>{len(paths)}</b></div></div>
{"<p class='sev critical'>Signs of an existing compromise in " + str(len(threats)) + " account(s). Read those reports first.</p>" if threats else ""}
<h2>Summary</h2>{story or "<p><i>No narrative in this run.</i></p>"}
<h2>Accounts</h2><table><tr><th>Account</th><th>Name</th><th>Status</th><th>Readiness score</th><th>Critical paths</th><th>Critical</th><th>High</th>
<th>Medium</th><th>Low</th><th>Readiness</th><th>Compromise</th><th>Headline</th><th></th></tr>{rows}</table>
<h2>Cross-account attack paths</h2>
<p>Roles that another account can assume. Risk is higher when the role is privileged and the trusted account is outside the Organization,
has critical paths, or shows signs of compromise.</p>
<table><tr><th>Risk</th><th>Trusted principal / account</th><th>Role</th><th>Privileged actions</th><th>Condition</th><th>Why</th></tr>{prow}</table>
<h2>Organization controls</h2>{scp_html}
<h3>Delegated administrators</h3><table><tr><th>Service</th><th>Account</th></tr>{da_rows}</table>
<h2>Run statistics</h2>{_org_stats(accounts)}
<h2>Skipped accounts</h2>{"<table><tr><th>Account</th><th>Name</th><th>Reason</th></tr>" + sk + "</table>" if sk else "<p>None.</p>"}
</main></body></html>"""


def org_dashboard(runs: list[dict], bucket: str, region: str) -> str:
    """runs: [{"run_id", "accounts": {id: summary}}] oldest first."""
    from agent import history, score
    from agent.report import CSS
    e = html.escape
    if not runs:
        return ""
    def avg(r):
        v = [s.get("security_readiness") for s in r["accounts"].values() if isinstance(s.get("security_readiness"), int)]
        return round(sum(v) / len(v)) if v else None
    lab = lambda r: r["run_id"][:8]
    charts = (history._chart([(lab(r), avg(r)) for r in runs], "#232f3e", 100, "Average Security Readiness Score")
              + history._chart([(lab(r), sum((s.get("critical_paths") or 0) for s in r["accounts"].values())) for r in runs],
                               "#b00020", max([sum((s.get("critical_paths") or 0) for s in r["accounts"].values()) for r in runs] + [1]),
                               "Critical attack paths, all accounts"))
    ids = sorted({a for r in runs for a in r["accounts"]})
    head = "".join(f"<th>{e(lab(r))}</th>" for r in runs[-8:])
    rows = ""
    for aid in sorted(ids, key=lambda a: (runs[-1]["accounts"].get(a) or {}).get("security_readiness", 101)):
        cells = ""
        prev = None
        for r in runs[-8:]:
            v = (r["accounts"].get(aid) or {}).get("security_readiness")
            g = next((x for x in score.GRADES if isinstance(v, int) and v >= x[0]), None)
            arrow = "" if prev is None or v is None else history._arrow(prev, v)
            cells += f"<td style='color:{g[3] if g else '#999'};font-weight:700'>{'' if v is None else v} {arrow}</td>"
            prev = v if v is not None else prev
        dash = f"../reports/{aid}/dashboard.html"
        rows += f"<tr><td><code>{e(aid)}</code></td>{cells}<td><a href='{e(dash)}'>trends</a></td></tr>"
    csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
    last = avg(runs[-1])
    return f"""<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='Content-Security-Policy' content="{csp}">
<title>CONFIDENTIAL - Organization security trends</title><style>{CSS}</style></head><body><main>
<p><span class="conf">CONFIDENTIAL</span> &nbsp; read-only scans</p>
<h1>Organization security trends</h1>
<p>{len(runs)} Organization scans. Latest average score <b>{last if last is not None else '–'}</b> across {len(runs[-1]['accounts'])} accounts.</p>
{charts}
<h2>Score per account (last {min(8, len(runs))} scans)</h2>
<p>Weakest accounts first. ▲ better, ▼ worse than the scan before.</p>
<table><tr><th>Account</th>{head}<th></th></tr>{rows}</table>
<p>Each run's summary is in <code>org-reports/&lt;run-id&gt;/index.html</code>. Account trend links work when the bucket folders are downloaded together.</p>
</main></body></html>"""


def main() -> int:
    run_id, bucket, region = ENV("RUN_ID"), ENV("REPORT_BUCKET"), ENV("AWS_REGION", "us-east-1")
    sess = boto3.Session(region_name=region)
    s3 = sess.client("s3", config=CFG)
    plan = _get_json(s3, bucket, f"org-reports/{run_id}/targets.json", {}) or {}
    accounts = {}
    sims = {}
    for t in plan.get("targets", []):
        aid = t["id"]
        summ = _get_json(s3, bucket, f"reports/{aid}/{run_id}/summary.json")
        accounts[aid] = {"name": t.get("name", ""), "summary": summ or {"status": "NO REPORT"}}
        sims[aid] = _get_json(s3, bucket, f"reports/{aid}/{run_id}/iam_simulation.json", [])
    controls = org_controls(sess)
    org_ids = set(accounts)
    try:
        for p in sess.client("organizations", config=CFG).get_paginator("list_accounts").paginate():
            org_ids |= {a["Id"] for a in p["Accounts"]}
    except Exception:  # noqa: BLE001
        pass
    paths = cross_account_paths(accounts, sims, org_ids)
    digest = {"accounts": {k: v["summary"] for k, v in accounts.items()}, "cross_account_paths": paths[:100],
              "skipped": plan.get("skipped", []), "org_controls": controls}
    story = narrative(digest)
    page = build_html(run_id, accounts, plan.get("skipped", []), paths, controls, story, bucket, region)
    prefix = f"org-reports/{run_id}/"
    for name, body in (("index.html", page), ("rollup.json", json.dumps(digest, indent=1, default=str))):
        s3.put_object(Bucket=bucket, Key=prefix + name, Body=guard.redact(body).encode(), ServerSideEncryption="aws:kms")
    try:
        hist = []
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="org-reports/", Delimiter="/"):
            for c in page.get("CommonPrefixes", []):
                rid = c["Prefix"].rstrip("/").rsplit("/", 1)[-1]
                d = _get_json(s3, bucket, f"org-reports/{rid}/rollup.json")
                if d:
                    hist.append({"run_id": rid, "accounts": d.get("accounts", {})})
        dash = org_dashboard(sorted(hist, key=lambda r: r["run_id"]), bucket, region)
        if dash:
            s3.put_object(Bucket=bucket, Key="org-reports/dashboard.html", Body=guard.redact(dash).encode(),
                          ServerSideEncryption="aws:kms", ContentType="text/html")
    except Exception:  # noqa: BLE001
        log.exception("org dashboard failed")
    crit = sum((a["summary"].get("critical_paths") or 0) for a in accounts.values())
    threats = [k for k, a in accounts.items() if a["summary"].get("compromise_signs")]
    missing = [k for k, a in accounts.items() if a["summary"].get("status") != "COMPLETED"]
    msg = "\n".join([
        f"Organization run {run_id}: {len(accounts)} accounts scanned, {len(plan.get('skipped', []))} skipped.",
        f"Critical attack paths: {crit}. Cross-account paths: {len(paths)} "
        f"({sum(1 for p in paths if p['risk'] == 'critical')} critical).",
        f"Accounts with signs of compromise: {', '.join(threats) or 'none'}",
        f"Accounts without a complete report: {', '.join(missing) or 'none'}",
        "",
        f"Summary: s3://{bucket}/{prefix}index.html",
        f"Trends dashboard: s3://{bucket}/org-reports/dashboard.html",
        f"Open in console (sign in first): https://s3.console.aws.amazon.com/s3/buckets/{bucket}?prefix={prefix}&region={region}",
    ])
    if ENV("TOPIC_ARN"):
        sess.client("sns").publish(TopicArn=ENV("TOPIC_ARN"), Message=msg,
                                   Subject=f"[AttackPath] Organization: {crit} critical paths in {len(accounts)} accounts"[:100])
    log.info("ORG REPORT s3://%s/%sindex.html", bucket, prefix)
    return 0


if __name__ == "__main__":
    sys.exit(main())
