"""Entry point of the scanner container. Runs once, uploads the report, exits.

When this process exits, the Fargate task stops, so nothing keeps running or billing.
"""
import datetime as dt
import json
import logging
import os
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import boto3
from botocore.config import Config

from agent import cost, guard, history, inventory, score, native_findings, prompt_loader, prowler_runner, report, tools, trail_events

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stdout)
for noisy in ("botocore", "urllib3", "strands"):
    logging.getLogger(noisy).setLevel(logging.WARNING)
log = logging.getLogger("main")

ENV = os.environ.get
BUCKET = ENV("REPORT_BUCKET", "")
TOPIC = ENV("TOPIC_ARN", "")
MODEL_ID = ENV("MODEL_ID", "")
REGION = ENV("AWS_REGION") or ENV("AWS_DEFAULT_REGION") or "us-east-1"
BEDROCK_REGION = ENV("BEDROCK_REGION", REGION)
SCAN_REGIONS = ENV("SCAN_REGIONS", "auto")
MAX_MIN = int(ENV("MAX_RUNTIME_MINUTES", "240"))
THINKING = int(ENV("THINKING_BUDGET", "16000"))
MAX_TOKENS = int(ENV("MAX_TOKENS", "32000"))
STACK = ENV("STACK_NAME", "attackpath-agent")
WORK = Path(ENV("WORK_DIR", "/work"))
MODE = ENV("MODE", "scan")
TARGET = ENV("TARGET_ACCOUNT_ID", "")
MEMBER_ROLE = ENV("MEMBER_ROLE_NAME", "AttackPathScannerRole")
EXTERNAL_ID = ENV("EXTERNAL_ID", "")
NOTIFY = ENV("NOTIFY", "true").lower() == "true"


class Run:
    started = time.time()
    run_id = ENV("RUN_ID") or dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    facts: dict = {}
    prowler_results: list = []
    prompt_meta: dict = {}
    status = "FAILED"
    error = ""
    phases: dict = {}
    agent = None
    _mark = time.time()

    @classmethod
    def phase(cls, name: str) -> None:
        now = time.time()
        cls.phases[name] = round(now - cls._mark, 1)
        cls._mark = now
    finished = threading.Event()


R = Run()


def build_agent(system_prompt: str):
    from strands import Agent
    from strands.models import BedrockModel
    try:
        from strands.agent.conversation_manager import SummarizingConversationManager as CM
        cm = CM()
    except Exception:  # noqa: BLE001
        from strands.agent.conversation_manager import SlidingWindowConversationManager as CM
        cm = CM(window_size=60)
    extra = {"thinking": {"type": "enabled", "budget_tokens": THINKING}} if THINKING > 0 else None
    model = BedrockModel(
        model_id=MODEL_ID, region_name=BEDROCK_REGION, max_tokens=max(MAX_TOKENS, THINKING + 8000),
        additional_request_fields=extra,
        boto_client_config=Config(read_timeout=900, connect_timeout=30,
                                  retries={"max_attempts": 12, "mode": "adaptive"}),
    )
    return Agent(model=model, system_prompt=system_prompt, tools=tools.ALL,
                 conversation_manager=cm, callback_handler=None)


def task_message() -> str:
    f = R.facts
    fails = sum(1 for x in tools.S.findings if x["status"] == "FAIL")
    bad = [r["service"] for r in R.prowler_results if r["status"] != "ok"]
    return f"""Run the assessment now. You are running unattended: nobody will answer questions.
{"This scan is part of an Organization scan run from the hub account " + os.environ.get("HUB_ACCOUNT", "") + "." if TARGET else ""}
Use the defaults from the prompt wherever it says "ask me".

Target (already confirmed by the customer at setup): account {f['account_id']} {f.get('alias') or ''}
Identity used: {f['identity_arn']} (SecurityAudit + ViewOnlyAccess, explicit deny on secret reads)
Regions with resources: {', '.join(f['regions'])}. Home Region: {REGION}.
Prowler is done: {len(R.prowler_results)} services, {fails} failed checks. Services that did not finish: {bad or 'none'}.
IAM simulation is done for {len(tools.S.iam_sim)} principals.
AWS security services: {len(tools.S.native)} active findings ({dict(Counter(f['source'] for f in tools.S.native))}).
Sources that failed or are off: {[f"{c['source']}@{c['region']}" for c in tools.S.coverage if c['status'] != 'ok'][:30] or 'none'}.
CloudTrail traces (last 90 days, tampering, KMS/backup, persistence, root use): {len(tools.S.trail)} events
({dict(Counter(e['category'] for e in tools.S.trail))}).
Consolidated by resource: {len(tools.S.consolidated)} resources, {sum(1 for r in tools.S.consolidated if len(r['sources']) > 1)} flagged by 2+ sources.
Previous scan of this account: {(tools.S.prev or {}).get('run_id') or 'none (first scan)'}.
Time budget: {round((tools.S.deadline - time.time()) / 60)} minutes. Call time_left() now and then.

Start with security_findings(source="guardduty") for active threats, then findings_summary(),
security_findings(), consolidated_resources(min_severity="high") and iam_simulation_results(group="admin_privesc").
Write report sections as soon as you have content, and call set_summary() before you finish."""


def upload_and_notify() -> None:
    if R.finished.is_set():
        return
    R.finished.set()
    s3 = boto3.client("s3", region_name=REGION)
    acct = R.facts.get("account_id", "unknown")
    prefix = f"reports/{acct}/{R.run_id}/"
    run_dir = WORK / R.run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    if R.agent is not None and "AI analysis and report writing (Bedrock)" not in R.phases:
        R.phase("AI analysis and report writing (Bedrock)")
    R.phase("Report build and upload")
    usage = cost.usage_of(R.agent) if R.agent is not None else {}
    total_s = time.time() - R.started
    cpu, mem = int(ENV("TASK_CPU", "2048")) / 1024, int(ENV("TASK_MEMORY", "8192")) / 1024
    stats = {"total_seconds": round(total_s), "phases": dict(R.phases), "usage": usage, "model": MODEL_ID,
             "cpu": cpu, "mem_gb": mem, "api_reads": (usage.get("tool_calls") or {}).get("aws_read", 0),
             "cost": cost.estimate(MODEL_ID, usage, REGION, total_s, cpu, mem)}
    changes = {}
    try:
        sc0 = score.compute(tools.S.summary, tools.S.paths)
        env = history.env_snapshot(R.facts, tools.S.iam_sim, tools.S.coverage, tools.S.paths)
        cur = {"run_id": R.run_id, "summary": {**tools.S.summary, "security_readiness": sc0["score"]},
               "findings": tools.S.findex, "env": env, "paths": tools.S.paths}
        changes = history.compare(tools.S.prev, cur)
        (run_dir / "findings_index.json").write_text(json.dumps(tools.S.findex, indent=0))
        (run_dir / "env_snapshot.json").write_text(json.dumps(env, indent=1))
        (run_dir / "changes.json").write_text(json.dumps(changes, indent=1, default=str))
    except Exception:  # noqa: BLE001
        log.exception("comparison failed")
    change_sum = {} if not changes or changes.get("first_scan") else {
        "previous_run": changes["previous_run"], "score_delta": changes["score"]["delta"],
        "verdict": changes["verdict"]["word"],
        "fixed": len((changes.get("findings") or {}).get("fixed", [])),
        "new": len((changes.get("findings") or {}).get("new", []))}
    try:
        page = report.build(R.facts, tools.S.sections, tools.S.summary, tools.S.findings,
                            R.prowler_results, tools.S.native, tools.S.coverage, R.prompt_meta,
                            R.status + (f": {R.error}" if R.error else ""), tools.S.paths, changes, stats)
        (run_dir / "attack_paths.json").write_text(json.dumps(tools.S.paths, indent=1))
        (run_dir / "report.html").write_text(guard.redact(page))
        sc = score.compute(tools.S.summary, tools.S.paths)
        (run_dir / "summary.json").write_text(json.dumps(
            {**tools.S.summary, "security_readiness": sc["score"], "grade": sc["grade"], "score_parts": sc["parts"], "changes": change_sum, "run_stats": stats, "status": R.status, "error": R.error, "facts": R.facts,
             "prompt": R.prompt_meta, "minutes": round((time.time() - R.started) / 60)}, indent=2, default=str))
        if tools.S.learnings:
            (run_dir / "learnings.md").write_text(
                "# Suggested prompt improvements\n\nReview, then open a PR on prompts/ if useful.\n\n"
                + "\n".join(f"- {x}" for x in tools.S.learnings) + "\n")
        for p in run_dir.rglob("*"):
            if p.is_file() and p.suffix in {".html", ".json", ".csv", ".md", ".log"}:
                body = guard.redact(p.read_text(errors="replace"))
                s3.put_object(Bucket=BUCKET, Key=prefix + str(p.relative_to(run_dir)), Body=body.encode(),
                              ServerSideEncryption="aws:kms")
        # Trends across every scan of this account, rebuilt each run.
        dash = history.render_dashboard(acct, R.facts.get("alias", ""),
                                        history.load_all_summaries(s3, BUCKET, acct), BUCKET, REGION)
        if dash:
            s3.put_object(Bucket=BUCKET, Key=f"reports/{acct}/dashboard.html", Body=guard.redact(dash).encode(),
                          ServerSideEncryption="aws:kms", ContentType="text/html")
    except Exception as e:  # noqa: BLE001
        log.exception("upload failed")
        R.error = (R.error + f"; upload failed: {e}").strip("; ")
    s = tools.S.summary
    sc = score.compute(s, tools.S.paths)
    console = f"https://s3.console.aws.amazon.com/s3/buckets/{BUCKET}?prefix={prefix}&region={REGION}"
    lines = [
        f"Status: {R.status}" + (f" ({R.error})" if R.error else ""),
        f"Account: {acct} {R.facts.get('alias', '')}",
        f"Run: {R.run_id}  ({round((time.time() - R.started) / 60)} min)",
        "",
        f"Security Readiness Score: {sc['score']}/100 ({sc['grade']}, {sc['label']})"
        + (f"  {'+' if change_sum['score_delta'] >= 0 else ''}{change_sum['score_delta']} since last scan: "
           f"{change_sum['verdict']} ({change_sum['fixed']} fixed, {change_sum['new']} new)" if change_sum else "  (first scan)"),
        f"Critical: {s.get('critical', '-')}  High: {s.get('high', '-')}  Medium: {s.get('medium', '-')}  "
        f"Low: {s.get('low', '-')}  Critical attack paths: {s.get('critical_paths', '-')}",
        f"Incident readiness: {str(s['readiness_score']) + '/15' if isinstance(s.get('readiness_score'), int) and s['readiness_score'] >= 0 else '-'}",
        f"Signs of existing compromise: {'YES - read section 2 first' if s.get('compromise_signs') else 'none found'}",
        s.get("headline", ""),
        "",
        f"Report: s3://{BUCKET}/{prefix}report.html",
        f"Open in console (sign in first): {console}",
        f"Trends dashboard: s3://{BUCKET}/reports/{acct}/dashboard.html",
        f"Run: {round(total_s / 60)} min, Bedrock {usage.get('input', 0):,} input / {usage.get('output', 0):,} output tokens, "
        f"approx. ${stats['cost']['total_usd']:,.2f}",
        f"Prompt used: {R.prompt_meta.get('source')} {R.prompt_meta.get('url') or R.prompt_meta.get('sha', '')}",
    ]
    if tools.S.learnings:
        lines.append(f"Prompt improvement suggestions: {len(tools.S.learnings)} (learnings.md)")
    subject = (f"[AttackPath] {acct}: readiness {sc['score']}/100 ({sc['grade']}), "
               f"{s.get('critical_paths', '?')} critical paths")[:100]
    try:
        if TOPIC and NOTIFY:
            boto3.client("sns", region_name=REGION).publish(TopicArn=TOPIC, Subject=subject, Message="\n".join(lines))
    except Exception:  # noqa: BLE001
        log.exception("sns publish failed")
    log.info("REPORT s3://%s/%sreport.html", BUCKET, prefix)


def watchdog() -> None:
    """Hard stop: upload whatever exists and exit, so a stuck run cannot bill forever."""
    time.sleep(max(60, tools.S.deadline - time.time() + 10 * 60))
    if not R.finished.is_set():
        log.error("hard stop reached")
        R.status, R.error = "PARTIAL", "hard time limit reached"
        upload_and_notify()
        os._exit(2)


def main() -> int:
    tools.S.work = WORK / R.run_id
    tools.S.work.mkdir(parents=True, exist_ok=True)
    tools.S.deadline = R.started + MAX_MIN * 60
    tools.S.home_region = REGION
    hub = boto3.Session(region_name=REGION)
    role_arn = ""
    try:
        if TARGET and TARGET != hub.client("sts").get_caller_identity()["Account"]:
            role_arn = f"arn:aws:iam::{TARGET}:role/{MEMBER_ROLE}"
            sess = inventory.assumed_session(role_arn, EXTERNAL_ID, REGION)
            sess.client("sts").get_caller_identity()  # fail now, not hours later
        else:
            sess = hub
    except Exception as e:  # noqa: BLE001
        R.facts = {"account_id": TARGET or "unknown"}
        R.error = f"cannot use the scanner role in {TARGET}: {e}"
        upload_and_notify()
        return 1
    tools.S.session = sess
    threading.Thread(target=watchdog, daemon=True).start()
    try:
        R.facts = inventory.account_facts(sess)
        R.facts.update({"date": dt.date.today().isoformat(), "model": MODEL_ID})
        log.info("account %s identity %s", R.facts["account_id"], R.facts["identity_arn"])
        R.facts["regions"] = (inventory.regions_with_resources(sess, REGION) if SCAN_REGIONS == "auto"
                              else [r.strip() for r in SCAN_REGIONS.split(",") if r.strip()])
        R.phase("Setup and Region discovery")
        system_prompt, R.prompt_meta = prompt_loader.load(
            ENV("PROMPT_SOURCE", "bundled"), ENV("PROMPT_REPO", ""), ENV("PROMPT_REF", "main"))

        # Prowler, IAM simulation and the AWS security services run side by side.
        prowler_budget = int(MAX_MIN * 60 * 0.45)
        with ThreadPoolExecutor(4) as pool:
            sim = pool.submit(inventory.iam_simulation, sess, STACK, R.facts["account_id"])
            nat = pool.submit(native_findings.collect, sess, R.facts["regions"])
            trl = pool.submit(trail_events.collect, sess, R.facts["regions"])
            pr = pool.submit(prowler_runner.run_all, R.facts["regions"], tools.S.work / "prowler",
                             4, min(600, prowler_budget), min(1500, prowler_budget), role_arn, EXTERNAL_ID)
            try:
                R.prowler_results = pr.result(timeout=prowler_budget * 2 + 120)
            except Exception as e:  # noqa: BLE001
                log.exception("prowler phase failed")
                R.error = f"prowler: {e}"
            tools.S.iam_sim = sim.result()
            try:
                tools.S.native, tools.S.coverage = nat.result()
            except Exception as e:  # noqa: BLE001
                log.exception("security service findings failed")
                R.error = (R.error + f"; security services: {e}").strip("; ")
            try:
                tools.S.trail, tools.S.trail_coverage = trl.result()
            except Exception as e:  # noqa: BLE001
                log.exception("cloudtrail lookup failed")
                R.error = (R.error + f"; cloudtrail lookup: {e}").strip("; ")
        (tools.S.work / "iam_simulation.json").write_text(json.dumps(tools.S.iam_sim, indent=1, default=str))
        tools.S.findings = prowler_runner.load_findings(tools.S.work / "prowler")
        tools.S.consolidated = native_findings.consolidate(tools.S.native, tools.S.findings)
        for name, data in (("security_services_findings.json", tools.S.native),
                           ("security_services_coverage.json", tools.S.coverage),
                           ("consolidated_by_resource.json", tools.S.consolidated),
                           ("cloudtrail_traces.json", tools.S.trail)):
            (tools.S.work / name).write_text(json.dumps(data, indent=1, default=str))
        R.phase("Prowler, security services, IAM simulation, CloudTrail (in parallel)")
        tools.S.findex = history.findings_index(tools.S.findings, tools.S.native)
        tools.S.regions = R.facts["regions"]
        tools.S.run_id = R.run_id
        try:
            tools.S.prev = history.load_previous(hub.client("s3"), BUCKET, R.facts["account_id"], R.run_id)
            log.info("previous scan: %s", (tools.S.prev or {}).get("run_id", "none"))
        except Exception:  # noqa: BLE001
            log.exception("could not read the previous scan")
        log.info("prowler findings=%d service findings=%d resources=%d principals simulated=%d",
                 len(tools.S.findings), len(tools.S.native), len(tools.S.consolidated), len(tools.S.iam_sim))

        agent = build_agent(system_prompt)
        R.agent = agent
        result = agent(task_message())
        R.phase("AI analysis and report writing (Bedrock)")
        if not tools.S.sections:
            tools.S.sections[2] = {"title": "Executive summary",
                                   "html": "<pre>" + guard.redact(str(result))[:50000] + "</pre>"}
        R.status = "COMPLETED"
    except Exception as e:  # noqa: BLE001
        log.exception("run failed")
        R.status = "PARTIAL" if tools.S.sections else "FAILED"
        R.error = (R.error + f"; {type(e).__name__}: {e}").strip("; ")[:500]
    upload_and_notify()
    return 0 if R.status == "COMPLETED" else 1


if __name__ == "__main__":
    if MODE == "rollup":
        from agent import rollup
        sys.exit(rollup.main())
    sys.exit(main())
