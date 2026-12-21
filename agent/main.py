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

from agent import checkpoint, cost, email_text, guard, history, inventory, score, native_findings, prompt_loader, prowler_runner, report, tools, trail_events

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
PROMPT_CACHE = ENV("PROMPT_CACHE", "on").lower() != "off"
EFFORT = ENV("THINKING_EFFORT", "high")  # for models with adaptive thinking
MAX_TOKENS = int(ENV("MAX_TOKENS", "32000"))
STACK = ENV("STACK_NAME", "attackpath-agent")
MAX_BEDROCK_USD = max(15.0, float(ENV("MAX_BEDROCK_USD", "20")))  # minimum 15, default 20
WORK = Path(ENV("WORK_DIR", "/work"))
MODE = ENV("MODE", "scan")
TARGET = ENV("TARGET_ACCOUNT_ID", "")
MEMBER_ROLE = ENV("MEMBER_ROLE_NAME", "AttackPathScannerRole")
EXTERNAL_ID = ENV("EXTERNAL_ID", "")
NOTIFY = ENV("NOTIFY", "true").lower() == "true"
RESUME = ENV("RESUME", "auto").lower()  # auto | off
RESUME_MAX_HOURS = float(ENV("RESUME_MAX_HOURS", "24"))
RESUME_MAX_ATTEMPTS = int(ENV("RESUME_MAX_ATTEMPTS", "3"))


class Run:
    started = time.time()
    run_id = ENV("RUN_ID") or dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    facts: dict = {}
    prowler_results: list = []
    prompt_meta: dict = {}
    status = "FAILED"
    error = ""
    phases: dict = {}
    thinking: dict | None = None
    attempt = 1
    resumed = False
    own_roles: set = set()
    budget = None
    agent = None
    _mark = time.time()

    @classmethod
    def phase(cls, name: str) -> None:
        now = time.time()
        cls.phases[name] = round(now - cls._mark, 1)
        cls._mark = now
    finished = threading.Event()


R = Run()


def thinking_options() -> tuple[dict | None, str]:
    """Pick the thinking settings this model accepts, with one tiny call.

    Newer Claude models (Opus 5 and later) take only adaptive thinking with an effort
    level; older ones take a token budget. Checking at start means a wrong setting
    fails in seconds, not after an hour of scanning.
    """
    if THINKING <= 0:
        return None, "off"
    rt = boto3.client("bedrock-runtime", region_name=BEDROCK_REGION,
                      config=Config(read_timeout=120, retries={"max_attempts": 4, "mode": "adaptive"}))
    tries = [({"thinking": {"type": "adaptive"}, "output_config": {"effort": EFFORT}}, f"adaptive, effort {EFFORT}"),
             ({"thinking": {"type": "enabled", "budget_tokens": THINKING}}, f"budget {THINKING} tokens"),
             (None, "off")]
    for extra, label in tries:
        try:
            kw = {"additionalModelRequestFields": extra} if extra else {}
            rt.converse(modelId=MODEL_ID, messages=[{"role": "user", "content": [{"text": "Reply with OK"}]}],
                        inferenceConfig={"maxTokens": max(2048, THINKING + 1024) if extra else 16}, **kw)
            log.info("thinking: %s", label)
            return extra, label
        except Exception as e:  # noqa: BLE001
            if "ValidationException" not in type(e).__name__ and "ValidationException" not in str(e):
                raise
            log.info("thinking %s not accepted: %s", label, str(e)[:160])
    return None, "off"


class BedrockBudget:
    """Stops the AI step when the scan's Bedrock spend reaches MAX_BEDROCK_USD.

    The limit covers every attempt of one scan (resumes included). At 80% the agent is
    told on every tool reply to finish; at 100% the next model call is cancelled, the
    report is written with what exists, and the scan is not resumed again.
    """
    def __init__(self, limit: float, spent_before: float, cp=None):
        self.limit, self.base, self.cp, self.hit, self.calls = limit, spent_before, cp, False, 0

    def agent_cost(self, agent) -> float:
        return cost.estimate(MODEL_ID, cost.usage_of(agent), REGION, 0, 0, 0)["bedrock_usd"]

    def total(self, agent) -> float:
        return self.base + self.agent_cost(agent)

    def close_agent(self, agent) -> None:  # an agent instance is done; keep its spend
        self.base += self.agent_cost(agent)

    def register_hooks(self, registry, **_):
        from strands.hooks import BeforeModelCallEvent
        registry.add_callback(BeforeModelCallEvent, self.before_model)

    def before_model(self, event) -> None:
        if self.limit <= 0:
            return
        spent = self.total(event.agent)
        self.calls += 1
        if self.cp and self.calls % 5 == 0:
            self.cp.meta["bedrock_usd"] = round(spent, 2)
            self.cp.save_meta()
        if spent >= self.limit:
            self.hit = True
            event.cancel = f"Bedrock budget reached: ${spent:.2f} of ${self.limit:.2f}"
            log.warning("Bedrock budget reached ($%.2f of $%.2f); stopping the AI step", spent, self.limit)
        elif spent >= 0.8 * self.limit:
            tools.S.budget_note = (f"[BUDGET: ${spent:.2f} of ${self.limit:.2f} used. Stop investigating. "
                                   "Finish the open report sections briefly and call set_summary now.]")


def build_agent(system_prompt: str, extra: dict | None, session=None, hooks=None):
    from strands import Agent
    from strands.models import BedrockModel
    try:
        from strands.agent.conversation_manager import SummarizingConversationManager as CM
        cm = CM()
    except Exception:  # noqa: BLE001
        from strands.agent.conversation_manager import SlidingWindowConversationManager as CM
        cm = CM(window_size=60)
    # Prompt caching: each call re-sends the whole conversation. Cached tokens cost 5% of
    # normal input (Opus 5.5: $0.20 vs $4 per 1M), which cuts the Bedrock bill by about 90%.
    cache = {}
    if PROMPT_CACHE:
        from strands.models import CacheConfig
        cache = {"cache_config": CacheConfig(strategy="auto")}
    model = BedrockModel(
        model_id=MODEL_ID, region_name=BEDROCK_REGION, max_tokens=max(MAX_TOKENS, THINKING + 8000),
        additional_request_fields=extra, **cache,
        boto_client_config=Config(read_timeout=900, connect_timeout=30,
                                  retries={"max_attempts": 12, "mode": "adaptive"}),
    )
    import warnings
    kw = {"session_manager": session} if session is not None else {}
    if hooks:
        kw["hooks"] = hooks
    with warnings.catch_warnings():  # conversation_manager is deprecated in 1.x, removed in 2.0 (pinned <2)
        warnings.simplefilter("ignore", DeprecationWarning)
        return Agent(model=model, system_prompt=system_prompt, tools=tools.ALL, callback_handler=None,
                     conversation_manager=cm, **kw)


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
            {**tools.S.summary, "security_readiness": sc["score"] if sc["scored"] else None,
             "grade": sc["grade"] if sc["scored"] else "", "score_parts": sc["parts"], "changes": change_sum, "run_stats": stats, "status": R.status, "error": R.error, "facts": R.facts,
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
    links = {"report": f"https://s3.console.aws.amazon.com/s3/object/{BUCKET}?prefix={prefix}report.html&region={REGION}",
             "dashboard": f"https://s3.console.aws.amazon.com/s3/object/{BUCKET}?prefix=reports/{acct}/dashboard.html&region={REGION}",
             "prompt": R.prompt_meta.get("url") or ""}
    subject = email_text.subject(acct, s, sc, R.status)
    message = email_text.body(acct, R.facts.get("alias", ""), R.run_id, R.status, R.error, s, sc, change_sum,
                              tools.S.paths, tools.S.findex, stats, links)
    if tools.S.learnings:
        message += f"\nPrompt improvement suggestions: {len(tools.S.learnings)} (learnings.md)"
    try:
        if TOPIC and NOTIFY:
            boto3.client("sns", region_name=REGION).publish(TopicArn=TOPIC, Subject=subject, Message=guard.redact(message))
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


def _collect(sess, cp, role_arn: str) -> None:
    """Prowler, IAM simulation, security services and CloudTrail, side by side.

    Each step is saved to the checkpoint when it finishes, and each Prowler service too,
    so a later attempt redoes only what did not finish.
    """
    S = tools.S
    regions = R.facts["regions"]
    prowler_root = S.work / "prowler"
    done_svcs = cp.restore_prowler(prowler_root) if cp else set()
    prowler_budget = int(MAX_MIN * 60 * 0.45)

    def step(name, fn):
        if cp and cp.has(name):
            log.info("%s: reused from the earlier attempt", name)
            return cp.load(name)
        out = fn()
        if cp:
            cp.save_step(name, out)
        return out

    with ThreadPoolExecutor(4) as pool:
        sim = pool.submit(step, "iam_simulation", lambda: inventory.iam_simulation(sess, R.own_roles, R.facts["account_id"]))
        nat = pool.submit(step, "security_services", lambda: list(native_findings.collect(sess, regions)))
        trl = pool.submit(step, "cloudtrail", lambda: list(trail_events.collect(sess, regions, R.own_roles)))
        if cp and cp.has("prowler"):
            pr = None
            R.prowler_results = cp.load("prowler", [])
            log.info("prowler: reused from the earlier attempt")
        else:
            pr = pool.submit(prowler_runner.run_all, regions, prowler_root, 4, min(600, prowler_budget),
                             min(1500, prowler_budget), role_arn, EXTERNAL_ID, done_svcs,
                             cp.save_prowler_service if cp else None)
        if pr is not None:
            try:
                R.prowler_results = pr.result(timeout=prowler_budget * 2 + 120)
                if cp:
                    cp.save_step("prowler", R.prowler_results)
            except Exception as e:  # noqa: BLE001
                log.exception("prowler phase failed")
                R.error = f"prowler: {e}"
        S.iam_sim = sim.result()
        try:
            S.native, S.coverage = nat.result()
        except Exception as e:  # noqa: BLE001
            log.exception("security service findings failed")
            R.error = (R.error + f"; security services: {e}").strip("; ")
        try:
            S.trail, S.trail_coverage = trl.result()
        except Exception as e:  # noqa: BLE001
            log.exception("cloudtrail lookup failed")
            R.error = (R.error + f"; cloudtrail lookup: {e}").strip("; ")


class BudgetReached(Exception):
    pass


def _run_agent(system_prompt: str, cp) -> object:
    """Run the AI analysis. The conversation is saved in S3 after every message, so a
    new attempt continues it. A failure inside this task is retried twice in place."""
    S = tools.S
    session = None
    if cp:
        from strands.session.s3_session_manager import S3SessionManager
        session = S3SessionManager(session_id="analysis", bucket=BUCKET, prefix=cp.agent_prefix(),
                                   region_name=REGION)
    resumed = bool(cp and cp.has("agent_started"))
    R.budget = BedrockBudget(MAX_BEDROCK_USD, float((cp.meta.get("bedrock_usd") if cp else 0) or 0), cp)
    last = None
    for attempt in range(3):
        if time.time() > S.deadline - 10 * 60 or R.budget.hit:
            break
        if R.agent is not None and attempt > 0:
            R.budget.close_agent(R.agent)
        agent = build_agent(system_prompt, R.thinking, session, [R.budget])
        R.agent = agent
        if cp and not cp.has("agent_started"):
            cp.mark("agent_started")
        if resumed or attempt > 0 or len(agent.messages) > 0:
            msg = (f"You were interrupted and this run was resumed. Your earlier work is kept: report sections "
                   f"{sorted(S.sections) or 'none'}, {len(S.paths)} attack paths, summary "
                   f"{'set' if S.summary else 'not set'}. Time left: "
                   f"{round((S.deadline - time.time()) / 60)} minutes. Continue from where you stopped. "
                   "Do not redo finished sections; finish the remaining ones and call set_summary.")
        else:
            msg = task_message()
        try:
            result = agent(msg)
            if R.budget.hit:
                raise BudgetReached(f"Bedrock budget reached: ${R.budget.total(agent):.2f} of ${MAX_BEDROCK_USD:.2f}")
            return result
        except BudgetReached:
            raise
        except Exception as e:  # noqa: BLE001
            last = e
            log.exception("AI analysis failed (try %d of 3)", attempt + 1)
            if "ValidationException" in type(e).__name__ and not S.sections:
                break  # a bad request will not fix itself
            time.sleep(30 * (attempt + 1))
    raise last or RuntimeError("no time left for the AI analysis")


def main() -> int:
    hub = boto3.Session(region_name=REGION)
    s3 = hub.client("s3")
    tools.S.deadline = R.started + MAX_MIN * 60
    tools.S.home_region = REGION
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
        tools.S.work = WORK / R.run_id
        tools.S.work.mkdir(parents=True, exist_ok=True)
        R.error = f"cannot use the scanner role in {TARGET}: {e}"
        upload_and_notify()
        return 1
    tools.S.session = sess
    cp = None
    try:
        R.facts = inventory.account_facts(sess)
        tools.S.account_id = R.facts["account_id"]
        # This scanner's own roles, by exact ARN: the role it runs as, plus the stack's roles.
        me = R.facts["identity_arn"]
        if ":assumed-role/" in me:
            acct_, name_ = me.split(":")[4], me.split(":assumed-role/")[1].split("/")[0]
            R.own_roles.add(f"arn:aws:iam::{acct_}:role/{name_}")
        R.own_roles |= {a.strip() for a in ENV("OWN_ROLE_ARNS", "").split(",") if a.strip()}
        acct = R.facts["account_id"]
        # Resume an unfinished run of this account, or start a new one.
        # In Organization mode Step Functions passes RUN_ID and retries a failed account with
        # the same RUN_ID, so that run's checkpoint is used as it is.
        if RESUME != "off" and BUCKET and not ENV("RUN_ID"):
            try:
                rid, why = checkpoint.find_resumable(s3, BUCKET, acct, RESUME_MAX_HOURS, RESUME_MAX_ATTEMPTS)
                log.info("resume: %s", why)
                if rid:
                    R.run_id = rid
            except Exception:  # noqa: BLE001
                log.exception("resume check failed; starting a new run")
        tools.S.work = WORK / R.run_id
        tools.S.work.mkdir(parents=True, exist_ok=True)
        if BUCKET:
            cp = checkpoint.Checkpoint(s3, BUCKET, acct, R.run_id)
            cp.load_meta()
            R.attempt = cp.start_attempt(ENV("IMAGE_TAG", ""))
            R.resumed = R.attempt > 1
            saved = cp.load("agent_state", {}) or {}
            tools.S.sections = {int(k): v for k, v in (saved.get("sections") or {}).items()}
            tools.S.paths = saved.get("paths") or []
            tools.S.summary = saved.get("summary") or {}
            tools.S.learnings = saved.get("learnings") or []
            tools.S.persist = lambda: cp.save("agent_state", {
                "sections": tools.S.sections, "paths": tools.S.paths,
                "summary": tools.S.summary, "learnings": tools.S.learnings})
            if R.resumed:
                prev_facts = cp.load("facts")
                if prev_facts:
                    R.facts.update(prev_facts)
        threading.Thread(target=watchdog, daemon=True).start()
        R.facts.update({"date": dt.date.today().isoformat(), "model": MODEL_ID})
        log.info("account %s identity %s run %s attempt %d", acct, R.facts["identity_arn"], R.run_id, R.attempt)
        if not R.facts.get("regions"):
            R.facts["regions"] = (inventory.regions_with_resources(sess, REGION) if SCAN_REGIONS == "auto"
                                  else [r.strip() for r in SCAN_REGIONS.split(",") if r.strip()])
        # Prove the model and its thinking settings work before the long scans start.
        R.thinking, R.facts["thinking"] = thinking_options()
        if cp:
            cp.save("facts", {"regions": R.facts["regions"], "first_started": R.facts.get("first_started")
                              or dt.datetime.now(dt.timezone.utc).isoformat()})
        R.phase("Setup and Region discovery")
        system_prompt, R.prompt_meta = prompt_loader.load(
            ENV("PROMPT_SOURCE", "bundled"), ENV("PROMPT_REPO", ""), ENV("PROMPT_REF", "main"))
        if cp and cp.has("prompt_meta"):
            # Keep the prompt version the run started with, so one report uses one prompt.
            saved_meta = cp.load("prompt_meta") or {}
            if saved_meta.get("sha") and saved_meta.get("sha") != R.prompt_meta.get("sha") and saved_meta.get("url"):
                system_prompt, R.prompt_meta = prompt_loader.load(
                    "github", saved_meta.get("repo", ""), saved_meta["sha"])
        elif cp:
            cp.save_step("prompt_meta", R.prompt_meta)

        _collect(sess, cp, role_arn)
        S = tools.S
        (S.work / "iam_simulation.json").write_text(json.dumps(S.iam_sim, indent=1, default=str))
        S.findings = prowler_runner.load_findings(S.work / "prowler")
        S.consolidated = native_findings.consolidate(S.native, S.findings)
        for name, data in (("security_services_findings.json", S.native),
                           ("security_services_coverage.json", S.coverage),
                           ("consolidated_by_resource.json", S.consolidated),
                           ("cloudtrail_traces.json", S.trail)):
            (S.work / name).write_text(json.dumps(data, indent=1, default=str))
        R.phase("Prowler, security services, IAM simulation, CloudTrail (in parallel)")
        S.findex = history.findings_index(S.findings, S.native)
        S.regions = R.facts["regions"]
        S.run_id = R.run_id
        try:
            S.prev = history.load_previous(s3, BUCKET, acct, R.run_id)
            log.info("previous scan: %s", (S.prev or {}).get("run_id", "none"))
        except Exception:  # noqa: BLE001
            log.exception("could not read the previous scan")
        log.info("prowler findings=%d service findings=%d resources=%d principals simulated=%d",
                 len(S.findings), len(S.native), len(S.consolidated), len(S.iam_sim))

        result = _run_agent(system_prompt, cp)
        R.phase("AI analysis and report writing (Bedrock)")
        if not S.sections:
            S.sections[2] = {"title": "Executive summary",
                             "html": "<pre>" + guard.redact(str(result))[:50000] + "</pre>"}
        R.status = "COMPLETED"
    except BudgetReached as e:
        log.warning("%s", e)
        R.status = "PARTIAL"
        R.error = (R.error + f"; {e}. The report has what was finished; raise MaxBedrockUSD to go further.").strip("; ")
    except Exception as e:  # noqa: BLE001
        log.exception("run failed")
        R.status = "PARTIAL" if tools.S.sections else "FAILED"
        R.error = (R.error + f"; {type(e).__name__}: {e}").strip("; ")[:500]
    if cp:
        try:
            if R.status == "COMPLETED":
                cp.meta["completed"] = True
            if R.budget is not None:
                cp.meta["bedrock_usd"] = round(R.budget.total(R.agent) if R.agent else R.budget.base, 2)
                if R.budget.hit:
                    cp.meta["budget_reached"] = True  # never resumed: it would spend more
            cp.meta.setdefault("history", [{}])[-1].update(
                {"ended": dt.datetime.now(dt.timezone.utc).isoformat(), "status": R.status, "error": R.error[:300]})
            cp.save_meta()
        except Exception:  # noqa: BLE001
            log.exception("could not update the checkpoint")
    upload_and_notify()
    return 0 if R.status == "COMPLETED" else 1


if __name__ == "__main__":
    if MODE == "rollup":
        from agent import rollup
        sys.exit(rollup.main())
    sys.exit(main())
