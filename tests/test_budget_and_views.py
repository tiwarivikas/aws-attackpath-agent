import json
import time

from agent import tools


def _findings(n):
    checks = ["ec2_instance_imdsv2_enabled", "iam_policy_allows_privilege_escalation", "s3_bucket_versioning_enabled",
              "cloudwatch_log_group_retention_policy_specific_days_enabled", "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"]
    return [{"status": "FAIL", "severity": "high" if i % 3 else "medium", "check_id": checks[i % len(checks)],
             "title": checks[i % len(checks)], "service": "ec2", "region": "us-east-1",
             "resource": f"arn:aws:ec2:us-east-1:1:instance/i-{i:012x}", "detail": "x" * 300, "remediation": "y" * 300}
            for i in range(n)]


def test_prowler_views_are_small_and_attack_path_only():
    tools.S.findings = _findings(28000)
    tools.S.deadline, tools.S.budget_note = time.time() + 3600, ""
    summary = tools.findings_summary._tool_func()
    assert len(summary) < 6000
    body = json.loads(summary[len(tools.guard.UNTRUSTED_OPEN):-len(tools.guard.UNTRUSTED_CLOSE)])
    ids = {c["check_id"] for c in body["attack_path_checks"]}
    assert "s3_bucket_versioning_enabled" not in ids and "cloudwatch_log_group_retention_policy_specific_days_enabled" not in ids
    assert "ec2_instance_imdsv2_enabled" in ids and body["other_checks_counts_only"]["findings"] > 0
    q = tools.query_findings._tool_func()
    assert len(q) <= tools.MAX_OUT + 400 and "remediation" not in q
    assert "s3_bucket_versioning_enabled" in tools.query_findings._tool_func(check_id="s3_bucket_versioning_enabled")


def test_budget_warns_then_cancels(monkeypatch):
    import os
    os.environ.setdefault("MODEL_ID", "global.anthropic.claude-opus-5-5")
    from agent import main

    class FakeMetrics:
        def __init__(self):
            self.accumulated_usage = {"inputTokens": 0, "outputTokens": 0}
            self.cycle_count, self.tool_metrics = 0, {}

    agent = type("A", (), {"event_loop_metrics": FakeMetrics()})()
    b = main.BedrockBudget(10.0, spent_before=2.0)
    ev = type("E", (), {"agent": agent, "cancel": False})()
    tools.S.budget_note = ""
    agent.event_loop_metrics.accumulated_usage = {"inputTokens": 1_000_000, "outputTokens": 0}  # $4 -> $6 total
    b.before_model(ev)
    assert not ev.cancel and not tools.S.budget_note
    agent.event_loop_metrics.accumulated_usage = {"inputTokens": 1_600_000, "outputTokens": 0}  # $8.4
    b.before_model(ev)
    assert not ev.cancel and "BUDGET" in tools.S.budget_note
    agent.event_loop_metrics.accumulated_usage = {"inputTokens": 2_100_000, "outputTokens": 0}  # $10.4
    b.before_model(ev)
    assert ev.cancel and b.hit
    tools.S.budget_note = ""


def test_budget_stop_is_not_resumed():
    from agent import checkpoint
    from test_checkpoint import FakeS3, rid
    s3 = FakeS3()
    r = rid(1)
    cp = checkpoint.Checkpoint(s3, "b", "111", r)
    cp.start_attempt("img")
    cp.meta["budget_reached"] = True
    cp.save_meta()
    got, why = checkpoint.find_resumable(s3, "b", "111", 24, 3)
    assert got is None and "budget" in why
