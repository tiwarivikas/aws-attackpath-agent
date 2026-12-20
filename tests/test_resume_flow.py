"""End-to-end resume: attempt 1 collects data and fails in the AI step; attempt 2 reuses
the collected data and the report sections, and finishes."""
import importlib

from test_checkpoint import FakeS3


class FakeAgent:
    def __init__(self, behaviour):
        self.behaviour, self.messages, self.prompts = behaviour, [], []

    def __call__(self, msg):
        self.prompts.append(msg)
        return self.behaviour(msg)


def setup(monkeypatch, tmp_path, s3, calls, behaviour):
    monkeypatch.setenv("REPORT_BUCKET", "b")
    monkeypatch.setenv("MODEL_ID", "global.anthropic.claude-opus-5-5")
    monkeypatch.setenv("WORK_DIR", str(tmp_path))
    monkeypatch.delenv("RUN_ID", raising=False)
    from agent import main, tools
    main = importlib.reload(main)
    tools.S.sections, tools.S.paths, tools.S.summary, tools.S.learnings = {}, [], {}, []

    class Sess:
        def client(self, name, **kw):
            if name == "s3":
                return s3
            if name == "sts":
                return type("STS", (), {"get_caller_identity": lambda self: {"Account": "111"}})()
            raise AssertionError(name)

    monkeypatch.setattr(main.boto3, "Session", lambda **kw: Sess())
    monkeypatch.setattr(main.inventory, "account_facts", lambda s: {"account_id": "111", "identity_arn": "arn:x", "alias": ""})
    monkeypatch.setattr(main.inventory, "regions_with_resources", lambda s, r: calls.append("regions") or ["ap-south-1"])
    monkeypatch.setattr(main.inventory, "iam_simulation", lambda *a: calls.append("iam") or [{"arn": "role/a"}])
    monkeypatch.setattr(main.native_findings, "collect", lambda *a: calls.append("native") or ([], []))
    monkeypatch.setattr(main.trail_events, "collect", lambda *a: calls.append("trail") or ([], []))
    monkeypatch.setattr(main.prowler_runner, "run_all", lambda *a, **k: calls.append("prowler") or [])
    monkeypatch.setattr(main, "thinking_options", lambda: (None, "off"))
    monkeypatch.setattr(main.prompt_loader, "load", lambda *a, **k: ("prompt", {"source": "bundled", "sha": "x"}))
    agent = FakeAgent(behaviour)
    monkeypatch.setattr(main, "build_agent", lambda *a, **k: agent)
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setattr(main, "upload_and_notify", lambda: None)
    monkeypatch.setattr(main, "watchdog", lambda: None)
    import strands.session.s3_session_manager as ssm  # the real one talks to S3; tested live
    monkeypatch.setattr(ssm, "S3SessionManager", lambda **k: None)
    return main, tools, agent


def test_failed_run_resumes_without_rescanning(monkeypatch, tmp_path):
    s3 = FakeS3()
    calls = []

    def fail(msg):
        from agent import tools
        tools.write_section(4, "Key findings", "<p>half done</p>")
        raise RuntimeError("Bedrock went away")

    main, tools, agent = setup(monkeypatch, tmp_path, s3, calls, fail)
    assert main.main() == 1
    first_run = main.R.run_id
    assert main.R.status == "PARTIAL"
    assert sorted(set(calls)) == ["iam", "native", "prowler", "regions", "trail"]

    calls.clear()
    main, tools, agent = setup(monkeypatch, tmp_path, s3, calls, lambda msg: "done")
    assert main.main() == 0
    assert main.R.run_id == first_run and main.R.attempt == 2
    assert calls == []                                   # nothing scanned again
    assert 4 in tools.S.sections                         # earlier section restored
    assert "resumed" in agent.prompts[0]                 # agent told to continue

    calls.clear()
    main, tools, agent = setup(monkeypatch, tmp_path, s3, calls, lambda msg: "done")
    main.R.run_id = "29991231T000000Z"                   # a later start time
    assert main.main() == 0
    assert main.R.run_id != first_run                    # completed run is not resumed
    assert "iam" in calls


def test_fresh_flag_starts_new_run(monkeypatch, tmp_path):
    s3 = FakeS3()
    calls = []
    main, tools, agent = setup(monkeypatch, tmp_path, s3, calls, lambda m: (_ for _ in ()).throw(RuntimeError("x")))
    main.main()
    first = main.R.run_id
    monkeypatch.setenv("RESUME", "off")
    calls.clear()
    main, tools, agent = setup(monkeypatch, tmp_path, s3, calls, lambda msg: "done")
    main.R.run_id = first + "X"  # a new timestamp
    main.main()
    assert main.R.run_id != first and "iam" in calls
