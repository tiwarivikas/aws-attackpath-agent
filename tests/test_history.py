import json

from agent import history, report, rollup

P1 = {"id": 1, "severity": "critical", "title": "ALB to admin", "hops": [
    {"layer": "internet", "id": "internet"}, {"layer": "entry", "id": "alb-web", "label": "alb-web", "kind": "ALB"},
    {"layer": "identity", "id": "role/web", "label": "web-role"}]}
P2 = {"id": 2, "severity": "info", "title": "CloudFront site", "hops": [
    {"layer": "internet", "id": "internet"}, {"layer": "entry", "id": "cf-1", "label": "site", "kind": "CloudFront"}]}


def _f(sev, check, res, status="FAIL"):
    return {"status": status, "severity": sev, "check_id": check, "title": check, "resource": res, "region": "ap-south-1"}


def _runs():
    prev_findings = history.findings_index(
        [_f("critical", "iam_admin", "arn:aws:iam::1:role/web"), _f("high", "ec2_imdsv2", "i-0abc12345678"),
         _f("medium", "s3_versioning", "arn:aws:s3:::logs")], [])
    cur_findings = history.findings_index(
        [_f("critical", "ec2_imdsv2", "i-0abc12345678"), _f("medium", "s3_versioning", "arn:aws:s3:::logs"),
         _f("high", "sg_open_22", "sg-0abc12345678")],
        [{"source": "guardduty", "severity": "high", "type": "Recon:IAMUser", "resource": "user/x", "region": "ap-south-1"}])
    prev = {"run_id": "20261201T000000Z",
            "summary": {"critical": 1, "high": 1, "critical_paths": 1, "readiness_score": 6, "security_readiness": 40,
                        "score_parts": [{"name": "Attack paths", "points": 23, "max": 35}], "facts": {"date": "2026-12-01"}},
            "findings": prev_findings,
            "env": {"regions": ["ap-south-1"], "entry_points": {"alb-web": {"label": "alb-web", "kind": "ALB"}},
                    "privileged_identities": ["arn:aws:iam::1:role/web"], "external_trusts": [], "services_off": ["inspector@ap-south-1"],
                    "principals": 40},
            "paths": [P1]}
    cur = {"run_id": "20261220T000000Z",
           "summary": {"critical": 1, "high": 2, "critical_paths": 0, "readiness_score": 11},
           "findings": cur_findings,
           "env": {"regions": ["ap-south-1", "us-east-1"], "entry_points": {"cf-1": {"label": "site", "kind": "CloudFront"}},
                   "privileged_identities": [], "external_trusts": [], "services_off": [], "principals": 42},
           "paths": [P2]}
    return prev, cur


def test_first_scan():
    d = history.compare(None, {})
    assert d["first_scan"] and "first scan" in history.render_changes(d)


def test_compare_findings_paths_env_and_verdict():
    prev, cur = _runs()
    d = history.compare(prev, cur)
    f = d["findings"]
    assert {r["type"] for r in f["fixed"]} == {"iam_admin"}
    assert {r["type"] for r in f["new"]} == {"sg_open_22", "Recon:IAMUser"}
    assert [r["type"] for r in f["worse"]] == ["ec2_imdsv2"] and f["worse"][0]["before"] == "high"
    assert f["unchanged"] == 2
    assert [p["title"] for p in d["paths"]["closed"]] == ["ALB to admin"]
    assert [p["title"] for p in d["paths"]["opened"]] == ["CloudFront site"]
    env = d["environment"]
    assert env["regions"]["added"] == ["us-east-1"]
    assert env["privileged_identities"]["removed"] == ["arn:aws:iam::1:role/web"]
    assert env["services_off"]["removed"] == ["inspector@ap-south-1"]
    assert d["score"]["before"] == 40 and d["score"]["after"] > 40
    assert d["verdict"]["word"] == "Improved"
    assert any("attack paths closed" in r for r in d["verdict"]["reasons"])
    json.dumps(history.brief(d))  # agent tool output must be JSON


def test_worse_when_new_criticals_and_score_drops():
    prev, cur = _runs()
    prev["summary"]["security_readiness"] = 90
    cur["summary"].update({"critical": 6, "compromise_signs": True})
    d = history.compare(prev, cur)
    assert d["verdict"]["word"] == "Worse"


def test_report_shows_changes_after_summary_and_readme_last():
    prev, cur = _runs()
    d = history.compare(prev, cur)
    page = report.build({"account_id": "1"}, {}, cur["summary"], [], [], [], [], {}, "COMPLETED", cur["paths"], d)
    assert page.index("Improved") < page.index("<h2 id='s2'>")
    assert page.index("id='s2'") < page.index("id='s12'") < page.index("id='s3'")
    assert "2b. Changes since the last scan" in page
    assert page.rindex("How to read this report") > page.index("id='s11'")
    assert "Fixed since last scan: 1" in page


def test_dashboards():
    runs = [{"run_id": f"2026120{i}T000000Z", "status": "COMPLETED", "security_readiness": 40 + i * 10, "grade": "C",
             "critical_paths": 3 - i, "critical": 2, "high": 4, "readiness_score": 5 + i, "facts": {"date": f"2026-12-0{i}"},
             "changes": {} if i == 1 else {"score_delta": 10, "verdict": "Improved", "fixed": 3, "new": 1}} for i in (1, 2, 3)]
    page = history.render_dashboard("111122223333", "prod", runs, "b", "ap-south-1")
    assert page.count("<svg") == 4 and "<script" not in page and "up 20" in page
    assert "20261203T000000Z/report.html" in page
    org = rollup.org_dashboard([{"run_id": r["run_id"], "accounts": {"1": r, "2": {**r, "security_readiness": 30}}} for r in runs],
                               "b", "ap-south-1")
    assert "Organization security trends" in org and "../reports/1/dashboard.html" in org
