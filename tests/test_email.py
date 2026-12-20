import re

from agent import email_text, score

S = {"critical": 3, "high": 7, "medium": 12, "low": 4, "critical_paths": 2, "readiness_score": 9,
     "compromise_signs": True, "headline": "One public web tier can reach an admin role."}
PATHS = [{"id": 1, "severity": "critical", "title": "Public ALB alb-web to EC2 (IMDSv1) to admin role", "hops": []},
         {"id": 2, "severity": "info", "title": "CloudFront site", "hops": []}]
FINDEX = [{"severity": "critical", "title": "Access key older than 90 days", "resource": "user/ci-bot"},
          {"severity": "high", "title": "SSH open to the internet", "resource": "sg-0abc"}]
LINKS = {"report": "https://s3.console.aws.amazon.com/x", "dashboard": "https://s3.console.aws.amazon.com/y", "prompt": ""}


def test_subject_is_ascii_and_short():
    sc = score.compute(S, PATHS)
    subj = email_text.subject("111122223333", S, sc, "COMPLETED")
    assert subj.isascii() and len(subj) < 100 and "\n" not in subj
    assert subj.startswith("[AttackPath] COMPROMISE SIGNS")


def test_body_has_colours_fix_first_and_links():
    sc = score.compute(S, PATHS)
    body = email_text.body("111122223333", "prod", "20261220T000000Z", "COMPLETED", "", S, sc,
                           {"score_delta": -6, "verdict": "Worse", "fixed": 4, "new": 2}, PATHS, FINDEX,
                           {"total_seconds": 7200, "usage": {"input": 10, "output": 5}, "cost": {"total_usd": 1.5}}, LINKS)
    assert body.startswith("🔴 CRITICAL")
    assert "▼ -6 since last scan (Worse)" in body and "SIGNS OF AN EXISTING COMPROMISE" in body
    fix = body[body.index("Fix first"):]
    assert "1. 🔴 Public ALB" in fix and "CloudFront" not in fix and "🟠 SSH open" in fix
    assert LINKS["report"] in body and "approx. $1.50" in body


def test_low_risk_first_scan_is_green_or_blue():
    s = {"critical": 0, "high": 0, "readiness_score": 15}
    sc = score.compute(s, [])
    body = email_text.body("1", "", "r", "COMPLETED", "", s, sc, {}, [], [], {}, LINKS)
    assert body.startswith("🔵 LOW") and "(first scan)" in body and "Fix first" not in body


def test_org_body():
    accts = {"1": {"name": "dev", "summary": {"security_readiness": 40, "grade": "D", "critical_paths": 1, "status": "COMPLETED",
                                              "changes": {"score_delta": 5}}},
             "2": {"name": "prod", "summary": {"security_readiness": 80, "grade": "B", "status": "PARTIAL"}}}
    subj, body = email_text.org_body("r1", accts, [{"risk": "critical"}], 1, LINKS)
    assert subj.isascii() and "avg readiness 60/100" in subj
    assert re.search(r"🟠 1 dev\s+40/100 D ▲ \+5", body) and "No complete report: 2" in body


def test_failed_run_is_not_scored():
    sc = score.compute({}, [])
    assert not sc["scored"]
    assert "not scored" in email_text.subject("1", {}, sc, "FAILED")
    body = email_text.body("1", "", "r", "FAILED", "thinking not supported", {}, sc, {}, [], [], {}, LINKS)
    assert "did not finish" in body and "thinking not supported" in body and "/100" not in body
    assert "Not scored" in score.render(sc)
