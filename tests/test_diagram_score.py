from agent import diagram, report, score

PATHS = [
    {"id": 1, "severity": "critical", "title": "ALB to admin", "hops": [
        {"layer": "internet", "id": "internet", "label": "Internet"},
        {"layer": "entry", "id": "alb-web", "label": "alb-web", "kind": "ALB (no WAF)"},
        {"layer": "compute", "id": "i-1", "label": "web-1", "kind": "EC2 (IMDSv1)"},
        {"layer": "identity", "id": "role/web", "label": "web-role", "kind": "IAM role (admin)"},
        {"layer": "target", "id": "rds-1", "label": "orders-db", "kind": "RDS"},
        {"layer": "egress", "id": "nat-1", "label": "nat-1", "kind": "NAT, 0.0.0.0/0 out"}]},
    {"id": 2, "severity": "high", "title": "API to same role", "hops": [
        {"layer": "internet", "id": "internet", "label": "Internet"},
        {"layer": "entry", "id": "api-1", "label": "orders-api", "kind": "API Gateway"},
        {"layer": "compute", "id": "fn-1", "label": "orders-fn", "kind": "Lambda"},
        {"layer": "identity", "id": "role/web", "label": "web-role"}]},
    {"id": 3, "severity": "info", "title": "CloudFront static site", "hops": [
        {"layer": "internet", "id": "internet", "label": "Internet"},
        {"layer": "entry", "id": "cf-1", "label": "site", "kind": "CloudFront + WAF"}]},
]


def test_diagram_shares_nodes_and_finds_choke_point():
    out = diagram.render(PATHS)
    assert out.count("<svg") == 1 and "<script" not in out
    svg = out[out.index("<svg"):out.index("</svg>")]
    assert svg.count(">web-role<") == 1          # shared role drawn once
    assert "Choke points" in out and "web-role" in out.split("Choke points")[1]
    assert 'href="#path-1"' in out and 'id="path-1"' in out
    assert "#b00020" in out                       # critical color used


def test_diagram_empty():
    assert diagram.render([]) == ""


def test_score_formula():
    sc = score.compute({"readiness_score": 15, "critical": 0, "high": 0, "compromise_signs": False}, [])
    assert sc["score"] == 100 and sc["grade"] == "A"
    sc = score.compute({"readiness_score": 6, "critical": 3, "high": 4, "compromise_signs": True}, PATHS)
    # 16 + (35-12-4=19) + (15-6-2=7) + 0 = 42
    assert sc["score"] == 42 and sc["grade"] == "D"
    assert not score.compute({}, [])["readiness_scored"]


def test_report_has_score_on_top_and_map_in_section_3():
    page = report.build({"account_id": "1"}, {3: {"title": "Critical attack paths", "html": "<p>t</p>"}},
                        {"readiness_score": 9, "critical": 1, "high": 2}, [], [], [], [], {}, "COMPLETED", PATHS)
    assert page.index("Security Readiness Score") < page.index("<h2 id='s2'>")
    assert page.index("Attack path map") > page.index("<h2 id='s3'>")
