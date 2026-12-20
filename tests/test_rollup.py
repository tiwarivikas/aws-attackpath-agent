from agent import inventory, rollup


def test_external_trusts():
    doc = {"Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:root"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::111111111111:role/x", "333333333333"]},
         "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "x"}}},
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},
         "Action": "sts:AssumeRoleWithWebIdentity"},
    ]}
    t = inventory.external_trusts(doc, "111111111111")
    accts = {x.get("account"): x["guarded"] for x in t if x["kind"] == "account"}
    assert accts == {"222222222222": False, "333333333333": True}  # own account is not external
    assert any(x["kind"] == "federated" for x in t)


def test_cross_account_paths_rating():
    accounts = {
        "111111111111": {"summary": {"critical_paths": 2}},   # dev, has critical paths
        "222222222222": {"summary": {"critical_paths": 0}},   # prod
    }
    sims = {"222222222222": [
        {"arn": "arn:aws:iam::222222222222:role/deploy", "allowed": {"admin_privesc": ["iam:PutRolePolicy"]},
         "external_trust": [{"kind": "account", "account": "111111111111", "principal": "111111111111", "guarded": False}]},
        {"arn": "arn:aws:iam::222222222222:role/vendor", "allowed": {},
         "external_trust": [{"kind": "account", "account": "999999999999", "principal": "999999999999", "guarded": False}]},
        {"arn": "arn:aws:iam::222222222222:role/readonly", "allowed": {},
         "external_trust": [{"kind": "account", "account": "111111111111", "principal": "111111111111", "guarded": True}]},
    ]}
    paths = rollup.cross_account_paths(accounts, sims, {"111111111111", "222222222222"})
    by_role = {p["role"].rsplit("/", 1)[1]: p["risk"] for p in paths}
    assert by_role["deploy"] == "critical"     # privileged role trusted by an account with critical paths
    assert by_role["vendor"] == "medium"       # outside the org, not privileged
    assert by_role["readonly"] == "high"       # trusted account has critical paths, role not privileged
    assert paths[0]["risk"] == "critical"


def test_rollup_html_is_self_contained():
    page = rollup.build_html("20261220T000000Z", {"111111111111": {"name": "dev", "summary": {"status": "COMPLETED",
                             "critical_paths": 1, "critical": 1}}}, [{"id": "2", "name": "x", "reason": "excluded"}],
                             [], {"scps": []}, "<p>ok</p>", "b", "ap-south-1")
    assert "CONFIDENTIAL" in page and "Content-Security-Policy" in page and "<script" not in page
