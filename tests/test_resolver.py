"""Runs the exact Lambda code embedded in infra/template.yaml against a fake Organization."""
import json
import sys
import types

import pytest
import yaml


class _Loader(yaml.SafeLoader):
    pass


def _any(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_Loader.add_multi_constructor("!", _any)

#   r-root
#   ├─ ou-ab12-prod00001: 111111111111, 222222222222 (suspended)
#   │   └─ ou-ab12-prodweb01: 333333333333
#   └─ ou-ab12-dev000001: 444444444444
#   + 555555555555 directly under root
ACCOUNTS = {
    "111111111111": {"Id": "111111111111", "Name": "prod-a", "State": "ACTIVE"},
    "222222222222": {"Id": "222222222222", "Name": "prod-old", "State": "SUSPENDED"},
    "333333333333": {"Id": "333333333333", "Name": "prod-web", "State": "ACTIVE"},
    "444444444444": {"Id": "444444444444", "Name": "dev", "State": "ACTIVE"},
    "555555555555": {"Id": "555555555555", "Name": "sandbox", "State": "ACTIVE"},
}
PARENT_ACCOUNTS = {"r-root": ["555555555555"], "ou-ab12-prod00001": ["111111111111", "222222222222"],
                   "ou-ab12-prodweb01": ["333333333333"], "ou-ab12-dev000001": ["444444444444"]}
CHILD_OUS = {"r-root": ["ou-ab12-prod00001", "ou-ab12-dev000001"], "ou-ab12-prod00001": ["ou-ab12-prodweb01"]}


class _Pager:
    def __init__(self, name):
        self.name = name

    def paginate(self, **kw):
        if self.name == "list_accounts":
            yield {"Accounts": list(ACCOUNTS.values())}
        elif self.name == "list_accounts_for_parent":
            yield {"Accounts": [ACCOUNTS[a] for a in PARENT_ACCOUNTS.get(kw["ParentId"], [])]}
        elif self.name == "list_children":
            yield {"Children": [{"Id": c} for c in CHILD_OUS.get(kw["ParentId"], [])]}


class _Org:
    def get_paginator(self, name):
        return _Pager(name)


class _S3:
    def __init__(self):
        self.puts = []

    def put_object(self, **kw):
        self.puts.append(kw)


@pytest.fixture()
def handler(monkeypatch):
    tpl = yaml.load(open("infra/template.yaml"), Loader=_Loader)
    code = tpl["Resources"]["Resolver"]["Properties"]["Code"]["ZipFile"]
    s3 = _S3()
    fake = types.SimpleNamespace(client=lambda name: _Org() if name == "organizations" else s3)
    monkeypatch.setitem(sys.modules, "boto3", fake)
    for k in ("TARGET_OUS", "TARGET_ACCOUNTS", "EXCLUDE_ACCOUNTS"):
        monkeypatch.setenv(k, "")
    monkeypatch.setenv("BUCKET", "b")
    ns = {}
    exec(compile(code, "resolver", "exec"), ns)  # noqa: S102 (our own template code)
    ns["_s3"] = s3
    return ns


def run(ns, event):
    out = ns["handler"]({"input": event}, None)
    doc = json.loads(ns["_s3"].puts[-1]["Body"])
    return out, doc


def test_all_accounts_skips_suspended(handler):
    out, doc = run(handler, {})
    assert out["accounts"] == ["111111111111", "333333333333", "444444444444", "555555555555"]
    assert doc["skipped"] == [{"id": "222222222222", "name": "prod-old", "reason": "account state SUSPENDED"}]


def test_ou_includes_nested(handler):
    out, _ = run(handler, {"ous": ["ou-ab12-prod00001"]})
    assert out["accounts"] == ["111111111111", "333333333333"]


def test_ous_plus_accounts_minus_exclusions(handler):
    out, doc = run(handler, {"ous": "ou-ab12-prod00001", "accounts": "555555555555, 444444444444",
                             "exclude": ["333333333333"]})
    assert out["accounts"] == ["111111111111", "444444444444", "555555555555"]
    assert {"id": "333333333333", "name": "prod-web", "reason": "excluded"} in doc["skipped"]


def test_account_outside_org_is_skipped(handler):
    out, doc = run(handler, {"accounts": ["999999999999"]})
    assert out["accounts"] == []
    assert doc["skipped"][0]["reason"] == "account state NOT_IN_ORGANIZATION"


def test_env_defaults_used_when_no_input(handler, monkeypatch):
    monkeypatch.setenv("TARGET_ACCOUNTS", "444444444444")
    out, _ = run(handler, {})
    assert out["accounts"] == ["444444444444"]


def test_invalid_ids_rejected(handler):
    with pytest.raises(ValueError):
        run(handler, {"accounts": ["12345"]})
    with pytest.raises(ValueError):
        run(handler, {"ous": ["prod"]})
