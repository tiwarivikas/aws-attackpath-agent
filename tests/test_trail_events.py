import json

from agent import trail_events as te


class _CT:
    def __init__(self):
        self.calls = []

    def lookup_events(self, **kw):
        self.calls.append(kw["LookupAttributes"][0]["AttributeValue"])
        name = kw["LookupAttributes"][0]["AttributeValue"]
        if name == "StopLogging":
            ev = {"userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/web/i-1",
                                   "accessKeyId": "ASIAXXXX"}, "sourceIPAddress": "203.0.113.9"}
            return {"Events": [{"EventName": "StopLogging", "EventTime": "2026-12-01", "CloudTrailEvent": json.dumps(ev),
                                "Resources": [{"ResourceName": "org-trail"}]}]}
        if name == "root":
            ev = {"userIdentity": {"type": "Root", "arn": "arn:aws:iam::1:root"}}
            return {"Events": [{"EventName": "ConsoleLogin", "EventTime": "2026-12-02", "CloudTrailEvent": json.dumps(ev)}]}
        return {"Events": []}


class _Sess:
    def __init__(self):
        self.ct = {}

    def client(self, name, region_name, config):
        return self.ct.setdefault(region_name, _CT())


def test_collect_finds_tampering_and_root(monkeypatch):
    monkeypatch.setattr(te.time, "sleep", lambda s: None)
    sess = _Sess()
    rows, cov = te.collect(sess, ["ap-south-1"])
    cats = {r["category"] for r in rows}
    assert {"logging_tampering", "root_use"} <= cats
    stop = next(r for r in rows if r["event"] == "StopLogging")
    assert stop["source_ip"] == "203.0.113.9" and stop["access_key"] == "ASIAXXXX"
    assert rows[0]["time"] >= rows[-1]["time"]  # newest first
    # IAM events are only looked up in us-east-1
    assert "CreateAccessKey" in sess.ct["us-east-1"].calls
    assert "CreateAccessKey" not in sess.ct["ap-south-1"].calls
    assert all(c["status"] == "ok" for c in cov)
