from agent import native_findings as nf


def test_resource_key_matches_arn_and_id():
    assert nf.resource_key("arn:aws:ec2:ap-south-1:111122223333:instance/i-0abc1234567890def") == "i-0abc1234567890def"
    assert nf.resource_key("i-0abc1234567890def") == "i-0abc1234567890def"
    assert nf.resource_key("arn:aws:s3:::my-bucket") == nf.resource_key("ARN:AWS:S3:::MY-BUCKET")
    assert nf.resource_key("") == ""


def test_guardduty_severity():
    assert [nf._gd_sev(x) for x in (9.5, 8, 5, 2)] == ["critical", "high", "medium", "low"]


def test_consolidate_merges_sources_and_ranks_threats_first():
    native = [
        {"source": "guardduty", "severity": "high", "type": "Backdoor:EC2/C&CActivity.B",
         "resource": "i-0abc1234567890def", "region": "ap-south-1"},
        {"source": "inspector", "severity": "critical", "type": "PACKAGE_VULNERABILITY",
         "resource": "arn:aws:ec2:ap-south-1:111122223333:instance/i-0abc1234567890def", "region": "ap-south-1"},
        {"source": "securityhub", "severity": "high", "type": "S3.8",
         "resource": "arn:aws:s3:::other", "region": "ap-south-1"},
    ]
    prowler = [
        {"status": "FAIL", "severity": "high", "check_id": "ec2_instance_imdsv2_enabled",
         "resource": "arn:aws:ec2:ap-south-1:111122223333:instance/i-0abc1234567890def", "region": "ap-south-1"},
        {"status": "PASS", "severity": "low", "check_id": "x", "resource": "arn:aws:s3:::other"},
    ]
    rows = nf.consolidate(native, prowler)
    top = rows[0]
    assert top["resource_key"] == "i-0abc1234567890def"
    assert top["sources"] == ["guardduty", "inspector", "prowler"]
    assert top["max_severity"] == "critical" and top["threat"]
    s3 = next(r for r in rows if r["resource_key"] == nf.resource_key("arn:aws:s3:::other"))
    assert s3["sources"] == ["securityhub"]  # PASS rows are not merged


def test_collect_records_errors_per_source(monkeypatch):
    def ok(sess, region):
        return [{"source": "guardduty", "severity": "high", "id": "1", "region": region}]

    def off(sess, region):
        raise RuntimeError("not enabled")

    monkeypatch.setattr(nf, "SOURCES", {"guardduty": ok, "inspector": off})
    rows, cov = nf.collect(None, ["ap-south-1", "us-east-1"])
    assert len(rows) == 1  # same id from two Regions is counted once
    assert {c["status"] for c in cov if c["source"] == "inspector"} == {"error: not enabled"}
