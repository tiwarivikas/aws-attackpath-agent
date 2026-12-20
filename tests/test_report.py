from agent import report


def test_build_self_contained():
    findings = [{"status": "FAIL", "severity": "high", "check_id": "ec2_imdsv2", "title": "IMDSv2",
                 "service": "ec2", "region": "ap-south-1", "resource": "i-1", "detail": "optional"}]
    page = report.build({"account_id": "111122223333", "regions": ["ap-south-1"]},
                        {3: {"title": "Critical attack paths", "html": "<table></table>"}},
                        {"critical": 1, "high": 2, "medium": 0, "low": 0, "critical_paths": 1,
                         "compromise_signs": False, "headline": "x"},
                        findings, [{"service": "iam", "status": "timeout"}],
                        [{"source": "guardduty", "severity": "high", "type": "Backdoor:EC2/C&CActivity.B",
                          "title": "C2", "resource": "i-0abc12345678", "region": "ap-south-1"}],
                        [{"source": "guardduty", "region": "ap-south-1", "findings": 1, "status": "ok"},
                         {"source": "inspector", "region": "ap-south-1", "findings": 0, "status": "error: off"}],
                        {"source": "bundled", "sha": "abc"},
                        "COMPLETED")
    assert "CONFIDENTIAL" in page and "Content-Security-Policy" in page
    assert "Backdoor:EC2/C&amp;CActivity.B" in page and "off / error" in page
    assert "ec2_imdsv2" in page and "iam" in page and "Not completed in this run" in page
    assert "<script" not in page and "http" not in page.split("<main>")[0].replace("http-equiv", "")
