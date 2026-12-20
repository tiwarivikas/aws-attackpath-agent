from agent import guard


def test_read_only_allowed():
    assert guard.is_allowed("ec2", "describe_instances") == (True, "describe_instances")
    assert guard.is_allowed("iam", "SimulatePrincipalPolicy")[0]
    assert guard.is_allowed("iam", "get_account_authorization_details")[0]


def test_writes_blocked():
    for svc, op in [("ec2", "terminate_instances"), ("iam", "create_access_key"),
                    ("s3", "put_object"), ("iam", "attach_role_policy"), ("ssm", "send_command")]:
        assert not guard.is_allowed(svc, op)[0], op


def test_secret_reads_blocked():
    for svc, op in [("secretsmanager", "get_secret_value"), ("ssm", "GetParameter"),
                    ("s3", "get_object"), ("ec2", "get_password_data"), ("lambda", "get_function")]:
        assert not guard.is_allowed(svc, op)[0], op
    assert guard.is_allowed("lambda", "get_function_configuration")[0]


def test_redact():
    t = guard.redact("key AKIAABCDEFGHIJKLMNOP db=postgres://admin:s3cr3t@db:5432 password=hunter22")
    assert "ABCDEFGHIJKLMNOP" not in t and "s3cr3t" not in t and "hunter22" not in t
    assert "AKIA" in t  # type stays visible
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    assert "eyJ" not in guard.redact(jwt)
    pk = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
    assert "abc" not in guard.redact(pk)


def test_safe_html():
    h = guard.safe_html('<p onclick="x()">a</p><script>alert(1)</script><a href="javascript:x">b</a>'
                        '<link rel=stylesheet href=//evil><img src=x onerror=alert(1)>')
    assert "script" not in h and "onclick" not in h and "javascript" not in h
    assert "<link" not in h and "onerror" not in h and "<p>a</p>" in h
