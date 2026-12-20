"""Read-only guard and secret redaction. No third-party imports, so it is easy to test."""
import re

# boto3 operation prefixes the agent may call.
ALLOWED_PREFIXES = (
    "get_", "list_", "describe_", "simulate_", "lookup_", "search_",
    "batch_get_", "batch_describe_", "generate_service_last_accessed_details",
    "generate_credential_report",
)

# Read calls that return secret values or data contents. Always refused,
# even though their names look read-only. The task role also denies most of them.
DENIED_OPS = {
    ("secretsmanager", "get_secret_value"), ("secretsmanager", "batch_get_secret_value"),
    ("ssm", "get_parameter"), ("ssm", "get_parameters"), ("ssm", "get_parameters_by_path"),
    ("ssm", "get_parameter_history"),
    ("s3", "get_object"), ("s3", "get_object_torrent"), ("s3", "select_object_content"),
    ("kms", "decrypt"), ("kms", "generate_data_key"),
    ("ec2", "get_password_data"), ("ec2", "get_console_output"), ("ec2", "get_console_screenshot"),
    ("ecr", "get_authorization_token"), ("ecr", "batch_get_image"), ("ecr", "get_download_url_for_layer"),
    ("sts", "get_session_token"), ("sts", "get_federation_token"),
    ("cognito-identity", "get_credentials_for_identity"), ("cognito-identity", "get_open_id_token"),
    ("sso", "get_role_credentials"),
    ("dynamodb", "get_item"), ("dynamodb", "batch_get_item"),
    ("codecommit", "get_file"), ("codecommit", "get_blob"), ("codecommit", "get_folder"),
    ("athena", "get_query_results"),
    ("logs", "get_log_events"), ("logs", "get_query_results"),
    ("lambda", "get_function"),  # returns a code download URL; use get_function_configuration
    ("glue", "get_connection"), ("glue", "get_connections"),
    ("lightsail", "get_instance_access_details"),
    ("redshift", "get_cluster_credentials"), ("redshift", "get_cluster_credentials_with_iam"),
    ("rds", "generate_db_auth_token"),
    ("appsync", "list_api_keys"),
}


def is_allowed(service: str, operation: str) -> tuple[bool, str]:
    s, op = service.strip().lower(), operation.strip()
    # accept CamelCase too
    op = re.sub(r"(?<!^)(?=[A-Z])", "_", op).lower()
    if (s, op) in DENIED_OPS:
        return False, f"{s}.{op} returns secret values or data contents and is blocked"
    if not op.startswith(ALLOWED_PREFIXES):
        return False, f"{s}.{op} is not a read-only operation"
    return True, op


_PATTERNS = [
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), r"\1****************"),
    (re.compile(r"(?i)(aws_secret_access_key|secret_?key|secret)\s*[=:]\s*['\"]?[A-Za-z0-9/+]{30,}"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)(://[^/\s:@]+:)[^@\s/]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)\b(password|passwd|pwd|token|api[_-]?key)(\"?\s*[=:]\s*\"?)[^\s\"',;&<]{3,}"), r"\1\2[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED-JWT]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED-PRIVATE-KEY]"),
]


_UNSAFE_HTML = [
    re.compile(r"<\s*(script|style|iframe|object|embed|form|svg|math)\b.*?<\s*/\s*\1\s*>", re.I | re.S),
    re.compile(r"<\s*/?\s*(script|style|iframe|object|embed|form|svg|math|link|meta|base)\b[^>]*>", re.I),
    re.compile(r"\son\w+\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I),
    re.compile(r"(?i)javascript:"),
]


def safe_html(fragment: str) -> str:
    """Strip active content from agent-written HTML. The report also has a strict CSP."""
    for pat in _UNSAFE_HTML:
        fragment = pat.sub("", fragment)
    return fragment


def redact(text: str) -> str:
    for pat, rep in _PATTERNS:
        text = pat.sub(rep, text)
    return text
