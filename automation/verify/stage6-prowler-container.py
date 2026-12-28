"""Container-side live runner. Executed only by the reviewed host guard via stdin."""
import contextlib
import csv
import io
import json
import os
import tempfile
from urllib.parse import urlsplit

CHECK_IDS = (
    "ecr_repositories_lifecycle_policy_enabled",
    "ecr_repositories_not_publicly_accessible",
    "ecr_repositories_scan_images_on_push_enabled",
    "ecr_repositories_tag_immutability",
)
REPO_OPS = {"DescribeRepositories", "DescribeImages", "DescribeImageScanFindings",
            "GetRepositoryPolicy", "GetLifecyclePolicy", "ListTagsForResource"}
OPERATIONS = {("ecr", op) for op in REPO_OPS} | {
    ("ecr", "GetRegistryScanningConfiguration"), ("ec2", "DescribeRegions"),
    ("sts", "GetCallerIdentity"),
}
ENDPOINTS = {
    "ecr": {"api.ecr.us-east-1.amazonaws.com"},
    "ec2": {"ec2.us-east-1.amazonaws.com"},
    "sts": {"sts.us-east-1.amazonaws.com", "sts.amazonaws.com"},
}


def guard_request(service, operation, region, endpoint, params, account):
    require((service, operation) in OPERATIONS, "Unexpected AWS operation")
    require(region == REGION, "Unexpected AWS region")
    url = urlsplit(endpoint)
    require(url.scheme == "https" and url.netloc in ENDPOINTS[service]
            and url.path in ("", "/") and not url.query and not url.fragment, "Unexpected AWS endpoint")
    require(isinstance(params, dict), "Invalid API parameters")
    if service == "ecr":
        if "registryId" in params:
            require(params["registryId"] == account, "Unexpected registry")
        if operation == "DescribeRepositories":
            named_request(account, region, params)  # actual narrowing occurs in adapter underneath
        elif operation == "ListTagsForResource":
            require(params.get("resourceArn") == repository_arn(account), "Unexpected tag target")
        elif operation in REPO_OPS:
            require(params.get("repositoryName") == REPO, "Unexpected repository request")


@contextmanager
def live_boundary(account, identity):
    from botocore.client import BaseClient
    from botocore.exceptions import ClientError
    original = BaseClient._make_api_call
    stats = {"calls": {}, "errors": [], "violations": 0, "optional_org_denial": 0,
             "verified_identity_calls": 0}
    def wrapped(client, operation, parameters):
        service = client.meta.service_model.service_name
        label = service + ":" + operation
        # This optional bootstrap request is excluded locally, before any AWS call.
        if service == "organizations" and operation == "DescribeAccount" and parameters == {"AccountId": account}:
            stats["optional_org_denial"] += 1
            raise ClientError({"Error": {"Code": "AccessDeniedException",
                "Message": "Project 1 scope excludes optional Organizations metadata"}}, operation)
        try:
            guard_request(service, operation, client.meta.region_name, client.meta.endpoint_url,
                          parameters, account)
            stats["calls"][label] = stats["calls"].get(label, 0) + 1
            result = original(client, operation, parameters)
            if (service, operation) == ("sts", "GetCallerIdentity"):
                require(result.get("Account") == account and result.get("Arn") == identity,
                        "Scanner did not use the scoped session")
                stats["verified_identity_calls"] += 1
            return result
        except ScopeViolation:
            stats["violations"] += 1
            raise
        except ClientError as error:
            stats["errors"].append([label, error.response.get("Error", {}).get("Code", "UNKNOWN")])
            raise
    BaseClient._make_api_call = wrapped
    try:
        yield stats
    finally:
        BaseClient._make_api_call = original


def redact(text, credentials):
    for key in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
        value = credentials.get(key)
        if value:
            text = text.replace(value, "[REDACTED]")
    return text


def live_scan(payload):
    account = payload["account"]
    identity = payload["identity"]
    credentials = payload["credentials"]
    repository_arn(account)
    require(re.fullmatch(r"arn:aws:sts::" + account + r":federated-user/project1-prowler-[0-9a-f]{12}", identity),
            "Unexpected session ARN")
    require(credentials["AccessKeyId"].startswith("ASIA") and credentials["SessionToken"],
            "Expected temporary credentials")
    verify_installed_source()
    for key in list(os.environ):
        if key.startswith("AWS_") or key.startswith("PROWLER_CLOUD") or key == "LOG_LEVEL":
            os.environ.pop(key, None)
    os.environ.update(AWS_ACCESS_KEY_ID=credentials["AccessKeyId"],
                      AWS_SECRET_ACCESS_KEY=credentials["SecretAccessKey"],
                      AWS_SESSION_TOKEN=credentials["SessionToken"], AWS_REGION=REGION,
                      AWS_DEFAULT_REGION=REGION, AWS_CONFIG_FILE=os.devnull,
                      AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_EC2_METADATA_DISABLED="true",
                      AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true", AWS_STS_REGIONAL_ENDPOINTS="regional",
                      AWS_MAX_ATTEMPTS="2")
    capture = io.StringIO()
    with tempfile.TemporaryDirectory(prefix="project1-prowler-") as output:
        log = Path(output) / "scan.log"
        report = Path(output) / "project1-ecr.csv"
        # No resource-arn flag: in this release its ARN-derived check intersection
        # can exclude plural ecr_repositories_* names. Explicit checks + adapter +
        # API-level guard + exact-deny session enforce scope independently.
        sys.argv = ["prowler", "aws", "--region", REGION, "--checks", *CHECK_IDS,
                    "-M", "csv", "-F", "project1-ecr", "-o", output,
                    "--no-banner", "--no-color", "--verbose", "--log-level", "WARNING",
                    "--log-file", str(log), "--aws-retries-max-attempts", "1",
                    "--aws-connect-timeout", "10", "--aws-read-timeout", "20"]
        code = 99
        failed_type = None
        with contextlib.redirect_stdout(capture), contextlib.redirect_stderr(capture):
            with install_adapter(account) as adapter_stats:
                with live_boundary(account, identity) as api_stats:
                    try:
                        from prowler.__main__ import prowler
                        prowler()
                        code = 0
                    except SystemExit as error:
                        code = error.code if isinstance(error.code, int) else (0 if error.code is None else 98)
                    except Exception as error:
                        failed_type = type(error).__name__
        csv_text = report.read_text(encoding="utf-8-sig") if report.is_file() else ""
        log_text = log.read_text(errors="replace") if log.is_file() else ""
        envelope = {"exit_code": code, "exception": failed_type, "adapter": adapter_stats,
                    "api": api_stats, "csv": redact(csv_text, credentials),
                    "log": redact(log_text, credentials), "console": redact(capture.getvalue(), credentials)}
        for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            os.environ.pop(key, None)
        credentials.clear()
        print("PROJECT1_RESULT_JSON:" + json.dumps(envelope, separators=(",", ":")), flush=True)
