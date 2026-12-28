"""Stage 6.4d: request-only ECR adapter; offline test mode, no live scan."""
from contextlib import contextmanager
import hashlib
import importlib.metadata
import importlib.util
from pathlib import Path
import re
import sys

REGION = "us-east-1"
REPO = "project1-secure-apache"
VERSION = "5.55.0"
SOURCE_HASHES = {
    "prowler/providers/aws/services/ecr/ecr_service.py": "c5b293eddc11f07976328c827ba8a541229d65dd6b1c10d4722cd7864dd7fce4",
    "prowler/providers/aws/services/ecr/ecr_repositories_lifecycle_policy_enabled/ecr_repositories_lifecycle_policy_enabled.py": "ae82c584d1b299faf90d95405ce61d095f802de93da89e726694703ed05eb35f",
    "prowler/providers/aws/services/ecr/ecr_repositories_not_publicly_accessible/ecr_repositories_not_publicly_accessible.py": "7621590c78fea5386cd7ab95e449a87dc1876e043e957c582148f96c14c1a904",
    "prowler/providers/aws/services/ecr/ecr_repositories_scan_images_on_push_enabled/ecr_repositories_scan_images_on_push_enabled.py": "c234a3e2513151297b840834d4595dade23230ba0cefb38c14b53e287de6e8d9",
    "prowler/providers/aws/services/ecr/ecr_repositories_tag_immutability/ecr_repositories_tag_immutability.py": "03ce3bcc037838af0b3cb3318d5fbf0fd93395baf0f9dae565de444ee0bfc067",
}


class ScopeViolation(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise ScopeViolation(message)


def repository_arn(account):
    require(isinstance(account, str) and re.fullmatch(r"[0-9]{12}", account), "Invalid account")
    return f"arn:aws:ecr:{REGION}:{account}:repository/{REPO}"


def named_request(account, region, params):
    repository_arn(account)
    require(region == REGION, "Wrong region")
    require(isinstance(params, dict) and set(params) <= {
        "registryId", "repositoryNames", "maxResults", "nextToken"
    }, "Unknown discovery parameter")
    require(params.get("registryId", account) == account, "Wrong registry")
    require(params.get("repositoryNames", [REPO]) == [REPO], "Wrong repository")
    require(not params.get("nextToken"), "Unexpected discovery page token")
    # AWS forbids maxResults/nextToken together with repositoryNames.
    # Exactly one named repository is requested; a pagination remainder is forbidden.
    return {"registryId": account, "repositoryNames": [REPO]}


def exact_response(account, response):
    expected = repository_arn(account)
    require(isinstance(response, dict) and not response.get("nextToken"),
            "Unexpected discovery pagination")
    repos = response.get("repositories")
    require(isinstance(repos, list) and len(repos) == 1, "Unexpected repository count")
    repo = repos[0]
    require(isinstance(repo, dict) and repo.get("repositoryArn") == expected
            and repo.get("registryId") == account and repo.get("repositoryName") == REPO,
            "Unexpected repository identity")


@contextmanager
def install_adapter(account):
    # Narrow only ECR DescribeRepositories. All other API calls go through their
    # ordinary SDK path. A separately checked explicit-deny AWS session is mandatory
    # before any future network-enabled use.
    from botocore.client import BaseClient
    repository_arn(account)
    original = BaseClient._make_api_call
    stats = {"exact_discovery_responses": 0, "discovery_violations": 0}
    def wrapped(client, operation, parameters):
        if client.meta.service_model.service_name != "ecr" or operation != "DescribeRepositories":
            return original(client, operation, parameters)
        try:
            request = named_request(account, client.meta.region_name, parameters)
            result = original(client, operation, request)
            exact_response(account, result)
            stats["exact_discovery_responses"] += 1
            return result
        except ScopeViolation:
            stats["discovery_violations"] += 1
            raise
    BaseClient._make_api_call = wrapped
    try:
        yield stats
    finally:
        BaseClient._make_api_call = original


def verify_installed_source():
    require(importlib.metadata.version("prowler") == VERSION, "Unexpected installed Prowler version")
    spec = importlib.util.find_spec("prowler")
    require(spec is not None and spec.origin, "Installed package unavailable")
    top = Path(spec.origin).resolve().parent.parent
    for name, expected in SOURCE_HASHES.items():
        file = top / name
        require(file.is_file() and hashlib.sha256(file.read_bytes()).hexdigest() == expected,
                "Installed source differs from reviewed Prowler 5.55.0: " + name.rsplit("/", 1)[-1])


def offline_self_test():
    import boto3
    from botocore.stub import Stubber

    verify_installed_source()
    print("Prowler 5.55.0 ECR discovery source and four check file hashes: PASS", flush=True)
    account = "123456789012"  # Synthetic account. No existing AWS credentials used.
    expected_parameters = {"registryId": account, "repositoryNames": [REPO]}
    fixture = {"repositoryArn": repository_arn(account), "registryId": account, "repositoryName": REPO,
               "repositoryUri": f"{account}.dkr.ecr.{REGION}.amazonaws.com/{REPO}",
               "imageTagMutability": "IMMUTABLE", "imageScanningConfiguration": {"scanOnPush": True},
               "encryptionConfiguration": {"encryptionType": "AES256"}}
    session = boto3.Session(aws_access_key_id="testing", aws_secret_access_key="testing",
                            aws_session_token="testing", region_name=REGION)
    ecr = session.client("ecr")
    with install_adapter(account) as stats:
        with Stubber(ecr) as stub:
            stub.add_response("describe_repositories", {"repositories": [fixture]}, expected_parameters)
            # Same SDK paginator mechanism as the reviewed Prowler discovery.
            pages = list(ecr.get_paginator("describe_repositories").paginate(PaginationConfig={"PageSize": 2}))
            require(len(pages) == 1 and pages[0]["repositories"] == [fixture], "Paginator result differs")
            stub.assert_no_pending_responses()
        print("Real botocore ECR paginator sends exact named request: PASS")
        with Stubber(ecr) as stub:
            stub.add_response("describe_images", {"imageDetails": []}, {"repositoryName": REPO})
            require(ecr.describe_images(repositoryName=REPO)["imageDetails"] == [],
                    "Unrelated SDK operation changed")
            stub.assert_no_pending_responses()
        print("Non-discovery SDK call unchanged: PASS")
        for params in ({"repositoryNames": ["unrelated"]}, {"registryId": "999999999999"},
                       {"nextToken": "unexpected"}, {"unknown": True}):
            with Stubber(ecr):
                try:
                    ecr.describe_repositories(**params)
                except ScopeViolation:
                    pass
                else:
                    raise ScopeViolation("Unsafe request passed")
        with Stubber(ecr) as stub:
            stub.add_response("describe_repositories", {"repositories": [fixture, fixture]}, expected_parameters)
            try:
                ecr.describe_repositories()
            except ScopeViolation:
                pass
            else:
                raise ScopeViolation("Extra result passed")
            stub.assert_no_pending_responses()
        require(stats == {"exact_discovery_responses": 1, "discovery_violations": 5},
                "Adapter exercise count mismatch")
        print("Wrong target, wrong registry, pagination, unknown input and extra response blocked: PASS")
    print("STAGE 6.4d OFFLINE ADAPTER PREFLIGHT: PASS. No AWS connection or live scan.")


if __name__ == "__main__":
    try:
        require(sys.argv[1:] == ["--offline-self-test"], "Only offline self-test available")
        offline_self_test()
    except Exception as error:
        # Offline-only fake data; don't emit arbitrary exceptions or tracebacks.
        if isinstance(error, ScopeViolation):
            print("BLOCKED:", str(error), file=sys.stderr)
        else:
            print("BLOCKED: Offline adapter runtime test failed (" + type(error).__name__ + ").", file=sys.stderr)
        sys.exit(1)
