"""Mocked live-run result and request boundary tests, no AWS/Docker."""
import csv
import importlib.util
import io
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "verify"
spec = importlib.util.spec_from_file_location("host", HERE / "stage6-prowler-live.py")
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
ns = {"__name__": "test_runtime"}
exec(compile((HERE / "stage6-prowler-adapter.py").read_text() + "\n" +
             (HERE / "stage6-prowler-container.py").read_text(), "<runtime>", "exec"), ns)
ACCOUNT = "123456789012"
ARN = f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/project1-secure-apache"
ENDPOINT = "https://api.ecr.us-east-1.amazonaws.com"


class LiveGuardTests(unittest.TestCase):
    def report(self, statuses=None, mutate=None):
        statuses = statuses or {}
        rows = [{"CHECK_ID": c, "STATUS": statuses.get(c, "PASS"), "MUTED": "False",
                 "PROVIDER": "aws", "ACCOUNT_UID": ACCOUNT, "REGION": "us-east-1",
                 "RESOURCE_UID": ARN, "RESOURCE_NAME": "project1-secure-apache",
                 "SERVICE_NAME": "ecr", "PROWLER_VERSION": "5.55.0"} for c in host.scope.CHECKS]
        if mutate:
            mutate(rows)
        out = io.StringIO()
        w = csv.DictWriter(out, fieldnames=list(rows[0]), delimiter=";")
        w.writeheader()
        w.writerows(rows)
        return {"exit_code": 3 if "FAIL" in statuses.values() else 0, "exception": None,
                "adapter": {"exact_discovery_responses": 1, "discovery_violations": 0},
                "api": {"calls": {op: 1 for op in host.EXPECTED_OPERATIONS},
                        "errors": [], "violations": 0, "optional_org_denial": 1, "verified_identity_calls": 1},
                "log": "", "csv": out.getvalue()}

    def test_exact_all_pass(self):
        results, errors = host.verify_report(self.report(), ACCOUNT, ARN)
        self.assertEqual(set(results.values()), {"PASS"})
        self.assertEqual(errors, [])

    def test_real_finding_not_hidden(self):
        c = host.scope.CHECKS[0]
        results, _ = host.verify_report(self.report({c: "FAIL"}), ACCOUNT, ARN)
        self.assertEqual(results[c], "FAIL")

    def test_unexpected_or_extra_rows(self):
        for mutate in (lambda r: r.pop(), lambda r: r.append(r[0]),
                       lambda r: r[0].update(RESOURCE_UID="wrong"),
                       lambda r: r[0].update(MUTED="True"),
                       lambda r: r[0].update(CHECK_ID="unrelated")):
            with self.assertRaises(ValueError):
                host.verify_report(self.report(mutate=mutate), ACCOUNT, ARN)

    def test_exit_mismatch(self):
        r = self.report()
        r["exit_code"] = 3
        with self.assertRaises(ValueError):
            host.verify_report(r, ACCOUNT, ARN)

    def test_api_violation_or_error(self):
        for edit in (lambda r: r["api"].update(violations=1),
                     lambda r: r["api"]["calls"].update({"s3:ListBuckets": 1}),
                     lambda r: r["api"]["errors"].append(["ecr:GetRepositoryPolicy", "AccessDeniedException"]),
                     lambda r: r.update(log='{"level": "ERROR", "message": "test"}'),
                     lambda r: r["adapter"].update(exact_discovery_responses=0)):
            r = self.report()
            edit(r)
            with self.assertRaises(ValueError):
                host.verify_report(r, ACCOUNT, ARN)

    def test_expected_missing_repository_policy(self):
        r = self.report()
        r["api"]["errors"].append(["ecr:GetRepositoryPolicy", "RepositoryPolicyNotFoundException"])
        r["log"] = '{"level": "WARNING", "message": "RepositoryPolicyNotFoundException"}'
        host.verify_report(r, ACCOUNT, ARN)

    def test_allowed_request(self):
        ns["guard_request"]("ecr", "DescribeRepositories", "us-east-1", ENDPOINT, {}, ACCOUNT)
        ns["guard_request"]("ecr", "GetLifecyclePolicy", "us-east-1", ENDPOINT,
                            {"repositoryName": "project1-secure-apache"}, ACCOUNT)

    def test_denied_requests(self):
        for service, operation, region, endpoint, params in (
            ("ecr", "DeleteRepository", "us-east-1", ENDPOINT, {}),
            ("ecr", "DescribeRepositories", "us-west-2", ENDPOINT, {}),
            ("ecr", "DescribeRepositories", "us-east-1", "https://example.invalid", {}),
            ("ecr", "GetLifecyclePolicy", "us-east-1", ENDPOINT, {"repositoryName": "other"}),
            ("ecr", "ListTagsForResource", "us-east-1", ENDPOINT, {"resourceArn": "other"}),
        ):
            with self.assertRaises(ns["ScopeViolation"]):
                ns["guard_request"](service, operation, region, endpoint, params, ACCOUNT)


if __name__ == "__main__":
    unittest.main()
