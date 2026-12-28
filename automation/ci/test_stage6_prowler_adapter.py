"""Credential-free request/response guard tests."""
import importlib.util
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[1] / "verify" / "stage6-prowler-adapter.py"
spec = importlib.util.spec_from_file_location("adapter", PATH)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)
ACCOUNT = "123456789012"
ARN = f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/project1-secure-apache"


class AdapterTests(unittest.TestCase):
    def test_unfiltered_request_narrowed(self):
        self.assertEqual(adapter.named_request(ACCOUNT, "us-east-1", {}),
                         {"registryId": ACCOUNT, "repositoryNames": ["project1-secure-apache"]})

    def test_pagination_parameter_removed(self):
        self.assertEqual(adapter.named_request(ACCOUNT, "us-east-1", {"maxResults": 2}),
                         {"registryId": ACCOUNT, "repositoryNames": ["project1-secure-apache"]})

    def test_explicit_exact_request(self):
        p = {"registryId": ACCOUNT, "repositoryNames": ["project1-secure-apache"]}
        self.assertEqual(adapter.named_request(ACCOUNT, "us-east-1", p), p)

    def test_region_rejected(self):
        with self.assertRaises(adapter.ScopeViolation):
            adapter.named_request(ACCOUNT, "us-west-2", {})

    def test_account_rejected(self):
        with self.assertRaises(adapter.ScopeViolation):
            adapter.named_request(ACCOUNT, "us-east-1", {"registryId": "999999999999"})

    def test_repository_rejected(self):
        with self.assertRaises(adapter.ScopeViolation):
            adapter.named_request(ACCOUNT, "us-east-1", {"repositoryNames": ["other"]})

    def test_unknown_or_continued_request_rejected(self):
        for params in ({"unknown": 1}, {"nextToken": "abc"}):
            with self.assertRaises(adapter.ScopeViolation):
                adapter.named_request(ACCOUNT, "us-east-1", params)

    def test_exact_response(self):
        adapter.exact_response(ACCOUNT, {"repositories": [
            {"repositoryArn": ARN, "registryId": ACCOUNT, "repositoryName": adapter.REPO}]})

    def test_wrong_or_extra_response_rejected(self):
        repo = {"repositoryArn": ARN, "registryId": ACCOUNT, "repositoryName": adapter.REPO}
        for response in ({"repositories": [dict(repo, repositoryArn="wrong")]},
                         {"repositories": [repo, repo]}, {"repositories": [repo], "nextToken": "more"},
                         {"repositories": []}):
            with self.assertRaises(adapter.ScopeViolation):
                adapter.exact_response(ACCOUNT, response)

    def test_malformed_account_rejected(self):
        with self.assertRaises(adapter.ScopeViolation):
            adapter.repository_arn("unexpected")


if __name__ == "__main__":
    unittest.main()
