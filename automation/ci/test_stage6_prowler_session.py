"""Credential-free tests for the Stage 6.4c session guard."""
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / "verify" / "stage6-prowler-session.py"
spec = importlib.util.spec_from_file_location("session", PATH)
session = importlib.util.module_from_spec(spec)
spec.loader.exec_module(session)
ACCOUNT = "123456789012"
ARN = f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/project1-secure-apache"
NAME = "project1-prowler-test"


class SessionTests(unittest.TestCase):
    def token(self, seconds=900):
        now = dt.datetime(2026, 12, 28, tzinfo=dt.timezone.utc)
        return {"FederatedUser": {"Arn": f"arn:aws:sts::{ACCOUNT}:federated-user/{NAME}"},
                "Credentials": {"AccessKeyId": "ASIA_fake", "SecretAccessKey": "fake",
                                "SessionToken": "fake", "Expiration": (now + dt.timedelta(seconds=seconds)).isoformat()}}, now

    def repo(self):
        return {"registryId": ACCOUNT, "repositoryName": session.REPO, "repositoryArn": ARN}

    def test_policy_exact_boundaries(self):
        p = json.loads(session.compact_policy(ARN))
        self.assertLessEqual(len(session.compact_policy(ARN)), 2048)
        d = p["Statement"]
        self.assertEqual(d[0], {"Effect": "Deny", "NotAction": session.ALL_ACTIONS, "Resource": "*"})
        self.assertEqual(d[1], {"Effect": "Deny", "Action": session.REPO_ACTIONS, "NotResource": ARN})
        self.assertEqual(d[2]["Condition"], {"StringNotEquals": {"aws:RequestedRegion": "us-east-1"}})
        self.assertEqual(d[3]["Resource"], ARN)
        self.assertEqual(d[4]["Action"], ["ec2:DescribeRegions", "ecr:GetRegistryScanningConfiguration"])
        self.assertEqual(len(d), 6)
        self.assertTrue(all("*" not in action for action in session.ALL_ACTIONS))

    def test_wrong_arn_rejected(self):
        with self.assertRaises(ValueError):
            session.compact_policy(ARN.replace("project1-secure-apache", "other"))

    def test_valid_token(self):
        r, now = self.token()
        creds, identity = session.validate_token(r, ACCOUNT, NAME, now)
        self.assertEqual(creds["SessionToken"], "fake")
        self.assertEqual(identity, r["FederatedUser"]["Arn"])

    def test_long_or_short_token(self):
        for seconds in (3600, 100):
            r, now = self.token(seconds)
            with self.assertRaises(ValueError):
                session.validate_token(r, ACCOUNT, NAME, now)

    def test_wrong_issued_identity(self):
        r, now = self.token()
        with self.assertRaises(ValueError):
            session.validate_token(r, ACCOUNT, "different", now)

    def test_session_environment_does_not_inherit_owner_settings(self):
        r, _ = self.token()
        with patch.dict(os.environ, {"AWS_PROFILE": "owner", "AWS_ACCESS_KEY_ID": "owner",
                                     "AWS_ENDPOINT_URL": "https://example.invalid"}):
            env = session.session_env(r["Credentials"])
        self.assertNotIn("AWS_PROFILE", env)
        self.assertNotIn("AWS_ENDPOINT_URL", env)
        self.assertEqual(env["AWS_ACCESS_KEY_ID"], "ASIA_fake")
        self.assertEqual(env["AWS_SHARED_CREDENTIALS_FILE"], os.devnull)

    def test_expected_denial(self):
        response = subprocess.CompletedProcess([], 254, b"", b"An error occurred (AccessDeniedException) when calling")
        session.denied(response, "test")

    def test_not_found_is_not_denial(self):
        response = subprocess.CompletedProcess([], 254, b"", b"An error occurred (RepositoryNotFoundException) when calling")
        with self.assertRaises(ValueError):
            session.denied(response, "test")

    def test_success_does_not_count_as_denial(self):
        with self.assertRaises(ValueError):
            session.denied(subprocess.CompletedProcess([], 0, b"{}", b""), "test")

    def test_exact_discovery(self):
        session.verify_discovery({"repositories": [self.repo()]}, ACCOUNT)

    def test_discovery_rejects_extra_or_truncated(self):
        for data in ({"repositories": [self.repo(), self.repo()]},
                     {"repositories": [self.repo()], "NextToken": "more"},
                     {"repositories": []}):
            with self.assertRaises(ValueError):
                session.verify_discovery(data, ACCOUNT)


if __name__ == "__main__":
    unittest.main()
