"""Credential-free guard tests for Stage 6.4b."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / "verify" / "stage6-prowler-scope.py"
spec = importlib.util.spec_from_file_location("stage6_scope", PATH)
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)
ACCOUNT = "123456789012"
ARN = f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/project1-secure-apache"


class ProwlerScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self.tmp.name)
        self.data = {
            "image-pin.txt": scope.PIN + "\n",
            "version.txt": scope.VERSION + "\n",
            "aws-help.txt": "--region --checks --resource-arn\n",
            "aws-checks.txt": "\n".join(scope.CHECKS) + "\n",
        }

    def tearDown(self):
        self.tmp.cleanup()

    def write(self):
        lines = []
        for name, content in self.data.items():
            raw = content.encode()
            (self.folder / name).write_bytes(raw)
            lines.append(hashlib.sha256(raw).hexdigest() + "  " + name)
        (self.folder / "checksums.txt").write_text("\n".join(lines) + "\n")

    def test_valid_preflight(self):
        self.write()
        scope.verify_preflight(self.folder)

    def test_tampered_preflight(self):
        self.write()
        (self.folder / "aws-checks.txt").write_text("wrong")
        with self.assertRaises(ValueError):
            scope.verify_preflight(self.folder)

    def test_wrong_pin_with_valid_manifest(self):
        self.data["image-pin.txt"] = "wrong"
        self.write()
        with self.assertRaises(ValueError):
            scope.verify_preflight(self.folder)

    def test_wrong_version(self):
        self.data["version.txt"] = "Prowler 9.9.9"
        self.write()
        with self.assertRaises(ValueError):
            scope.verify_preflight(self.folder)

    def test_missing_check_with_valid_manifest(self):
        self.data["aws-checks.txt"] = "\n".join(scope.CHECKS[:-1])
        self.write()
        with self.assertRaises(ValueError):
            scope.verify_preflight(self.folder)

    def test_principal(self):
        self.assertEqual(scope.identity_kind({"Account": ACCOUNT,
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/example"}, ACCOUNT), "IAM user")
        self.assertEqual(scope.identity_kind({"Account": ACCOUNT,
            "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/example/session"}, ACCOUNT), "Assumed role")

    def test_root_rejected(self):
        with self.assertRaises(ValueError):
            scope.identity_kind({"Account": ACCOUNT,
                "Arn": f"arn:aws:iam::{ACCOUNT}:root"}, ACCOUNT)

    def test_wrong_account(self):
        with self.assertRaises(ValueError):
            scope.identity_kind({"Account": "999999999999",
                "Arn": f"arn:aws:iam::{ACCOUNT}:user/example"}, ACCOUNT)

    def test_named_repository_only(self):
        repo = {"registryId": ACCOUNT, "repositoryName": scope.REPOSITORY, "repositoryArn": ARN}
        self.assertEqual(scope.verify_repository({"repositories": [repo]}, ACCOUNT), ARN)
        with self.assertRaises(ValueError):
            scope.verify_repository({"repositories": [repo, repo]}, ACCOUNT)
        with self.assertRaises(ValueError):
            scope.verify_repository({"repositories": [dict(repo, repositoryName="unrelated")]}, ACCOUNT)

    def test_no_aws_calls_if_preflight_invalid(self):
        with patch.object(scope, "safe_input", return_value=self.folder), patch.object(scope, "call") as call:
            with self.assertRaises(ValueError):
                scope.main("unused", "unused")
            call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
