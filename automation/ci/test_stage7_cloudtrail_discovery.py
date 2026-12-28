import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
from test_stage7_archive import fixture

spec = importlib.util.spec_from_file_location(
    "trail", Path(__file__).resolve().parents[1] / "verify/stage7-cloudtrail-discovery.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
ACCOUNT = "123456789012"
BUCKET = "project1-web-logs-synthetic"


def baseline():
    plan, result = fixture()
    plan["resource_changes"][4] = {
        "address": "aws_s3_bucket.access_logs", "type": "aws_s3_bucket", "mode": "managed",
        "change": {"actions": ["no-op"], "after": {"bucket": BUCKET,
                   "arn": "arn:aws:s3:::" + BUCKET, "force_destroy": False}}}
    return plan, result


class TrailTests(unittest.TestCase):
    def test_exact_selector(self):
        account, selector = m.candidate(*baseline())
        self.assertEqual(account, ACCOUNT)
        self.assertEqual(selector["FieldSelectors"], [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
            {"Field": "resources.ARN", "StartsWith": ["arn:aws:s3:::" + BUCKET + "/"]}])
        prefix = selector["FieldSelectors"][2]["StartsWith"][0]
        self.assertTrue(("arn:aws:s3:::" + BUCKET + "/web/object").startswith(prefix))
        self.assertFalse(("arn:aws:s3:::" + BUCKET + "-other/web/object").startswith(prefix))

    def test_wrong_bucket_and_force_destroy(self):
        for key, value in (("bucket", "not-project"), ("arn", "arn:aws:s3:::other"), ("force_destroy", True)):
            plan, result = baseline()
            plan["resource_changes"][4]["change"]["after"][key] = value
            with self.assertRaises(ValueError):
                m.candidate(plan, result)

    def test_zero_trails_not_coverage(self):
        calls = []
        def read(command):
            calls.append(command)
            return ACCOUNT if len(calls) == 1 else []
        result = m.review(read, ACCOUNT)
        self.assertEqual(calls, list(m.COMMANDS))
        self.assertEqual(result["regional_associated_trail_count"], 0)
        self.assertFalse(result["coverage_verified"])
        self.assertFalse(result["data_event_selectors_verified"])

    def test_shadow_metadata_counts_without_identifiers(self):
        rows = [{"HomeRegion": "us-west-2", "IsMultiRegionTrail": True,
                 "IsOrganizationTrail": True, "LogFileValidationEnabled": True}]
        result = m.review(lambda command: ACCOUNT if command == m.COMMANDS[0] else rows, ACCOUNT)
        self.assertEqual(result["regional_associated_trail_count"], 1)
        self.assertEqual(result["other_home_region_count"], 1)
        self.assertEqual(result["organization_count"], 1)
        self.assertNotIn("HomeRegion", result)
        self.assertFalse(result["coverage_verified"])

    def test_malformed_response_not_zero(self):
        for bad in (None, {}, [{"HomeRegion": "us-east-1"}]):
            with self.assertRaises(ValueError):
                m.review(lambda command: ACCOUNT if command == m.COMMANDS[0] else bad, ACCOUNT)

    def test_wrong_identity_stops(self):
        calls = []
        def read(command):
            calls.append(command)
            return "000000000000"
        with self.assertRaises(ValueError):
            m.review(read, ACCOUNT)
        self.assertEqual(calls, [m.COMMANDS[0]])

    def test_reader_rejects_unapproved_operation(self):
        with patch.object(m.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                m.Reader()(("cloudtrail", "create-trail"))
            run.assert_not_called()

    def test_reader_two_calls_and_no_more(self):
        reader = m.Reader()
        with patch.object(m.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"[]"
            for command in m.COMMANDS:
                reader(command)
            with self.assertRaises(ValueError):
                reader(m.COMMANDS[1])
            self.assertEqual(run.call_count, 2)
            for call in run.call_args_list:
                self.assertIn("--region", call.args[0])
                self.assertIn("us-east-1", call.args[0])
                self.assertEqual(call.kwargs["env"]["AWS_MAX_ATTEMPTS"], "1")
                self.assertIn("--no-paginate", call.args[0])


if __name__ == "__main__":
    unittest.main()
