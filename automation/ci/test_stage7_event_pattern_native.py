import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from test_stage7_monitoring import baseline, ACCOUNT

spec = importlib.util.spec_from_file_location(
    "native", Path(__file__).resolve().parents[1] / "verify/stage7-event-pattern-native.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class NativePatternTests(unittest.TestCase):
    def setUp(self):
        self.pattern = m.design.design(*baseline())["event_pattern"]

    def test_exact_native_case_shapes(self):
        examples = m.cases(self.pattern)
        self.assertEqual(len(examples), 8)
        for _, event, expected in examples:
            self.assertEqual(set(event), {"version", "id", "source", "detail-type", "account", "region",
                                          "time", "resources", "detail"})
            self.assertEqual(m.design.literal_pattern_matches(self.pattern, event), expected)
        self.assertEqual(sum(expected for _, _, expected in examples), 1)

    def test_exact_commands(self):
        commands = m.commands(ACCOUNT, self.pattern)
        self.assertEqual(len(commands), 9)
        self.assertEqual(commands[0][:2], ("sts", "get-caller-identity"))
        for command, (_, event, _) in zip(commands[1:], m.cases(self.pattern)):
            self.assertEqual(command[:2], ("events", "test-event-pattern"))
            self.assertEqual(json.loads(command[3]), self.pattern)
            self.assertEqual(json.loads(command[5]), event)

    def test_wrong_account_and_region(self):
        with self.assertRaises(ValueError):
            m.commands("000000000000", self.pattern)
        self.pattern["region"] = ["ap-south-1"]
        with self.assertRaises(ValueError):
            m.commands(ACCOUNT, self.pattern)

    def test_review_expected_matches(self):
        results = iter([ACCOUNT, True] + [False] * 7)
        calls = []
        def read(command):
            calls.append(command)
            return next(results)
        records = m.review(read, ACCOUNT, self.pattern)
        self.assertEqual(len(records), 8)
        self.assertEqual(calls, m.commands(ACCOUNT, self.pattern))

    def test_identity_mismatch_stops(self):
        calls = []
        def read(command):
            calls.append(command)
            return "000000000000"
        with self.assertRaises(ValueError):
            m.review(read, ACCOUNT, self.pattern)
        self.assertEqual(len(calls), 1)

    def test_unexpected_native_result_stops(self):
        for bad in (False, None, 1):
            values = iter([ACCOUNT, bad])
            with self.assertRaises(ValueError):
                m.review(lambda _: next(values), ACCOUNT, self.pattern)

    def test_wrong_service_match_stops(self):
        values = iter([ACCOUNT, True, False, False, False, False, True])
        with self.assertRaises(ValueError):
            m.review(lambda _: next(values), ACCOUNT, self.pattern)

    def test_reader_allowlist_and_limit(self):
        reader = m.Reader(ACCOUNT, self.pattern)
        with patch.object(m.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                reader(("events", "put-events"))
            run.assert_not_called()
            run.return_value.returncode = 0
            run.return_value.stdout = b"true"
            for command in reader.allowed:
                reader(command)
            with self.assertRaises(ValueError):
                reader(reader.allowed[-1])
            self.assertEqual(run.call_count, 9)
            for call in run.call_args_list:
                self.assertIn("--region", call.args[0])
                self.assertIn("us-east-1", call.args[0])
                self.assertEqual(call.kwargs["env"]["AWS_MAX_ATTEMPTS"], "1")


if __name__ == "__main__":
    unittest.main()
