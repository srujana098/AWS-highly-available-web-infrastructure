import copy
import importlib.util
import unittest
from pathlib import Path

from test_stage7_monitoring import baseline
from test_stage7_cloudtrail_scope import ARN, LOGS

spec = importlib.util.spec_from_file_location("next_draft", Path(__file__).parents[1] / "verify/stage7-retention-encryption-draft.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Tests(unittest.TestCase):
    def setUp(self):
        plan, result = baseline()
        self.original = m.sns.revise(m.combined.configuration(plan, result, ARN, LOGS))

    def test_candidate_changes_only_three_controls_and_unset_input(self):
        previous = copy.deepcopy(self.original)
        revised = m.revise(self.original)
        m.check_revision(self.original, revised)
        self.assertEqual(self.original, previous)
        self.assertEqual(revised["resource"]["aws_cloudwatch_log_group"]["stage7_deployment_failures"]["retention_in_days"], 365)
        self.assertEqual(revised["resource"]["aws_cloudtrail"]["stage7_object_audit"]["kms_key_id"], "${var.stage7_cloudtrail_kms_key_arn}")
        self.assertNotIn("default", revised["variable"][m.KEY])
        source = m.scan.render_hcl(revised).decode()
        self.assertIn('sse_algorithm = "aws:kms"', source)
        self.assertIn('kms_master_key_id = var.stage7_cloudtrail_kms_key_arn', source)

    def test_reject_scope_changes(self):
        for mutate in (
            lambda c: c["resource"]["aws_cloudtrail"]["stage7_object_audit"].update(enable_logging=True),
            lambda c: c["resource"]["aws_cloudtrail"]["stage7_object_audit"].update(is_multi_region_trail=True),
            lambda c: c["variable"][m.KEY].update(default="some-key"),
            lambda c: c["resource"]["aws_cloudwatch_log_group"]["stage7_deployment_failures"].update(retention_in_days=7),
            lambda c: c["resource"]["aws_cloudtrail"]["stage7_object_audit"].update(advanced_event_selector=[]),
        ):
            revised = m.revise(self.original)
            mutate(revised)
            with self.assertRaises(ValueError):
                m.check_revision(self.original, revised)

    def test_assess_only_expected_real_results(self):
        findings = set(m.sns.review.FINDINGS) - {m.sns.FINDING}
        def report(items):
            return {"findings": [{"check_id": i, "resource": r} for i, r in items], "failed": len(items),
                    "reported_resource_count": 20, "resources_with_checks": 12,
                    "default_provider_alias_count": 1, "no_check_addresses": [],
                    "security_gate_pass": False, "formal_acceptance": False, "aws_mutations": False}
        # A remaining scanner finding (e.g. graph/provider rule) is never silently waived.
        self.assertEqual(m.assess(report(findings), report(findings - m.TARGETS)), (True, m.TARGETS))
        self.assertEqual(m.assess(report(findings), report(findings)), (True, set()))
        other = next(iter(findings - m.TARGETS))
        self.assertFalse(m.assess(report(findings), report(findings - {other}))[0])
        self.assertFalse(m.assess(report(findings), report(findings | {("CKV_AWS_999", m.BUCKET)}))[0])


if __name__ == "__main__":
    unittest.main()
