import copy
import importlib.util
from pathlib import Path
import unittest
from test_stage7_archive import fixture

spec = importlib.util.spec_from_file_location(
    "rehearsal", Path(__file__).resolve().parents[1] / "verify/stage7-plan-rehearsal.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.result = fixture()
        self.proposal = m.synthetic(self.plan)

    def test_inventory(self):
        self.assertEqual({k: len(v) for k, v in m.GROUPS.items()}, {
            "monitoring_and_sns": 7, "deployment_events": 4, "object_audit": 8, "budget": 1})
        self.assertEqual(m.check_actions(self.plan, self.proposal), (63, 20))

    def test_nine_prohibited_cases(self):
        self.assertEqual(m.negative_cases(self.plan, self.proposal), 9)

    def test_fake_new_provider(self):
        self.proposal["resource_changes"][-1]["provider_name"] = "invalid"
        with self.assertRaises(ValueError):
            m.check_actions(self.plan, self.proposal)

    def test_existing_move_or_import(self):
        for changed in ("previous_address", "deposed", "importing"):
            p = copy.deepcopy(self.proposal)
            row = p["resource_changes"][0]
            if changed == "importing":
                row["change"][changed] = {"id": "synthetic"}
            else:
                row[changed] = "synthetic"
            with self.assertRaises(ValueError):
                m.check_actions(self.plan, p)

    def test_duplicate(self):
        self.proposal["resource_changes"].append(copy.deepcopy(self.proposal["resource_changes"][0]))
        with self.assertRaises(ValueError):
            m.check_actions(self.plan, self.proposal)

    def test_no_new_data_sources(self):
        self.proposal["resource_changes"].append({"mode": "data", "address": "data.aws_s3_bucket.other"})
        with self.assertRaises(ValueError):
            m.check_actions(self.plan, self.proposal)

    def test_deferred_and_errored(self):
        for key, value in (("deferred_changes", [{}]), ("action_invocations", [{}]), ("errored", True)):
            p = copy.deepcopy(self.proposal)
            p[key] = value
            with self.assertRaises(ValueError):
                m.check_actions(self.plan, p)

    def test_budget_metadata_still_not_approval(self):
        report = {"api_reads": 2, "page_complete": True, "budgets_on_page": 2, "monthly_cost_budget_count": 2,
                  "candidate_exact_name_matches": 0, "project_tag_reference_count": 0, "no_visible_filter_count": 2,
                  "existing_budget_scope_verified": False, "project_gross_cost_verified": False,
                  "project_cost_tag_available_verified": False, "aws_mutations": False, "formal_acceptance": False}
        m.budget_evidence(report)
        report["formal_acceptance"] = True
        with self.assertRaises(ValueError):
            m.budget_evidence(report)


if __name__ == "__main__":
    unittest.main()
