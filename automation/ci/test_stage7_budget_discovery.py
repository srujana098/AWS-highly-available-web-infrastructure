import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "budget", Path(__file__).resolve().parents[1] / "verify/stage7-budget-discovery.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
ACCOUNT = "123456789012"


def row(name="example", filters=None, expression=None):
    return {"BudgetName": name, "BudgetType": "COST", "TimeUnit": "MONTHLY",
            "CostFilters": filters, "FilterExpression": expression}


class BudgetDiscoveryTests(unittest.TestCase):
    def test_exact_legacy_and_candidate_name(self):
        result = m.classify({"Budgets": [row(m.NAME, {"TagKeyValue": [m.LEGACY_TAG]})], "NextToken": None})
        self.assertEqual(result["candidate_exact_name_matches"], 1)
        self.assertEqual(result["project_tag_reference_count"], 1)
        self.assertFalse(result["existing_budget_scope_verified"])
        self.assertFalse(result["project_gross_cost_verified"])

    def test_expression_reference_not_proof(self):
        expr = {"Not": {"Tags": {"Key": "Project", "Values": [m.PROJECT]}}}
        result = m.classify({"Budgets": [row(expression=expr)]})
        self.assertEqual(result["project_tag_reference_count"], 1)
        self.assertFalse(result["existing_budget_scope_verified"])

    def test_wrong_tag_case_and_value(self):
        result = m.classify({"Budgets": [
            row("a", {"TagKeyValue": ["user:project$" + m.PROJECT]}),
            row("b", expression={"Tags": {"Key": "Project", "Values": [m.PROJECT + "-other"]}})]})
        self.assertEqual(result["project_tag_reference_count"], 0)

    def test_empty_budget_and_pagination(self):
        result = m.classify({"Budgets": [], "NextToken": None})
        self.assertTrue(result["page_complete"])
        self.assertFalse(result["project_cost_tag_available_verified"])
        result = m.classify({"Budgets": [row()], "NextToken": "private-next"})
        self.assertFalse(result["page_complete"])
        self.assertNotIn("NextToken", result)
        self.assertEqual(result["no_visible_filter_count"], 1)

    def test_invalid_response(self):
        for data in ({}, {"Budgets": None}, {"Budgets": [row(), row()]}, {"Budgets": [row(filters="bad")]}):
            with self.assertRaises(ValueError):
                m.classify(data)

    def test_identity_stops_other_reads(self):
        calls = []
        def read(command):
            calls.append(command)
            return "000000000000"
        with self.assertRaises(ValueError):
            m.review(read, ACCOUNT)
        self.assertEqual(calls, [m.commands(ACCOUNT)[0]])

    def test_review_two_reads_only(self):
        calls = []
        def read(command):
            calls.append(command)
            return ACCOUNT if len(calls) == 1 else {"Budgets": [row()]}
        result = m.review(read, ACCOUNT)
        self.assertEqual(calls, list(m.commands(ACCOUNT)))
        self.assertFalse(result["aws_mutations"])
        self.assertEqual(result["monthly_cost_budget_count"], 1)

    def test_no_mutation_or_extra_calls(self):
        reader = m.Reader(ACCOUNT)
        with patch.object(m.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                reader(("budgets", "create-budget"))
            run.assert_not_called()
            run.return_value.returncode = 0
            run.return_value.stdout = b"{}"
            for command in reader.allowed:
                reader(command)
            with self.assertRaises(ValueError):
                reader(reader.allowed[1])
            self.assertEqual(run.call_count, 2)
            for call in run.call_args_list:
                self.assertEqual(call.kwargs["env"]["AWS_MAX_ATTEMPTS"], "1")
                self.assertIn("--no-paginate", call.args[0])


if __name__ == "__main__":
    unittest.main()
