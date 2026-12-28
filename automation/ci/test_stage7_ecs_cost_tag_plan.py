import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("tag_plan",
    Path(__file__).parents[1] / "verify/stage6-ecs-cost-tag-plan.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
A = "123456789012"
C = f"arn:aws:ecs:us-east-1:{A}:cluster/project1-container-cluster"
S = f"arn:aws:ecs:us-east-1:{A}:service/project1-container-cluster/project1-secure-apache"


def fixture():
    svc = {"name": "project1-secure-apache", "id": S, "cluster": C, "launch_type": "FARGATE",
           "desired_count": 2, "tags_all": {"Project": m.PROJECT},
           "force_new_deployment": False, "enable_ecs_managed_tags": False, "propagate_tags": "NONE"}
    def row(name, values):
        return {"address": name, "mode": "managed",
                "change": {"actions": ["no-op"], "before": copy.deepcopy(values),
                           "after": copy.deepcopy(values), "after_unknown": {}}}
    rows = [row(m.ADDRESS, svc)] + [row("aws_example.r" + str(i), {"id": str(i)}) for i in range(62)]
    old = {"variables": {"expected_account_id": {"value": A}}, "resource_changes": rows}
    new = copy.deepcopy(old)
    ch = new["resource_changes"][0]["change"]
    ch["actions"] = ["update"]
    ch["after"]["propagate_tags"] = "SERVICE"
    return old, new


class Tests(unittest.TestCase):
    def test_exact_source(self):
        m.exact_source(m.ANCHOR, m.ANCHOR + m.ADDITION)
        with self.assertRaises(ValueError):
            m.exact_source(m.ANCHOR, m.ANCHOR + m.ADDITION + b"extra")

    def test_good(self):
        old, new = fixture()
        self.assertTrue(m.verify_plan(new, old, A, C, S))

    def test_unapproved_updates(self):
        for key, value in (("force_new_deployment", True), ("desired_count", 3),
                           ("enable_ecs_managed_tags", True), ("propagate_tags", "TASK_DEFINITION")):
            old, new = fixture()
            new["resource_changes"][0]["change"]["after"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                m.verify_plan(new, old, A, C, S)

    def test_replacement_and_other_change(self):
        old, new = fixture()
        new["resource_changes"][0]["change"]["actions"] = ["delete", "create"]
        with self.assertRaises(ValueError):
            m.verify_plan(new, old, A, C, S)
        old, new = fixture()
        new["resource_changes"][1]["change"]["actions"] = ["update"]
        with self.assertRaises(ValueError):
            m.verify_plan(new, old, A, C, S)

    def test_drift_and_unknown(self):
        old, new = fixture()
        new["resource_drift"] = [{"address": m.ADDRESS}]
        with self.assertRaises(ValueError):
            m.verify_plan(new, old, A, C, S)
        old, new = fixture()
        new["resource_changes"][0]["change"]["after_unknown"] = {"nested": [True]}
        with self.assertRaises(ValueError):
            m.verify_plan(new, old, A, C, S)

    def test_managed_identity_and_inputs(self):
        old, new = fixture()
        ch = new["resource_changes"][1]["change"]
        ch["before"]["id"] = ch["after"]["id"] = "different"
        with self.assertRaises(ValueError):
            m.verify_plan(new, old, A, C, S)
        old, new = fixture()
        new["variables"]["expected_account_id"]["value"] = "000000000000"
        with self.assertRaises(ValueError):
            m.verify_plan(new, old, A, C, S)

    def test_unexpected_output(self):
        old, new = fixture()
        new["output_changes"] = {"unexpected": {"actions": ["update"]}}
        with self.assertRaises(ValueError):
            m.verify_plan(new, old, A, C, S)


if __name__ == "__main__":
    unittest.main()
