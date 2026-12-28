import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("tags", Path(__file__).parents[1] / "verify/stage6-ecs-cost-tags.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
A = "123456789012"
C = f"arn:aws:ecs:us-east-1:{A}:cluster/project1-container-cluster"
S = f"arn:aws:ecs:us-east-1:{A}:service/project1-container-cluster/project1-secure-apache"


class Tests(unittest.TestCase):
    def fixture(self, bad_account=False, wrong_task=False, paginate=False):
        arns = [f"arn:aws:ecs:us-east-1:{A}:task/project1-container-cluster/{n:032x}" for n in (1, 2)]
        tasks = [{"taskArn": a, "clusterArn": C, "group": "service:project1-secure-apache",
                  "launchType": "FARGATE", "lastStatus": "RUNNING", "desiredStatus": "RUNNING",
                  "tags": []} for a in arns]
        if wrong_task:
            tasks[0]["group"] = "service:other"
        rows = [{"Account": "000000000000" if bad_account else A},
                {"services": [{"serviceArn": S, "clusterArn": C, "status": "ACTIVE",
                  "launchType": "FARGATE", "runningCount": 2, "desiredCount": 2, "pendingCount": 0,
                  "deployments": [{}], "propagateTags": "NONE", "enableECSManagedTags": False,
                  "tags": [{"key": "Project", "value": m.PROJECT}]}], "failures": []},
                {"taskArns": arns, **({"nextToken": "stub"} if paginate else {})},
                {"tasks": tasks, "failures": []}]
        seen = []
        def read(*args):
            seen.append(args)
            return rows.pop(0)
        return read, seen

    def test_exact_current_tags(self):
        read, seen = self.fixture()
        result = m.review(read, A, C, S)
        self.assertEqual(result["service_project_tag"], "MATCH")
        self.assertEqual(result["task_project_tag_counts"]["MISSING"], 2)
        self.assertEqual(len(seen), 4)
        self.assertFalse(result["actual_historical_cost_verified"])
        self.assertFalse(result["aws_mutations"])

    def test_tag_states(self):
        self.assertEqual(m.tag_status({}), "NOT_RETURNED")
        self.assertEqual(m.tag_status({"tags": []}), "MISSING")
        self.assertEqual(m.tag_status({"tags": [{"key":"Project","value":"other"}]}), "OTHER_VALUE")
        self.assertEqual(m.tag_status({"tags": [{"key":"Project","value":m.PROJECT}]}), "MATCH")

    def test_wrong_account_stops(self):
        r, seen = self.fixture(bad_account=True)
        with self.assertRaises(ValueError):
            m.review(r, A, C, S)
        self.assertEqual(len(seen), 1)

    def test_wrong_task(self):
        r, _ = self.fixture(wrong_task=True)
        with self.assertRaises(ValueError):
            m.review(r, A, C, S)

    def test_pagination(self):
        r, seen = self.fixture(paginate=True)
        with self.assertRaises(ValueError):
            m.review(r, A, C, S)
        self.assertEqual(len(seen), 3)

if __name__ == "__main__":
    unittest.main()
