import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


script = Path(__file__).resolve().parents[1] / "verify/stage7-archive-preflight.py"
spec = importlib.util.spec_from_file_location("stage7", script)
stage7 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage7)


def fixture():
    account = "123456789012"
    arn = f"arn:aws:ecs:us-east-1:{account}:cluster/project1-container-cluster"
    def entry(address, value):
        return {"mode": "managed", "address": address, "type": address.split(".")[0],
                "change": {"actions": ["no-op"], "after": value}}
    records = [entry("aws_ecs_cluster.app", {"name": "project1-container-cluster", "arn": arn,
                "setting": [{"name": "containerInsights", "value": "enabled"}]}),
               entry("aws_ecs_service.app", {"name": "project1-secure-apache", "cluster": arn}),
               entry("aws_cloudwatch_log_group.app", {"name": "/ecs/project1-test"}),
               entry("aws_appautoscaling_policy.app", {})]
    records += [entry(f"aws_example.item_{i}", {}) for i in range(59)]
    plan = {"variables": {"expected_account_id": {"value": account}},
            "resource_changes": records, "resource_drift": []}
    result = {"archived_iam_waf": True, "live_iam_waf": True, "live_service_https_scaling": True,
              "new_mutations": False, "formal_acceptance": False, "gross_project_cost_verified": False,
              "managed_noop_count": 63, "reviewed_drift_count": 0,
              "prowler_findings": {name: "PASS" for name in (
                  "ecr_repositories_lifecycle_policy_enabled", "ecr_repositories_not_publicly_accessible",
                  "ecr_repositories_scan_images_on_push_enabled", "ecr_repositories_tag_immutability")}}
    return plan, result


class Stage7ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.folder = self.root / "stage6-final-audit-example"
        self.folder.mkdir()
        self.plan, self.result = fixture()
        for name, data in (("final-plan.json", self.plan), ("results.json", self.result)):
            (self.folder / name).write_text(json.dumps(data))
        self.manifest = self.folder / "checksums.txt"
        self.manifest.write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n"
                                         for p in sorted(self.folder.iterdir())))

    def test_valid_archive_and_inventory(self):
        plan, result, n = stage7.read_archive(self.folder, self.root)
        self.assertEqual(n, 2)
        counts = stage7.inspect(plan, result)
        self.assertEqual(counts["CloudWatch log groups"], 1)
        self.assertEqual(counts["AWS Budgets"], 0)
        self.assertEqual(counts["Autoscaling targets/policies"], 1)

    def test_checksum_tamper(self):
        (self.folder / "results.json").write_text("{}")
        with self.assertRaises(ValueError):
            stage7.read_archive(self.folder, self.root)

    def test_extra_file(self):
        (self.folder / "unexpected.txt").touch()
        with self.assertRaises(ValueError):
            stage7.read_archive(self.folder, self.root)

    def test_path_traversal_entry(self):
        with self.manifest.open("a") as handle:
            handle.write("a" * 64 + "  ../outside\n")
        with self.assertRaises(ValueError):
            stage7.read_archive(self.folder, self.root)

    def test_symlink(self):
        (self.folder / "link").symlink_to(self.folder / "results.json")
        with self.assertRaises(ValueError):
            stage7.read_archive(self.folder, self.root)

    def test_wrong_root(self):
        other = self.root / "other"
        other.mkdir()
        with self.assertRaises(ValueError):
            stage7.read_archive(self.folder, other)

    def test_pending_acceptance_required(self):
        result = copy.deepcopy(self.result)
        result["formal_acceptance"] = True
        with self.assertRaises(ValueError):
            stage7.inspect(self.plan, result)

    def test_proposed_change(self):
        self.plan["resource_changes"][0]["change"]["actions"] = ["update"]
        with self.assertRaises(ValueError):
            stage7.inspect(self.plan, self.result)

    def test_drift_not_zero(self):
        self.plan["resource_drift"] = [{"address": "aws_ecs_cluster.app"}]
        with self.assertRaises(ValueError):
            stage7.inspect(self.plan, self.result)

    def test_duplicate_resources(self):
        self.plan["resource_changes"][-1] = copy.deepcopy(self.plan["resource_changes"][0])
        with self.assertRaises(ValueError):
            stage7.inspect(self.plan, self.result)

    def test_wrong_project_identity(self):
        self.plan["resource_changes"][1]["change"]["after"]["name"] = "unrelated-service"
        with self.assertRaises(ValueError):
            stage7.inspect(self.plan, self.result)

    def test_container_insights_disabled(self):
        self.plan["resource_changes"][0]["change"]["after"]["setting"][0]["value"] = "disabled"
        with self.assertRaises(ValueError):
            stage7.inspect(self.plan, self.result)

    def test_scoped_finding_missing(self):
        self.result["prowler_findings"].pop("ecr_repositories_tag_immutability")
        with self.assertRaises(ValueError):
            stage7.inspect(self.plan, self.result)


if __name__ == "__main__":
    unittest.main()
