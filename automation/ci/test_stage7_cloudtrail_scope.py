import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from test_stage7_cloudtrail_discovery import m as discovery, ACCOUNT

spec = importlib.util.spec_from_file_location(
    "scope", Path(__file__).resolve().parents[1] / "verify/stage7-cloudtrail-scope.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
BUCKET = "example-project-state-bucket"
ARN = "arn:aws:s3:::" + BUCKET
LOGS = "arn:aws:s3:::project1-web-logs-test"


def bootstrap():
    resources = []
    for kind in sorted(m.BOOTSTRAP_TYPES):
        attrs = {"bucket": BUCKET}
        if kind == "aws_s3_bucket":
            attrs.update(arn=ARN, force_destroy=False,
                         tags_all={"Project": m.PROJECT, "ManagedBy": "Terraform"})
        resources.append({"mode": "managed", "type": kind, "instances": [{"attributes": attrs}]})
    return {"version": 4, "resources": resources}


def backend():
    return {"backend": {"type": "s3", "config": {"bucket": BUCKET, "region": m.REGION,
            "key": "project1/workload/terraform.tfstate", "encrypt": True, "use_lockfile": True}}}


class ScopeTests(unittest.TestCase):
    def test_exact_bootstrap_and_metadata(self):
        self.assertEqual(m.state_identity(bootstrap()), (BUCKET, ARN))
        m.backend_identity(backend(), BUCKET)

    def test_changed_bucket_reference(self):
        state = bootstrap()
        for row in state["resources"]:
            if row["type"] == "aws_s3_bucket_policy":
                row["instances"][0]["attributes"]["bucket"] = "another-bucket"
        with self.assertRaises(ValueError):
            m.state_identity(state)

    def test_extra_resource(self):
        state = bootstrap()
        state["resources"].append(state["resources"][0])
        with self.assertRaises(ValueError):
            m.state_identity(state)

    def test_wrong_tag(self):
        state = bootstrap()
        for row in state["resources"]:
            if row["type"] == "aws_s3_bucket":
                row["instances"][0]["attributes"]["tags_all"]["Project"] = "other"
        with self.assertRaises(ValueError):
            m.state_identity(state)

    def test_wrong_backend(self):
        for field, value in (("bucket", "wrong"), ("region", "ap-south-1"),
                             ("key", "wrong"), ("encrypt", False), ("use_lockfile", False)):
            data = backend()
            data["backend"]["config"][field] = value
            with self.assertRaises(ValueError):
                m.backend_identity(data, BUCKET)

    def test_exact_dual_selector(self):
        candidate = m.selector(ARN, LOGS)
        self.assertEqual(candidate["FieldSelectors"][2]["StartsWith"], [ARN + "/", LOGS + "/"])
        self.assertEqual(m.fixtures(candidate, ARN, LOGS), (2, 7))
        with self.assertRaises(ValueError):
            m.selector(ARN, ARN)

    def test_archived_trail_zero_not_coverage(self):
        report = discovery.review(lambda command: ACCOUNT if command == discovery.COMMANDS[0] else [], ACCOUNT)
        report["api_reads"] = 2
        m.discovery_evidence(report)
        report["regional_associated_trail_count"] = 1
        with self.assertRaises(ValueError):
            m.discovery_evidence(report)

    def test_checksum_format_and_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            file = folder / "bootstrap-before.tfstate"
            raw = json.dumps(bootstrap()).encode()
            file.write_bytes(raw)
            checksum = hashlib.sha256(raw).hexdigest()
            manifest = folder / "state-checksums.txt"
            manifest.write_text(f"{checksum}  {file}\n")
            self.assertEqual(m.digest_entry(folder, file.name, manifest.name), bootstrap())
            file.write_bytes(b"{}")
            with self.assertRaises(ValueError):
                m.digest_entry(folder, file.name, manifest.name)
            file.write_bytes(raw)
            manifest.write_text(f"{checksum}  {file.name}\n" * 2)
            with self.assertRaises(ValueError):
                m.digest_entry(folder, file.name, manifest.name)


if __name__ == "__main__":
    unittest.main()
