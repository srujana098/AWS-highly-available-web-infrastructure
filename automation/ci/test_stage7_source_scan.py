import json
import tempfile
import unittest
from pathlib import Path
import stage7_source_scan as x

class ProjectionTests(unittest.TestCase):
    def test_source_inventory_and_projection(self):
        configs,addrs=x.inventory(x.ROOT)
        self.assertEqual(len(addrs),31)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            x.project(x.ROOT,root)
            for n,(raw,cfg,addresses) in configs.items():
                data=(root/"workload"/n.removesuffix(".json")).read_text()
                for addr in addresses:
                    kind,name=addr.split(".")
                    self.assertIn(f'resource "{kind}" "{name}"',data)
                self.assertEqual((x.ROOT/"workload"/n).read_bytes(),raw)
            self.assertIn("queue {",(root/"workload/project1-cloudtrail-object-audit.tf").read_text())
            self.assertIn("enable_logging = true",(root/"workload/project1-cloudtrail-object-audit.tf").read_text())
            self.assertIn('state = "ENABLED"',(root/"workload/project1-deployment-events.tf").read_text())
            self.assertIn("actions_enabled = true",(root/"workload/project1-monitoring.tf").read_text())
            self.assertEqual((root/"bootstrap/main.tf").read_bytes(),(x.ROOT/"bootstrap/main.tf").read_bytes())
    def test_no_invalid_dependencies_or_unexpected_blocks(self):
        with self.assertRaises(ValueError):
            x.body({"depends_on":["not.approved"]},1,set())
        with self.assertRaises(ValueError):
            x.render({"resource":{},"unexpected":{}},set())
        self.assertEqual(x.hcl("${var.foo}"),"var.foo")
        self.assertEqual(x.hcl("prefix-${var.foo}"),'"prefix-${var.foo}"')
    def test_report_gate_does_not_accept_unchecked_or_unreviewed(self):
        row={"resource":"aws_cloudtrail.stage7_object_audit","check_id":"CKV_AWS_251","file_path":"/workload/project1-cloudtrail-object-audit.tf"}
        raw={"check_type":"terraform","summary":{"checkov_version":"3.4.16","failed":0,"passed":1,"skipped":0,"parsing_errors":0},
             "results":{"failed_checks":[],"passed_checks":[row]}}
        self.assertEqual(x.report(raw,0,x.ROOT),1)
        raw["summary"]["skipped"]=1
        with self.assertRaises(ValueError):
            x.report(raw,0,x.ROOT)
