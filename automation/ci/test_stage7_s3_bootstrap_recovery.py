import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("recovery",Path(__file__).resolve().parents[1]/"verify/stage6-s3-bootstrap-recover.py")
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

class TestRecovery(unittest.TestCase):
    def test_empty_logging_only(self):
        self.assertEqual(r.b.decode_aws_json(b"", "s3api","get-bucket-logging"),{})
        self.assertEqual(r.b.decode_aws_json(b"{}", "s3api","get-bucket-logging"),{})
        with self.assertRaises(ValueError):
            r.b.decode_aws_json(b"", "s3api","head-object")
        with self.assertRaises(ValueError):
            r.b.decode_aws_json(b"not json", "s3api","get-bucket-logging")
        with self.assertRaises(ValueError):
            r.b.decode_aws_json(b"[]", "s3api","get-bucket-logging")
    def test_state_head(self):
        h={"VersionId":"example","ETag":"example","ContentLength":21,"ServerSideEncryption":"AES256"}
        r.compare_head(h,dict(h))
        with self.assertRaises(ValueError):
            r.compare_head(h,{**h,"VersionId":"other"})
    def make(self,folder,**updates):
        j={"apply_attempted":True,"apply_succeeded":True,"live_verified":False,"actual_state_object_migrated":False,
           "formal_acceptance":False,"retention_days":30,**updates}
        (folder/"results.json").write_text(json.dumps(j))
        (folder/"bootstrap-after.tfstate").write_text("{}")
        (folder/"apply.stdout").write_text("Apply complete! Resources: 8 added, 1 changed, 0 destroyed.\n")
        (folder/"sink-logging.stdout").write_bytes(b"")
        (folder/"sink-logging.stderr").write_bytes(b"")
        self.manifest(folder)
    def manifest(self,folder):
        (folder/"checksums.txt").write_text("".join(r.m.sha(f.read_bytes())+"  "+f.name+"\n" for f in sorted(folder.iterdir()) if f.name!="checksums.txt"))
    def test_expected_archive(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.make(p);r.completed_apply(p)
    def test_reject_uncertain_apply(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.make(p,apply_succeeded=False)
            with self.assertRaises(ValueError):r.completed_apply(p)
    def test_reject_nonempty(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.make(p);(p/"sink-logging.stdout").write_text("bad");self.manifest(p)
            with self.assertRaises(ValueError):r.completed_apply(p)
    def test_reject_failed_command(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.make(p);(p/"sink-logging.stderr").write_text("error");self.manifest(p)
            with self.assertRaises(ValueError):r.completed_apply(p)
    def test_reject_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);self.make(p);(p/"apply.stdout").write_text("changed")
            with self.assertRaises(ValueError):r.completed_apply(p)

if __name__=="__main__":unittest.main()
