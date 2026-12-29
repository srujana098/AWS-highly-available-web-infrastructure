import copy
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("remediation",Path(__file__).resolve().parents[1]/"verify/stage6-s3-bootstrap-remediation.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
A="123456789012";B="project1-test-state";L="project1-test-alb-logs";S=m.sink_name(B)
K="arn:aws:kms:us-east-1:"+A+":key/12345678-1234-1234-1234-123456789abc"

def enc(b,k=None):
    return {"bucket":b,"rule":[{"bucket_key_enabled":bool(k),"apply_server_side_encryption_by_default":
        [{"sse_algorithm":"aws:kms" if k else "AES256","kms_master_key_id":k}]}]}

def fixture():
    def at(**v):return {"bucket":S,**v}
    return {m.ENC:enc(B,K),"aws_s3_bucket."+m.SINK:at(force_destroy=False,tags_all={"Project":m.m.PROJECT,"ManagedBy":"Terraform"}),
        "aws_s3_bucket_public_access_block."+m.SINK:at(block_public_acls=True,ignore_public_acls=True,block_public_policy=True,restrict_public_buckets=True),
        "aws_s3_bucket_ownership_controls."+m.SINK:at(rule=[{"object_ownership":"BucketOwnerEnforced"}]),
        "aws_s3_bucket_versioning."+m.SINK:at(versioning_configuration=[{"status":"Enabled"}]),
        "aws_s3_bucket_server_side_encryption_configuration."+m.SINK:enc(S),
        "aws_s3_bucket_policy."+m.SINK:at(policy=m.sink_policy(A,B,L,S)),
        "aws_s3_bucket_lifecycle_configuration."+m.SINK:at(rule=[{"id":"expire-audit-logs","status":"Enabled",
             "expiration":[{"days":30}],"noncurrent_version_expiration":[{"noncurrent_days":30}],
             "abort_incomplete_multipart_upload":[{"days_after_initiation":7}]}]),
        "aws_s3_bucket_logging.state":{"bucket":B,"target_bucket":S,"target_prefix":"state/"}}
class TestRemediation(unittest.TestCase):
    def test_exact_controls(self):
        m.expected_controls(fixture(),A,B,L,S,K)
    def test_wrong_key(self):
        d=fixture();d[m.ENC]=enc(B,K+"x")
        with self.assertRaises(ValueError):m.expected_controls(d,A,B,L,S,K)
    def test_wrong_bucket(self):
        d=fixture();d["aws_s3_bucket_logging.state"]["target_bucket"]=B
        with self.assertRaises(ValueError):m.expected_controls(d,A,B,L,S,K)
    def test_wrong_source(self):
        d=fixture();d["aws_s3_bucket_policy."+m.SINK]["policy"]["Statement"][0]["Condition"]["ArnEquals"]["aws:SourceArn"]="arn:aws:s3:::other"
        with self.assertRaises(ValueError):m.expected_controls(d,A,B,L,S,K)
    def test_wrong_expiry(self):
        d=fixture();d["aws_s3_bucket_lifecycle_configuration."+m.SINK]["rule"][0]["expiration"][0]["days"]=1
        with self.assertRaises(ValueError):m.expected_controls(d,A,B,L,S,K)
    def test_distinct_sink_names(self):
        self.assertNotEqual(m.sink_name(B),m.sink_name(L))
    def test_existing_aes256_without_bucket_key_flag(self):
        d=enc(B);d["rule"][0]["bucket_key_enabled"]=None
        m.check_encryption(d,B)
    def test_wrong_public_block(self):
        d=fixture();d["aws_s3_bucket_public_access_block."+m.SINK]["block_public_policy"]=False
        with self.assertRaises(ValueError):m.expected_controls(d,A,B,L,S,K)
if __name__=="__main__":unittest.main()
