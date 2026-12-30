import copy
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("retest",Path(__file__).resolve().parents[1]/"verify/stage6-s3-targeted-retest.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
S={"state":"project1-state","logs":"project1-alb","account":"123456789012"}
K="arn:aws:kms:us-east-1:123456789012:key/dummy"
SINK="project1-s3-audit"

def fixture():
    original={"s3":[{"name":name,"arn":"arn:aws:s3:::"+name,"encryption":"AES256","logging":False,"policy":{}}
                    for name in (S["state"],S["logs"])]}
    enc={"ServerSideEncryptionConfiguration":{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms","KMSMasterKeyID":K}}]}}
    val=lambda prefix:{"LoggingEnabled":{"TargetBucket":SINK,"TargetPrefix":prefix}}
    return original,{("boot","state-encryption"):enc,("work","state-default-encryption"):copy.deepcopy(enc),
                     ("boot","state-logging"):val("state/"),("work","alb-logging-after"):val("alb-logs/")}

class TargetedRetest(unittest.TestCase):
    def test_exact_replay_no_mutation(self):
        p,a=fixture();prior=copy.deepcopy(p)
        with patch.object(m.r,"archived",side_effect=lambda f,k:a[(f,k)]):
            out=m.replay_fields(p,S,K,SINK,"boot","work")
        self.assertEqual(p,prior);self.assertEqual([x["encryption"] for x in out],["aws:kms","AES256"])
        self.assertTrue(all(x["logging"] for x in out))
    def test_unexpected_key_rejected(self):
        p,a=fixture()
        a[("work","state-default-encryption")]["ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]["KMSMasterKeyID"]="other"
        with patch.object(m.r,"archived",side_effect=lambda f,k:a[(f,k)]),self.assertRaises(ValueError):
            m.replay_fields(p,S,K,SINK,"boot","work")
    def test_unexpected_destination_rejected(self):
        p,a=fixture();a[("work","alb-logging-after")]["LoggingEnabled"]["TargetBucket"]="other"
        with patch.object(m.r,"archived",side_effect=lambda f,k:a[(f,k)]),self.assertRaises(ValueError):
            m.replay_fields(p,S,K,SINK,"boot","work")
    def test_wrong_bucket_rejected(self):
        p,a=fixture();p["s3"][1]["name"]="unrelated"
        with patch.object(m.r,"archived",side_effect=lambda f,k:a[(f,k)]),self.assertRaises(ValueError):
            m.replay_fields(p,S,K,SINK,"boot","work")
    def test_preserve_two_failures(self):
        r=dict(actual=m.expected(S),negative_counts={k:2 for k in m.IDS},source_files_matched=5)
        self.assertTrue(m.result_guard(r,S))
        self.assertEqual(sum(v=="FAIL" for rows in r["actual"].values() for v in rows.values()),2)
        r["actual"][m.IDS[0]]["arn:aws:s3:::"+S["logs"]]="PASS"
        self.assertFalse(m.result_guard(r,S))
    def test_wrong_scope_rejected(self):
        r=dict(actual=m.expected(S),negative_counts={k:2 for k in m.IDS},source_files_matched=5)
        r["actual"][m.IDS[1]]["arn:aws:s3:::other"]="PASS"
        with self.assertRaises(ValueError):m.result_guard(r,S)
    def test_runner_compiles(self):
        compile(m.RUNNER,"<runner>","exec")
if __name__=="__main__":unittest.main()
