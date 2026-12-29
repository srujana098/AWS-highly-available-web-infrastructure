import copy
import importlib.util
import json
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("s3fix",Path(__file__).resolve().parents[1]/"verify/stage6-s3-finding-remediation-draft.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
A="123456789012"
STATE="project1-state-example"
LOG="project1-web-logs-example"

def fixture():
    state,log="arn:aws:s3:::"+STATE,"arn:aws:s3:::"+LOG
    def deny(arn,exception):
        cond={"aws:SecureTransport":"false"}
        if exception:cond["aws:PrincipalIsAWSService"]="false"
        return {"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":[arn,arn+"/*"],"Condition":{"Bool":cond}}
    sp={"Version":"2012-10-17","Statement":[deny(state,False)]}
    lp={"Version":"2012-10-17","Statement":[deny(log,True),{"Effect":"Allow","Principal":{"Service":"logdelivery.elasticloadbalancing.amazonaws.com"},
                      "Action":"s3:PutObject","Resource":log+"/web/AWSLogs/"+A+"/*"}]}
    s={"account":A,"bootstrap":{"aws_s3_bucket":{"bucket":STATE},"aws_s3_bucket_policy":{"policy":json.dumps(sp)}},
       "values":{"aws_s3_bucket.access_logs":{"bucket":LOG},"aws_s3_bucket_policy.access_logs":{"policy":json.dumps(lp)},
                 "aws_lb.app":{"access_logs":[{"enabled":True,"bucket":LOG,"prefix":"web"}]}}}
    bs=[dict(name=b,arn=arn,policy=pol,encryption="AES256",logging=False,versioning=True,versioning_retrieved=True,
          public_access_block={v:True for v in m.projection.BLOCK_FIELDS.values()}) for b,arn,pol in [(STATE,state,sp),(LOG,log,lp)]]
    r={"actual":{"s3_bucket_kms_encryption":{state:"FAIL",log:"FAIL"},
                 "s3_bucket_secure_transport_policy":{state:"PASS",log:"FAIL"},
                 "s3_bucket_server_access_logging_enabled":{state:"FAIL",log:"FAIL"}}}
    return s,{"s3":bs},r

class TestS3Draft(unittest.TestCase):
    def test_classifies_exact_five(self):
        s,p,r=fixture();d=m.classify(s,p,r)
        self.assertEqual(d["state"],STATE)
        self.assertEqual(sum(v=="REMEDIATION_CANDIDATE" for v in d["decisions"].values()),3)
        self.assertEqual(sum("EXCEPTION_PROPOSED" in v for v in d["decisions"].values()),2)
    def test_unexpected_failure_rejected(self):
        s,p,r=fixture();r["actual"]["s3_bucket_public_access"]={"arn:aws:s3:::"+LOG:"FAIL"}
        with self.assertRaises(ValueError):m.classify(s,p,r)
    def test_actual_policy_change_rejected(self):
        s,p,r=fixture();p["s3"][1]["policy"]["Statement"][0]["Condition"]["Bool"].pop("aws:PrincipalIsAWSService")
        with self.assertRaises(ValueError):m.classify(s,p,r)
    def test_missing_tls_deny_not_exception(self):
        s,p,r=fixture();changed=p["s3"][1]["policy"];changed["Statement"].pop(0)
        s["values"]["aws_s3_bucket_policy.access_logs"]["policy"]=json.dumps(changed)
        with self.assertRaises(ValueError):m.classify(s,p,r)
    def test_unrelated_alb_destination_rejected(self):
        s,p,r=fixture();s["values"]["aws_lb.app"]["access_logs"][0]["bucket"]="other"
        with self.assertRaises(ValueError):m.classify(s,p,r)
    def test_candidate(self):
        s,p,r=fixture();d=m.classify(s,p,r);c=m.configuration(d);m.check_shape(c,d)
        res=c["resource"]
        self.assertEqual(sum(map(len,res.values())),10)
        self.assertEqual(res["aws_s3_bucket_server_side_encryption_configuration"]["project1_s3_audit"]["rule"]["apply_server_side_encryption_by_default"]["sse_algorithm"],"AES256")
        self.assertEqual(res["aws_s3_bucket_server_side_encryption_configuration"]["state_candidate"]["bucket"],STATE)
        self.assertEqual({v["bucket"] for v in res["aws_s3_bucket_logging"].values()},{STATE,LOG})
        pol=json.loads(res["aws_s3_bucket_policy"]["project1_s3_audit"]["policy"])
        allow=[x for x in pol["Statement"] if x["Effect"]=="Allow"]
        self.assertEqual({x["Condition"]["ArnEquals"]["aws:SourceArn"] for x in allow},{"arn:aws:s3:::"+STATE,"arn:aws:s3:::"+LOG})
        self.assertTrue(all(x["Condition"]["StringEquals"]["aws:SourceAccount"]==A for x in allow))
        self.assertNotIn("backend",c["terraform"])
        self.assertTrue(all("default" not in v for v in c["variable"].values()))
    def test_no_self_log(self):
        s,p,r=fixture();d=m.classify(s,p,r);c=m.configuration(d)
        c["resource"]["aws_s3_bucket_logging"]["state_candidate"]["bucket"]=m.ref(m.SINK+".id")
        with self.assertRaises(ValueError):m.check_shape(c,d)
    def test_no_alb_encryption_mutation(self):
        s,p,r=fixture();d=m.classify(s,p,r);c=m.configuration(d)
        c["resource"]["aws_s3_bucket_server_side_encryption_configuration"]["state_candidate"]["bucket"]=LOG
        with self.assertRaises(ValueError):m.check_shape(c,d)

if __name__=="__main__":unittest.main()
