import copy
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("batch",Path(__file__).parents[1]/"verify/stage6-prowler-security-projection.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
A="123456789012"
KEY=f"arn:aws:kms:us-east-1:{A}:key/11111111-1111-1111-1111-111111111111"
LB=f"arn:aws:elasticloadbalancing:us-east-1:{A}:loadbalancer/app/project1-container-web/123456"
WAF=f"arn:aws:wafv2:us-east-1:{A}:regional/webacl/project1-waf/11111111-1111-1111-1111-111111111111"
NAMES=["/ecs/project1-secure-apache","/vpc/project1-rejected","aws-waf-logs-project1"]
SCOPE=(A,KEY,LB,WAF,NAMES)


def fixture():
    return [
        {"Account":A},
        {"KeyMetadata":{"Arn":KEY,"KeyId":KEY.rsplit("/",1)[1],"KeyManager":"CUSTOMER","KeySpec":"SYMMETRIC_DEFAULT",
            "KeyUsage":"ENCRYPT_DECRYPT","KeyState":"Enabled","MultiRegion":False,"Origin":"AWS_KMS"}},
        {"KeyRotationEnabled":True},
        {"Policy":'{"Version":"2012-10-17","Statement":[]}'},
        {"logGroups":[{"logGroupName":n,"arn":f"arn:aws:logs:us-east-1:{A}:log-group:{n}:*",
                      "retentionInDays":365,"kmsKeyId":KEY} for n in NAMES]},
        {"LoadBalancers":[{"LoadBalancerArn":LB,"LoadBalancerName":"project1-container-web","Type":"application",
          "Scheme":"internet-facing","AvailabilityZones":[{"ZoneName":"us-east-1a","SubnetId":"subnet-a"},
                                                          {"ZoneName":"us-east-1b","SubnetId":"subnet-b"}]}]},
        {"Listeners":[{"ListenerArn":"listener-http","LoadBalancerArn":LB,"Port":80,"Protocol":"HTTP"},
                      {"ListenerArn":"listener-https","LoadBalancerArn":LB,"Port":443,"Protocol":"HTTPS",
                       "SslPolicy":"ELBSecurityPolicy-TLS13-1-2-2021-06"}]},
        {"Attributes":[{"Key":k,"Value":v} for k,v in (("access_logs.s3.enabled","true"),
          ("deletion_protection.enabled","true"),("routing.http.drop_invalid_header_fields.enabled","true"),
          ("routing.http.desync_mitigation_mode","defensive"))]},
        {"WebACL":{"ARN":WAF,"Id":WAF.rsplit("/",1)[1],"Name":"project1-waf","Rules":[
          {"Name":"managed","VisibilityConfig":{"CloudWatchMetricsEnabled":True},"Statement":{}}]}},
        {"LoggingConfiguration":{"ResourceArn":WAF,"LogDestinationConfigs":["log"]}},
    ]


def run_fixture(rows):
    calls=[]
    def read(*args):
        calls.append(args)
        return rows.pop(0)
    return m.read_projection(read,SCOPE),calls


class Batch(unittest.TestCase):
    def test_exact_scoped_ten_requests_and_result_count(self):
        p,calls=run_fixture(fixture())
        self.assertEqual(len(calls),10)
        self.assertEqual(calls[4],("logs","describe-log-groups","--log-group-identifiers",*NAMES))
        self.assertEqual(calls[-1],("wafv2","get-logging-configuration","--resource-arn",WAF))
        self.assertEqual(sum(len(p[s]) for s,_ in m.CHECKS.values()),18)
        self.assertEqual(p["wafv2"][0]["albs"],[LB])
        self.assertEqual(len(p["elbv2"][0]["availability_zones"]),2)

    def test_out_of_scope_log_group_and_association_block(self):
        for index,field,invalid in [(4,"logGroups",[{"logGroupName":"project2"}]),
                                     (8,"WebACL",{"ARN":"other"})]:
            rows=fixture()
            rows[index][field]=invalid
            with self.assertRaises(ValueError):
                run_fixture(rows)

    def test_preserve_disabled_log_retention_and_key_rotation(self):
        rows=fixture()
        rows[2]["KeyRotationEnabled"]=False
        rows[4]["logGroups"][0]["retentionInDays"]=1
        rows[4]["logGroups"][0].pop("kmsKeyId")
        p,_=run_fixture(rows)
        self.assertFalse(p["kms"][0]["rotation_enabled"])
        self.assertEqual(p["cloudwatch"][0]["retention_days"],1)
        self.assertIsNone(p["cloudwatch"][0]["kms_id"])

    def test_wrong_account_stops_before_any_other_read(self):
        rows=fixture()
        rows[0]["Account"]="000000000000"
        with self.assertRaises(ValueError):
            run_fixture(rows)
        self.assertEqual(len(rows),9)

    def test_result_guard_rejects_missing_unexpected_and_muted_alternatives(self):
        p,_=run_fixture(fixture())
        r={"actual":{k:{x["arn"]:"PASS" for x in p[s]} for k,(s,_) in m.CHECKS.items()},
           "negative_counts":{k:len(p[s]) for k,(s,_) in m.CHECKS.items()},"source_files_matched":20}
        self.assertEqual(m.result_guard(r,p),r)
        for mutation in (lambda x:x["actual"].pop("kms_cmk_rotation_enabled"),
                         lambda x:x["actual"]["kms_cmk_rotation_enabled"].update({KEY:"MANUAL"}),
                         lambda x:x["negative_counts"].update({"kms_cmk_rotation_enabled":0})):
            broken=copy.deepcopy(r)
            mutation(broken)
            with self.assertRaises(ValueError):
                m.result_guard(broken,p)

    def test_runner_syntax(self):
        compile(m.RUNNER,"runner","exec")


if __name__=="__main__":
    unittest.main()
