from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("closeout",Path(__file__).resolve().parents[1]/"verify/stage7-closeout-evidence.py")
x=importlib.util.module_from_spec(spec);spec.loader.exec_module(x)

def fixture():
    j={"source_commit":x.REGRESSION_COMMIT,"scope":x.r.SCOPE,"owner_approved":True,
       "regression_verified":True,"state_unchanged_verified":True,"aws_mutations":False,"formal_acceptance":False,
       "aws_reads":12,"website_requests":2,"archived_managed_noops":90,
       "delivery_proof":{"files":3,"events":9,"both_buckets":True},
       "approved_at_utc":"2027-01-01T19:00:00+00:00","observed_at_utc":"2027-01-01T19:01:00+00:00",
       "archives":{k:"a"*64 for k in x.CHAIN},
       "checks":{"workload":{"running":2,"healthy":2,"availability_zones":2,"approved_image":True},
                 "scaling":True,"waf_association":True,"reject_flow_log":True,
                 "alarms":{k:"OK" for k in ("project1-healthy-targets-low","project1-memory-high","project1-target-5xx")},
                 "http_redirect":{"status":301,"redirect_verified":True},
                 "https_content":{"status":200,"body_sha256":"b"*64,"body_bytes":1000,"content_verified":True}}}
    delivery={"observed_at_utc":"2027-01-01T18:50:00+00:00"}
    return j,delivery,datetime(2027,1,1,19,7,tzinfo=timezone.utc)

class CloseoutTests(unittest.TestCase):
    def test_exact_completed_summary(self):
        self.assertEqual(len(x.CHAIN),27)
        x.check_regression(*fixture())

    def test_negative_cases(self):
        j,d,now=fixture()
        for edit in (lambda a:a.update(aws_reads=11),
                     lambda a:a.update(formal_acceptance=True),
                     lambda a:a.update(regression_verified=False),
                     lambda a:a["archives"].pop(x.DELIVERY),
                     lambda a:a["checks"]["workload"].update(healthy=1),
                     lambda a:a["checks"]["alarms"].update({"project1-memory-high":"ALARM"}),
                     lambda a:a["checks"]["https_content"].update(content_verified=False),
                     lambda a:a.update(observed_at_utc="2027-01-01T19:45:01+00:00")):
            b=deepcopy(j);edit(b)
            with self.assertRaises(ValueError):x.check_regression(b,d,now)
