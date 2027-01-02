import copy
import importlib.util
from datetime import datetime,timezone
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location("recovery",Path(__file__).resolve().parents[1]/"verify/stage7-remediation-discovery-recovery.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class TestRecovery(unittest.TestCase):
    def test_error_classification_no_private_values(self):
        cases={b"AccessDeniedException: secret account": "PERMISSION_DENIED",
               b"ExpiredToken: secret account":"CREDENTIAL_ERROR",
               b"Unknown options: secret account":"CLI_ARGUMENT_ERROR",
               b"Could not connect to endpoint URL: secret":"NETWORK_OR_ENDPOINT_ERROR",
               b"ThrottlingException: secret":"AWS_TRANSIENT_ERROR",
               b"DataUnavailableException: secret":"COST_DATA_UNAVAILABLE",
               b"some sensitive response":"OTHER_AWS_READ_ERROR"}
        for raw,expected in cases.items():self.assertEqual(m.error_kind(raw),expected)
    def journal(self):
        return {"source_commit":m.COMMIT,"offline_files":862,"regression_manifest_sha256":"x",
            "aws_reads":10,"discovery_verified":False,"state_unchanged_verified":False,"aws_mutations":False,
            "formal_acceptance":False,"budget_email_delivery_verified":False,
            "approved_at_utc":"2027-01-02T06:00:00+00:00","observed_at_utc":"2027-01-02T06:00:30+00:00",
            "checks":{"budget":{"configured":True,"subscriber_count":4,"threshold_type_omitted_count":4,
                "notification_states":{"ACTUAL_50.0":"OK","ACTUAL_80.0":"OK","ACTUAL_100.0":None,"FORECASTED_100.0":"ALARM"},
                "actual_usd":"0.50","forecast_usd":None},"cluster":{"active":True,"guardduty_managed_tag":"absent"}}}
    def test_interrupted_journal_only(self):
        j=self.journal()
        now=datetime(2027,1,2,7,tzinfo=timezone.utc)
        self.assertEqual(m.verify_partial(j,"x",862,now),j["checks"])
        for key,value in [("aws_reads",11),("aws_mutations",True),("discovery_verified",True),("offline_files",861)]:
            bad=copy.deepcopy(j);bad[key]=value
            with self.assertRaises(ValueError):m.verify_partial(bad,"x",862,now)
        bad=copy.deepcopy(j);bad["checks"]["cost"]={"available":True}
        with self.assertRaises(ValueError):m.verify_partial(bad,"x",862,now)
if __name__=="__main__":unittest.main()
