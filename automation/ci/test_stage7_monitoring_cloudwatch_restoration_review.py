from datetime import timedelta,datetime,timezone
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_stage7_monitoring_enable_apply import completed_fixture
from test_stage7_monitoring_enable_final_review import post_fixture
from test_stage7_monitoring_apply import write,manifest,OWNER

spec=importlib.util.spec_from_file_location('restoration',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-cloudwatch-restoration-review.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
q=r.q
START=r.a.utc('2027-01-01T06:25:00+00:00')
END=START+timedelta(minutes=2)
CODE='0123456789abcdef'
REASON=q.REASON_PREFIX+CODE
RECOVERY='Threshold Crossed: 3 datapoints were not greater than the threshold (5.0).'

def item(old,new,t):
    return {'AlarmName':q.ALARM,'HistoryItemType':'StateUpdate','Timestamp':t.isoformat(),
        'HistoryData':json.dumps({'oldState':old,'newState':new})}

def trigger():
    return item({'stateValue':'OK'},{'stateValue':'ALARM','stateReason':REASON},START)

def recovered(reason=RECOVERY):
    return item({'stateValue':'ALARM','stateReason':REASON},{'stateValue':'OK','stateReason':reason},START+timedelta(seconds=60))

class TestRestoration(unittest.TestCase):
    def test_recovery_and_non_recovery(self):
        self.assertTrue(r.restoration({'AlarmHistoryItems':[recovered(),trigger()]},REASON,START,END))
        self.assertFalse(r.restoration({'AlarmHistoryItems':[trigger()]},REASON,START,END))
        self.assertFalse(r.restoration({'AlarmHistoryItems':[trigger(),recovered('manual reset')]},REASON,START,END))
        with self.assertRaises(ValueError):r.restoration({'AlarmHistoryItems':[trigger(),recovered(),recovered()]},REASON,START,END)
        with self.assertRaises(ValueError):r.restoration({'AlarmHistoryItems':[recovered()]},REASON,START,END)
        with self.assertRaises(ValueError):r.restoration({'AlarmHistoryItems':[trigger(),recovered()],'NextToken':'more'},REASON,START,END)

    def test_code_hash(self):
        history={'AlarmHistoryItems':[trigger()]}
        self.assertEqual(r.test_reason(history,r.p.digest(CODE.encode()),START,END),REASON)
        with self.assertRaises(ValueError):r.test_reason(history,'a'*64,START,END)
        with self.assertRaises(ValueError):r.test_reason({'AlarmHistoryItems':[trigger(),trigger()]},r.p.digest(CODE.encode()),START,END)

    def test_cost(self):
        self.assertEqual(sum(r.cost_gate(r.REVIEW_AUTHORIZATION,START)),2800)
        with self.assertRaises(ValueError):r.cost_gate({**r.REVIEW_AUTHORIZATION,'set_alarm_state_authorized':True},START)
        with self.assertRaises(ValueError):r.cost_gate(r.REVIEW_AUTHORIZATION,r.a.utc(r.REVIEW_AUTHORIZATION['review_deadline_utc'])+timedelta(seconds=1))

    def test_exact_archive_and_receipt(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);plan,_,_,_,_=completed_fixture(root)
            _,state,_,_,_,_=post_fixture()
            final=root/q.FINAL_NAME;final.mkdir()
            f={'source_commit':q.FINAL_COMMIT,'managed_noops':74,'source_reconciled':True,'final_noop':True,
                'state_unchanged_verified':True,'live_alarms_enabled':True,'observed_at_utc':(START-timedelta(minutes=1)).isoformat()}
            for name,val in {'results.json':f,'state-after.stdout':state,'identity.stdout':OWNER}.items():write(final,name,val)
            manifest(final)
            test=root/r.TEST_NAME;test.mkdir()
            for label in q.LABELS:
                for suffix in ('.stdout','.stderr'):(test/(label+suffix)).write_text('')
            (test/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (root/q.MARKER).write_text(test.name+'\n')
            alarms=json.loads((plan/'alarms.stdout').read_text())
            for ab in alarms['MetricAlarms']:ab['ActionsEnabled']=True
            write(test,'alarms-before.stdout',alarms)
            for ab in alarms['MetricAlarms']:
                if ab['AlarmName']==q.ALARM:ab['StateValue']='ALARM'
            states={ab['AlarmName']:ab['StateValue'] for ab in alarms['MetricAlarms']}
            for name,val in {'alarms-after.stdout':alarms,'state-before.stdout':state,'state-after.stdout':state,
                'identity.stdout':OWNER,'alarm-parents.stdout':{'CompositeAlarms':[],'MetricAlarms':[]},
                'default-bus-rules.stdout':{'Rules':[]},'state-history.stdout':{'AlarmHistoryItems':[trigger()]}}.items():
                write(test,name,val)
            j={'source_commit':r.TEST_COMMIT,'final_review_evidence':final.name,
                'final_review_manifest_sha256':r.p.digest((final/'checksums.txt').read_bytes()),'alarm_name':q.ALARM,
                'cost_authorization':q.AUTHORIZATION,'aws_reads':q.MAX_READS,'set_alarm_state_calls':1,'direct_publish_calls':0,
                'receipt_code_sha256':r.p.digest(CODE.encode()),'test_start_utc':START.isoformat(),
                'observed_at_utc':END.isoformat(),'alarm_states_after':states,'enabled_default_bus_rules_reviewed':0}
            j.update({k:True for k in ('test_attempted','test_accepted','state_unchanged_verified',
                'default_bus_disjointness_verified','no_composite_parents_verified','history_verified')})
            j.update({k:False for k in ('cloudwatch_delivery_verified','formal_acceptance','forced_reset_attempted','returned_to_ok')})
            write(test,'results.json',j);manifest(test)
            receipt=root/r.RECEIPT_NAME;receipt.mkdir()
            rec={'test_evidence':test.name,'test_manifest_sha256':r.p.digest((test/'checksums.txt').read_bytes()),
                'receipt_code_sha256':j['receipt_code_sha256'],'private_owner_code_match':True,'cloudwatch_delivery_verified':True,
                'history_verified':True,'formal_acceptance':False,'returned_to_ok':False,'aws_reads':0,'set_alarm_state_calls':0,
                'observed_at_utc':END.isoformat()}
            write(receipt,'results.json',rec);manifest(receipt)
            # Fixed clock for deterministic historical verification, even in CI.
            with patch.object(r,'datetime') as dt:
                dt.now.return_value=END+timedelta(minutes=1)
                self.assertEqual(r.archive(final,test,receipt,root)[-1],REASON)
                write(receipt,'results.json',{**rec,'private_owner_code_match':False});manifest(receipt)
                with self.assertRaises(ValueError):r.archive(final,test,receipt,root)

if __name__=='__main__':unittest.main()
