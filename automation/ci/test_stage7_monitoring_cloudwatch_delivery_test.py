import copy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('cloudwatch_test',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-cloudwatch-delivery-test.py')
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)

from test_stage7_monitoring_enable_apply import completed_fixture
from test_stage7_monitoring_enable_final_review import post_fixture
from test_stage7_monitoring_plan import A,LIVE_RAW
from test_stage7_monitoring_apply import HEAD,KEY,OWNER,write,manifest
from test_stage7_monitoring_enable_plan import SUB,ATTRS

ARN='arn:aws:cloudwatch:us-east-1:123456789012:alarm:'+q.ALARM

def rule(pattern=None,state='ENABLED',schedule=None):
    return {'State':state,'EventPattern':None if pattern is None else json.dumps(pattern),'ScheduleExpression':schedule}

def response(*rules):
    return {'Rules':list(rules),'NextToken':None}

class TestCloudWatchDelivery(unittest.TestCase):
    def test_exact_disjoint_rules(self):
        data=response(rule({'source':['aws.ec2']}),rule({'source':['aws.cloudwatch']},'DISABLED'),
            rule(schedule='rate(5 minutes)'),rule({'detail-type':['Unrelated type']}),
            rule({'detail-type':['CloudWatch Alarm State Change'],'resources':['arn:other']}))
        self.assertEqual(q.verify_rules(data,ARN),4)
        self.assertEqual(q.verify_rules(response(),ARN),0)

    def test_possible_rules_stop(self):
        for pattern in ({},{'source':['aws.cloudwatch']},{'source':['aws.monitoring']},{'source':['aws.cloudtrail']},
                {'source':[{'prefix':'aws.'}]},{'detail-type':['AWS API Call via CloudTrail']},
                {'detail-type':['CloudWatch Alarm State Change'],'resources':[ARN]},
                {'source':['aws.cloudwatch'],'detail':{'eventName':['Different']}},
                {'$or':[{'source':['aws.ec2']},{'source':['aws.cloudwatch']}]}):
            with self.subTest(pattern=pattern),self.assertRaises(ValueError):
                q.verify_rules(response(rule(pattern)),ARN)
        for data in ({'Rules':[],'NextToken':'more'},response(rule()),response(rule({},'Unknown')),
                response({'State':'ENABLED','EventPattern':'{"source":["aws.ec2"],"source":["aws.cloudwatch"]}'}),
                response(*[rule({'source':['aws.ec2']})]*101)):
            with self.subTest(data=str(data)[:140]),self.assertRaises(ValueError):q.verify_rules(data,ARN)

    def test_parent_dependency(self):
        q.verify_no_parents({'CompositeAlarms':[],'MetricAlarms':[]})
        for data in ({},{'CompositeAlarms':[{'AlarmName':'parent'}]},{'CompositeAlarms':[],'NextToken':'next'},
                {'CompositeAlarms':[],'LogAlarms':[{}]},{'CompositeAlarms':[],'MetricAlarms':[{}]}):
            with self.subTest(data=data),self.assertRaises(ValueError):q.verify_no_parents(data)

    def test_one_test_history(self):
        start=q.a.utc('2027-01-01T06:30:00+00:00');end=start+timedelta(minutes=1);reason=q.REASON_PREFIX+'0123456789abcdef'
        data={'oldState':{'stateValue':'OK'},'newState':{'stateValue':'ALARM','stateReason':reason}}
        row={'AlarmName':q.ALARM,'HistoryItemType':'StateUpdate','Timestamp':start.isoformat(),'HistoryData':json.dumps(data)}
        self.assertTrue(q.history_verified({'AlarmHistoryItems':[row]},reason,start,end))
        self.assertFalse(q.history_verified({'AlarmHistoryItems':[]},reason,start,end))
        for bad in ({'AlarmHistoryItems':[row,row]},{'AlarmHistoryItems':[row],'NextToken':'more'},
                {'AlarmHistoryItems':[{**row,'AlarmName':'other'}]},
                {'AlarmHistoryItems':[{**row,'Timestamp':(end+timedelta(seconds=1)).isoformat()}]},
                {'AlarmHistoryItems':[{**row,'HistoryData':json.dumps({**data,'oldState':{'stateValue':'ALARM'}})}]}):
            with self.subTest(bad=bad),self.assertRaises(ValueError):q.history_verified(bad,reason,start,end)

    def test_cost_gate(self):
        gate=q.AUTHORIZATION;cost=gate['cost_review'];now=q.a.utc(cost['reviewed_at_utc'])+timedelta(minutes=5)
        args=(cost['approved_apply_evidence'],cost['approved_live_evidence'],q.a.COST_AUTHORIZATION)
        self.assertEqual(sum(q.cost_gate(gate,now,*args,start=True)),2800)
        for key in ('apply_authorized','direct_publish_authorized','forced_reset_authorized','project2_authorized'):
            with self.subTest(key=key),self.assertRaises(ValueError):q.cost_gate({**gate,key:True},now,*args)
        deadline=q.a.utc(gate['review_deadline_utc'])
        with self.assertRaises(ValueError):q.cost_gate(gate,deadline-timedelta(minutes=4),*args,start=True)
        with self.assertRaises(ValueError):q.cost_gate(gate,deadline+timedelta(seconds=1),*args)

    def test_final_archive_positive_and_tampered_journal(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);plan,pj,_,_,_=completed_fixture(root)
            _,after,_,canonical,noop,inputs=post_fixture()
            act=root/q.f.APPLY_NAME;act.mkdir()
            (act/'checksums.txt').write_text('fixture prior activation')
            (act/'version.stdout').write_bytes((plan/'version.stdout').read_bytes())
            when=q.a.utc(pj['observed_at_utc'])+timedelta(minutes=1)
            write(act,'results.json',{'observed_at_utc':when.isoformat()})
            final=root/q.FINAL_NAME;final.mkdir()
            labels=('version','workspace','canonical-after','identity','state-head-before','state-before','alarms',
                'key-alias','key-policy','topic','subscriptions','subscription','plan','show','state-after','state-head-after')
            for label in labels:
                for suffix in ('.stdout','.stderr'):(final/(label+suffix)).write_text('')
            for k in ('version','workspace','identity','key-alias','key-policy','topic','subscriptions','subscription'):
                (final/(k+'.stdout')).write_bytes((plan/(k+'.stdout')).read_bytes())
            live=json.loads((plan/'alarms.stdout').read_text())
            for alarm in live['MetricAlarms']:alarm['ActionsEnabled']=True
            newhead={**HEAD,'VersionId':'fixture-new'}
            for k,val in {'canonical-after':canonical,'state-head-before':newhead,'state-head-after':newhead,
                          'state-before':after,'state-after':after,'alarms':live,'show':noop}.items():
                write(final,k+'.stdout',val)
            write(final,'approved-workload.tfvars.json',inputs)
            (final/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (final/'final-noop.tfplan').write_bytes(b'fixture')
            j={'source_commit':q.FINAL_COMMIT,'source_sha256':q.p.digest(LIVE_RAW),'apply_evidence':act.name,
                'apply_manifest_sha256':q.p.digest((act/'checksums.txt').read_bytes()),'plan_evidence':plan.name,
                'review_authorization':q.f.REVIEW_AUTHORIZATION,'aws_reads':9,'publish_calls':0,'managed_noops':74,
                'alarm_states':{a['AlarmName']:a['StateValue'] for a in live['MetricAlarms']},
                'reviewed_metadata_drift':[],'observed_at_utc':(when+timedelta(minutes=1)).isoformat()}
            j.update({k:True for k in ('source_reconciled','final_noop','state_unchanged_verified','live_alarms_enabled')})
            j.update({k:False for k in ('cloudwatch_delivery_verified','formal_acceptance','aws_mutations')})
            write(final,'results.json',j);manifest(final)
            c=q.e.RENEWED_PLAN_AUTHORIZATION
            def verify():
                return q.verify_final(final,root,act,{},after,canonical,newhead,SUB,inputs,KEY,A,OWNER,LIVE_RAW,plan,
                    root/c['approved_apply_evidence'],root/c['approved_live_evidence'],q.a.COST_AUTHORIZATION)
            self.assertEqual(verify()[0],final)
            for k,val in (('final_noop',False),('managed_noops',73),('aws_mutations',True),('source_commit','wrong')):
                write(final,'results.json',{**j,k:val});manifest(final)
                with self.subTest(k=k),self.assertRaises(ValueError):verify()

    def test_no_prior_or_uncertain_attempt(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);q.no_attempt(root)
            folder=root/'stage7-monitoring-cloudwatch-delivery-test-example';folder.mkdir()
            with self.assertRaises(ValueError):q.no_attempt(root)
            (folder/'results.json').write_text('{"test_attempted":false}')
            q.no_attempt(root)
            (folder/'results.json').write_text('{"test_attempted":true}')
            with self.assertRaises(ValueError):q.no_attempt(root)
            (folder/'results.json').write_text('{"test_attempted":false}')
            (root/q.MARKER).write_text(folder.name)
            with self.assertRaises(ValueError):q.no_attempt(root)

if __name__=='__main__':unittest.main()
