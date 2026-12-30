import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import unittest
import tempfile
from unittest.mock import patch
from test_stage7_monitoring_plan import fixture,A,E
from test_stage7_monitoring_apply import state_fixture,NEW_KEY,NEW_KEY_ID,TOPIC,archive_fixture,manifest,write,HEAD,KEY,OWNER,BACKEND,RAW

spec=importlib.util.spec_from_file_location('monitor_live',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-live-review.py')
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
m,p,w=v.m,v.p,v.w

class TestLive(unittest.TestCase):
    def setUp(self):
        old,_,_,expected=fixture()
        _,post=state_fixture(old,expected)
        self.rows=w.state_rows(post)
        self.arn=TOPIC+':aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
        self.attrs={'TopicArn':TOPIC,'Owner':A,'KmsMasterKeyId':NEW_KEY,
            'Policy':self.rows['aws_sns_topic_policy.stage7_alerts']['policy'],
            'SubscriptionsConfirmed':'1','SubscriptionsPending':'0','SubscriptionsDeleted':'0'}
        self.subscription={'TopicArn':TOPIC,'Owner':A,'Protocol':'email','Endpoint':E,'SubscriptionArn':self.arn}
        self.alarms={'MetricAlarms':[],'CompositeAlarms':[]}
        for k,e in self.rows.items():
            if not k.startswith('aws_cloudwatch_metric_alarm.stage7_'):continue
            x={a:e[b] for a,b in {'AlarmName':'alarm_name','AlarmDescription':'alarm_description','Namespace':'namespace',
                'MetricName':'metric_name','Statistic':'statistic','ComparisonOperator':'comparison_operator','Threshold':'threshold',
                'Period':'period','DatapointsToAlarm':'datapoints_to_alarm','EvaluationPeriods':'evaluation_periods',
                'TreatMissingData':'treat_missing_data'}.items()}
            x.update(AlarmArn=f'arn:aws:cloudwatch:{p.REGION}:{A}:alarm:'+x['AlarmName'],ActionsEnabled=False,AlarmActions=[TOPIC],
                OKActions=[],InsufficientDataActions=[],Dimensions=[{'Name':k,'Value':v} for k,v in e['dimensions'].items()],StateValue='OK')
            self.alarms['MetricAlarms'].append(x)

    def test_alarms_exact_and_negative(self):
        self.assertEqual(len(v.verify_alarms(self.alarms,self.rows,A,TOPIC)),3)
        for k,x in [('ActionsEnabled',True),('Threshold',999),('AlarmActions',[]),('OKActions',[TOPIC]),
            ('Dimensions',[]),('Metrics',[{}]),('StateValue','unknown')]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                r=copy.deepcopy(self.alarms);r['MetricAlarms'][0][k]=x;v.verify_alarms(r,self.rows,A,TOPIC)
        with self.assertRaises(ValueError):
            v.verify_alarms({**self.alarms,'NextToken':'next'},self.rows,A,TOPIC)

    def test_dashboard(self):
        d={'DashboardName':m.DASH,'DashboardArn':f'arn:aws:cloudwatch::{A}:dashboard/{m.DASH}',
           'DashboardBody':self.rows['aws_cloudwatch_dashboard.stage7_project']['dashboard_body']}
        v.verify_dashboard(d,self.rows,A)
        with self.assertRaises(ValueError):v.verify_dashboard({**d,'DashboardBody':'{"widgets":[]}'},self.rows,A)

    def test_topic_and_policy(self):
        v.verify_topic({'Attributes':self.attrs},self.rows,A,TOPIC)
        policy=json.loads(self.attrs['Policy']);policy['Statement'].reverse()
        v.verify_topic({'Attributes':{**self.attrs,'Policy':json.dumps(policy)}},self.rows,A,TOPIC)
        for k,x in [('KmsMasterKeyId','alias/aws/sns'),('Policy','{}'),('Owner','wrong'),('SubscriptionsDeleted','1')]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                v.verify_topic({'Attributes':{**self.attrs,k:x}},self.rows,A,TOPIC)

    def test_subscriptions(self):
        self.assertEqual(v.verify_subscription({'Subscriptions':[self.subscription]},TOPIC,E,A,self.attrs),self.arn)
        pending={**self.subscription,'SubscriptionArn':'PendingConfirmation'}
        self.assertIsNone(v.verify_subscription({'Subscriptions':[pending]},TOPIC,E,A,
            {**self.attrs,'SubscriptionsPending':'1','SubscriptionsConfirmed':'0'}))
        for r in ({'Subscriptions':[self.subscription,self.subscription]},
                  {'Subscriptions':[{**self.subscription,'Endpoint':'wrong@example.invalid'}]},
                  {'Subscriptions':[pending]}, {'Subscriptions':[self.subscription],'NextToken':'next'}):
            with self.assertRaises(ValueError):v.verify_subscription(r,TOPIC,E,A,self.attrs)
        # Official CLI example omits PendingConfirmation for a confirmed subscription.
        v.verify_subscription_attributes({'Attributes':self.subscription},self.arn,TOPIC,E,A)
        for k,x in [('PendingConfirmation','true'),('FilterPolicy','{"bad":[]}'),('Protocol','https'),('RawMessageDelivery','true')]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                v.verify_subscription_attributes({'Attributes':{**self.subscription,k:x}},self.arn,TOPIC,E,A)

    def test_key_and_tags(self):
        d={'KeyId':NEW_KEY_ID,'Arn':NEW_KEY,'AWSAccountId':A,'Enabled':True,'KeyState':'Enabled','KeyManager':'CUSTOMER',
            'KeyUsage':'ENCRYPT_DECRYPT','KeySpec':'SYMMETRIC_DEFAULT','MultiRegion':False,'Origin':'AWS_KMS',
            'Description':self.rows['aws_kms_key.stage7_alerts']['description']}
        v.verify_key({'KeyMetadata':d},self.rows,A)
        for k,x in [('Enabled',False),('KeyManager','AWS'),('MultiRegion',True),('KeyId','different'),('KeyState','PendingDeletion')]:
            with self.subTest(k=k),self.assertRaises(ValueError):v.verify_key({'KeyMetadata':{**d,k:x}},self.rows,A)
        rows=[{'Key':k,'Value':x} for k,x in m.TAGS.items()]
        v.tags({'Tags':rows})
        v.tags({'Tags':[{'TagKey':k,'TagValue':x} for k,x in m.TAGS.items()]},'TagKey','TagValue')
        with self.assertRaises(ValueError):v.tags({'Tags':rows+[rows[0]]})
        with self.assertRaises(ValueError):v.tags({'Tags':rows,'Truncated':True})

    def test_archived_apply_chain(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            plan,_,j,_=archive_fixture(root)
            old,_,inputs,expected=fixture()
            before,post=state_fixture(old,expected)
            base_inputs={k:x for k,x in inputs.items() if k!=m.EMAIL}
            budget=root/j['budget_final_evidence']
            now=datetime.now(timezone.utc)
            j['observed_at_utc']=now.isoformat()
            write(plan,'results.json',j);manifest(plan)
            gate={**v.a.COST_AUTHORIZATION,'approved_plan_evidence':plan.name,
                'reviewed_at_utc':now.isoformat(),'apply_authorized_until_utc':(now+timedelta(hours=1)).isoformat(),
                'test_review_deadline_utc':(now+timedelta(hours=6)).isoformat()}
            folder=root/'stage7-monitoring-apply-fixture';folder.mkdir()
            labels=('version','workspace','show-approved','identity','state-head-before','alarm-absence','dashboard-absence',
                'topic-absence','alias-absence','state-before','apply','state-after','state-head-after','state-old-version')
            for label in labels:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_text('')
            (folder/'approved-monitoring.tfplan').write_bytes((plan/'monitoring.tfplan').read_bytes())
            (folder/'show-approved.stdout').write_bytes((plan/'show.stdout').read_bytes())
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true')
            (folder/'apply.stdout').write_text('Apply complete! Resources: 9 added, 0 changed, 0 destroyed.')
            for n,x in [('approved-workload.tfvars.json',inputs),('identity.stdout',OWNER),('state-before.stdout',before),
                ('state-after.stdout',post),('state-head-before.stdout',HEAD),('state-old-version.stdout',HEAD),
                ('state-head-after.stdout',{**HEAD,'VersionId':'fixture-new'})]:write(folder,n,x)
            log={'plan_evidence':plan.name,'plan_manifest_sha256':p.digest((plan/'checksums.txt').read_bytes()),
                'plan_sha256':j['plan_sha256'],'budget_final_evidence':budget.name,'cost_authorization':gate,
                'apply_attempted':True,'apply_returned_zero':True,'apply_succeeded':True,'state_verified':True,
                'live_monitoring_verified':False,'subscription_confirmed':False,'email_delivery_verified':False,
                'final_noop':False,'formal_acceptance':False,'aws_reads':8,'observed_at_utc':now.isoformat()}
            write(folder,'results.json',log);manifest(folder)
            with patch.object(v.a,'COST_AUTHORIZATION',gate):
                def review():
                    return v.archived_apply(folder,root,budget,old,base_inputs,before,HEAD,BACKEND,KEY,A,OWNER,RAW)
                self.assertEqual(review()[5],post)
                write(folder,'results.json',{**log,'apply_succeeded':False});manifest(folder)
                with self.assertRaises(ValueError):review()

    def test_deadline_and_read_only(self):
        c=v.a.COST_AUTHORIZATION
        v.deadline(c,v.a.utc(c['apply_authorized_until_utc'])+timedelta(minutes=1))
        with self.assertRaises(ValueError):v.deadline(c,v.a.utc(c['test_review_deadline_utc'])+timedelta(seconds=1))
        self.assertNotIn(('sns','publish'),v.OPERATIONS)
        self.assertNotIn(('cloudwatch','enable-alarm-actions'),v.OPERATIONS)
        self.assertEqual(v.MAX_READS,16)

if __name__=='__main__':unittest.main()
