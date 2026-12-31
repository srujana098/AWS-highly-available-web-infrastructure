import copy
from datetime import timedelta
from pathlib import Path
import importlib.util
import json
import tempfile
import unittest
from unittest.mock import patch
import test_stage7_monitoring_live_review as live_tests
from test_stage7_monitoring_plan import fixture,A,E
from test_stage7_monitoring_apply import state_fixture,HEAD,KEY,OWNER,manifest,write,NEW_KEY,NEW_KEY_ID,TOPIC

spec=importlib.util.spec_from_file_location('delivery',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-delivery-test.py')
d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)
m,p,w=d.m,d.p,d.w
ID='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'

class TestDelivery(unittest.TestCase):
    def test_delivery_renewal_preserves_historical_apply(self):
        gate=d.DELIVERY_COST_AUTHORIZATION
        old=d.a.COST_AUTHORIZATION
        now=d.a.utc(gate['reviewed_at_utc'])+timedelta(minutes=5)
        self.assertEqual(old['limit_inr'],2000)
        with self.assertRaises(ValueError):
            d.v.deadline(old,now)
        gross,reserve=d.verify_delivery_authorization(gate,now,gate['approved_apply_evidence'],
            gate['approved_live_evidence'],old,publish=True)
        self.assertEqual(str(gross),'2040')
        self.assertEqual(str(reserve),'150')
        self.assertEqual(gate['limit_inr'],2200)

    def test_renewal_cost_scope_and_evidence_fail_closed(self):
        gate=d.DELIVERY_COST_AUTHORIZATION
        now=d.a.utc(gate['reviewed_at_utc'])+timedelta(minutes=5)
        apply=gate['approved_apply_evidence'];live=gate['approved_live_evidence'];old=d.a.COST_AUTHORIZATION
        for k,x in [('owner_approved',False),('scope','apply'),('limit_inr',2500),
            ('project1_tagged_usd','12'),('all_untagged_usd','0'),('planning_inr_per_usd','90'),
            ('currency_tax_uncertainty_multiplier','1'),('conservative_gross_inr','2000'),
            ('conservative_gross_inr','2100'),('bounded_test_reserve_inr','0'),
            ('bounded_test_reserve_inr','200'),('conservative_gross_inr','NaN'),('evidence_reference','')]:
            with self.subTest(k=k,x=x),self.assertRaises(ValueError):
                d.verify_delivery_authorization({**gate,k:x},now,apply,live,old)
        for bad_args in ((apply+'-other',live,old),(apply,live+'-other',old),(apply,live,{**old,'limit_inr':2200})):
            with self.assertRaises(ValueError):
                d.verify_delivery_authorization(gate,now,*bad_args)

    def test_cost_window_and_publish_margin(self):
        gate=d.DELIVERY_COST_AUTHORIZATION
        reviewed=d.a.utc(gate['reviewed_at_utc']);expires=d.a.utc(gate['test_review_deadline_utc'])
        args=(gate['approved_apply_evidence'],gate['approved_live_evidence'],d.a.COST_AUTHORIZATION)
        for t in (reviewed-timedelta(seconds=1),expires+timedelta(seconds=1)):
            with self.assertRaises(ValueError):
                d.verify_delivery_authorization(gate,t,*args)
        d.verify_delivery_authorization(gate,expires-timedelta(seconds=60),*args)
        with self.assertRaises(ValueError):
            d.verify_delivery_authorization(gate,expires-timedelta(seconds=60),*args,publish=True)
        with self.assertRaises(ValueError):
            d.verify_delivery_authorization({**gate,'test_review_deadline_utc':(expires+timedelta(seconds=1)).isoformat()},reviewed,*args)

    def test_code_exact(self):
        code='1234567890abcdef';digest=p.digest(code.encode())
        self.assertTrue(d.match_code(code,digest))
        self.assertTrue(d.match_code(code.upper(),digest))
        for value in ('',code+'1','9999999999999999','1234567890abcdeq'):
            self.assertFalse(d.match_code(value,digest))

    def test_attempt_marker_exclusive_and_persistent(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            d.require_no_attempt(root)
            folder=root/'stage7-monitoring-delivery-test-fixture';folder.mkdir()
            write(folder,'results.json',{'publish_attempted':False})
            d.require_no_attempt(root);d.mark_attempt(root,folder)
            with self.assertRaises(FileExistsError):d.mark_attempt(root,folder)
            with self.assertRaises(ValueError):d.require_no_attempt(root)

    def test_ambiguous_or_attempted_archive_stops(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder=root/'stage7-monitoring-delivery-test-fixture';folder.mkdir()
            with self.assertRaises(ValueError):d.require_no_attempt(root)
            write(folder,'results.json',{'publish_attempted':True})
            with self.assertRaises(ValueError):d.require_no_attempt(root)

    def test_message_id_and_operations(self):
        self.assertEqual(d.verify_message_id({'MessageId':ID}),ID)
        for x in ({},{'MessageId':'unknown'},{'MessageId':ID,'SequenceNumber':'123'}):
            with self.assertRaises(ValueError):d.verify_message_id(x)
        self.assertNotIn(('sns','publish'),d.OPERATIONS)
        self.assertNotIn(('cloudwatch','set-alarm-state'),d.OPERATIONS)
        self.assertNotIn(('cloudwatch','enable-alarm-actions'),d.OPERATIONS)
        self.assertEqual(d.MAX_READS,9)

    def test_live_archive(self):
        f=live_tests.TestLive();f.setUp()
        old,_,_,expected=fixture();_,post=state_fixture(old,expected)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);apply=root/'stage7-monitoring-apply-fixture';apply.mkdir()
            (apply/'checksums.txt').write_text('fixture apply')
            live=root/'stage7-monitoring-live-review-fixture';live.mkdir()
            labels=('version','workspace','identity','state-head-before','state','alarms','dashboard','topic','subscriptions',
                'subscription','topic-tags','key-alias','key-policy','key-rotation','key-tags','alarm-tags-0','alarm-tags-1','alarm-tags-2','state-head-after')
            for label in labels:
                for suffix in ('.stdout','.stderr'):(live/(label+suffix)).write_text('')
            (live/'terraform-cli.tfrc').write_text('disable_checkpoint = true')
            tag={'Tags':[{'Key':k,'Value':x} for k,x in m.TAGS.items()]}
            kms_tags={'Tags':[{'TagKey':k,'TagValue':x} for k,x in m.TAGS.items()]}
            dashboard={'DashboardName':m.DASH,'DashboardArn':f'arn:aws:cloudwatch::{A}:dashboard/{m.DASH}',
                'DashboardBody':f.rows['aws_cloudwatch_dashboard.stage7_project']['dashboard_body']}
            kms={'KeyMetadata':{'KeyId':NEW_KEY_ID,'Arn':NEW_KEY,'AWSAccountId':A,'Enabled':True,'KeyState':'Enabled',
                'KeyManager':'CUSTOMER','KeyUsage':'ENCRYPT_DECRYPT','KeySpec':'SYMMETRIC_DEFAULT','MultiRegion':False,'Origin':'AWS_KMS',
                'Description':f.rows['aws_kms_key.stage7_alerts']['description']}}
            for label,x in [('identity',OWNER),('state-head-before',HEAD),('state-head-after',HEAD),('state',post),
                ('alarms',f.alarms),('dashboard',dashboard),('topic',{'Attributes':f.attrs}),
                ('subscriptions',{'Subscriptions':[f.subscription]}),('subscription',{'Attributes':f.subscription}),
                ('topic-tags',tag),('key-alias',kms),('key-policy',{'Policy':f.rows['aws_kms_key.stage7_alerts']['policy']}),
                ('key-rotation',{'KeyRotationEnabled':True}),('key-tags',kms_tags),
                ('alarm-tags-0',tag),('alarm-tags-1',tag),('alarm-tags-2',tag)]:write(live,label+'.stdout',x)
            j={'apply_evidence':apply.name,'apply_manifest_sha256':p.digest((apply/'checksums.txt').read_bytes()),
                'aws_reads':16,'live_monitoring_verified':True,'subscription_confirmed':True,'state_unchanged_verified':True,
                'email_delivery_verified':False,'alarm_actions_enabled':False,'final_noop':False,'formal_acceptance':False,
                'aws_mutations':False,'alarm_states':{x['AlarmName']:'OK' for x in f.alarms['MetricAlarms']}}
            write(live,'results.json',j);manifest(live)
            def review():return d.verify_live_archive(live,root,apply,post,HEAD,A,OWNER,KEY,E)
            self.assertEqual(review()[2],f.arn)
            for k,x in [('subscription_confirmed',False),('aws_reads',15),('alarm_actions_enabled',True)]:
                write(live,'results.json',{**j,k:x});manifest(live)
                with self.assertRaises(ValueError):review()

    def test_receipt_local_only_and_no_false_match(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder=root/'stage7-monitoring-delivery-test-fixture';folder.mkdir()
            for k in d.PUBLISH_LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(k+suffix)).write_text('')
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true')
            write(folder,'publish.stdout',{'MessageId':ID})
            code='0123456789abcdef'
            j={'aws_reads':9,'publish_calls':1,'publish_attempted':True,'publish_accepted':True,'state_unchanged_verified':True,
                'email_delivery_verified':False,'cloudwatch_delivery_verified':False,'alarm_actions_enabled':False,'formal_acceptance':False,
                'subject':d.SUBJECT,'receipt_code_sha256':p.digest(code.encode()),'message_id':ID}
            d.seal(folder,j);d.mark_attempt(root,folder)
            with patch.object(d.sys.stdin,'isatty',return_value=True),patch.object(d.getpass,'getpass',return_value='wrong'):
                with self.assertRaises(ValueError):d.receipt(folder,root)
            self.assertEqual(list(root.glob('stage7-monitoring-delivery-receipt-*')),[])
            with patch.object(d.sys.stdin,'isatty',return_value=True),patch.object(d.getpass,'getpass',return_value=code):
                d.receipt(folder,root)
            result=list(root.glob('stage7-monitoring-delivery-receipt-*'))
            self.assertEqual(len(result),1)
            r=json.loads((result[0]/'results.json').read_text())
            self.assertTrue(r['email_delivery_verified']);self.assertFalse(r['cloudwatch_delivery_verified'])
            self.assertEqual(r['aws_reads'],0);self.assertEqual(r['publish_calls'],0)

if __name__=='__main__':unittest.main()
