import copy
from datetime import timedelta
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

from test_stage7_monitoring_enable_plan import scenario,drift,SUB,SUBADDR,ATTRS
from test_stage7_monitoring_apply import state_fixture,RAW,TOPIC,HEAD,KEY,OWNER,BACKEND,NEW_KEY,NEW_KEY_ID,write,manifest
from test_stage7_monitoring_plan import fixture,A
import test_stage7_monitoring_live_review as live_tests

spec=importlib.util.spec_from_file_location('enable_apply',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-enable-apply.py')
x=importlib.util.module_from_spec(spec);spec.loader.exec_module(x)


def completed_fixture(root):
    args=scenario();plan,canonical,baseline,inputs,sub,attrs=args
    values=x.e.state_values(canonical)
    for addr in x.e.ALARMS:drift(args,addr,{'ok_actions':[],'insufficient_data_actions':[]})
    drift(args,x.e.TOPIC_ADDRESS,{'policy':values[x.e.POLICY_ADDRESS]['policy']})
    drift(args,SUBADDR,{'pending_confirmation':False})
    drift_list=x.e.verify_plan(*args)
    _,_,_,expected=fixture();_,post=state_fixture(baseline,expected)
    for row in post['resources']:
        row['instances'][0]['attributes']=copy.deepcopy(values[row['type']+'.'+row['name']])
    when=x.a.utc(x.e.RENEWED_PLAN_AUTHORIZATION['reviewed_at_utc'])+timedelta(minutes=5)
    plan['timestamp']=when.isoformat()
    applied=root/x.e.RENEWED_PLAN_AUTHORIZATION['approved_apply_evidence'];applied.mkdir()
    live=root/x.e.RENEWED_PLAN_AUTHORIZATION['approved_live_evidence'];live.mkdir()
    for f in (applied,live):(f/'checksums.txt').write_text('fixture')
    archives=((applied,{}),(live,{}))
    folder=root/x.PLAN_NAME;folder.mkdir()
    source_hashes={'fixture.tf':'hash'};candidate=x.e.candidate_source(RAW)
    labels=('version','workspace','validate','identity','state-head-before','state-before','state-show','alarms',
        'key-alias','key-policy','topic','subscriptions','subscription','plan','show','state-after','state-head-after')
    for label in labels:
        for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_text('')
    (folder/'workspace.stdout').write_text('default\n')
    (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
    (folder/'candidate-monitoring.tf.json').write_bytes(candidate)
    saved=folder/'alarm-enablement.tfplan';saved.write_bytes(b'fixture');os.utime(saved,(when.timestamp(),when.timestamp()))
    f=live_tests.TestLive();f.setUp()
    key_meta={'KeyId':NEW_KEY_ID,'Arn':NEW_KEY,'AWSAccountId':A,'Enabled':True,'KeyState':'Enabled',
        'KeyManager':'CUSTOMER','KeyUsage':'ENCRYPT_DECRYPT','KeySpec':'SYMMETRIC_DEFAULT','MultiRegion':False,
        'Origin':'AWS_KMS','Description':values['aws_kms_key.stage7_alerts']['description']}
    for name,value in {
        'version.stdout':{'terraform_version':'1.17.2','provider_selections':{'registry.terraform.io/hashicorp/aws':'6.75.0'}},
        'validate.stdout':{'valid':True,'error_count':0,'warning_count':0},'identity.stdout':OWNER,
        'state-head-before.stdout':HEAD,'state-head-after.stdout':HEAD,'state-before.stdout':post,'state-after.stdout':post,
        'state-show.stdout':canonical,'alarms.stdout':f.alarms,'key-alias.stdout':{'KeyMetadata':key_meta},
        'key-policy.stdout':{'Policy':values['aws_kms_key.stage7_alerts']['policy']},
        'topic.stdout':{'Attributes':f.attrs},'subscriptions.stdout':{'Subscriptions':[f.subscription]},
        'subscription.stdout':{'Attributes':{**f.subscription,**attrs}},'show.stdout':plan,
        'approved-workload.tfvars.json':inputs}.items():write(folder,name,value)
    journal={'source_commit':x.PLAN_COMMIT,'tracked_source_hashes':source_hashes,
        'candidate_sha256':x.p.digest(candidate),'backend_sha256':x.p.digest(BACKEND),
        'archives':{f.name:x.p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives},
        'plan_cost_authorization':x.e.RENEWED_PLAN_AUTHORIZATION,'aws_reads':9,'publish_calls':0,
        'plan_verified':True,'state_unchanged_verified':True,'plan_sha256':x.p.digest(saved.read_bytes()),
        'state_lineage':post['lineage'],'state_serial':post['serial'],'reviewed_metadata_drift':drift_list,
        'update_count':3,'existing_noops':71,'create_count':0,'delete_count':0,'replacement_count':0,
        'observed_at_utc':(when+timedelta(seconds=1)).isoformat()}
    journal.update({k:False for k in ('apply_attempted','alarm_actions_enabled','cloudwatch_delivery_verified','formal_acceptance','aws_mutations')})
    write(folder,'results.json',journal);manifest(folder)
    def read(now=when+timedelta(minutes=1)):
        return x.check_completed(folder,root,archives,source_hashes,candidate,BACKEND,baseline,inputs,
            post,HEAD,KEY,A,OWNER,sub,applied,live,x.a.COST_AUTHORIZATION,now)
    return folder,journal,post,plan,read


class TestEnableApply(unittest.TestCase):
    def test_exact_completed_fresh_archive(self):
        with tempfile.TemporaryDirectory() as td:
            folder,journal,post,plan,read=completed_fixture(Path(td))
            self.assertEqual(read()[3],plan)
            for key,val in (('plan_verified',False),('apply_attempted',True),('update_count',4),('existing_noops',70),
                            ('source_commit','a'*40),('aws_reads',8),('publish_calls',1),('plan_cost_authorization',{})):
                with self.subTest(key=key):
                    write(folder,'results.json',{**journal,key:val});manifest(folder)
                    with self.assertRaises(ValueError):read()
            write(folder,'results.json',journal);manifest(folder)
            with self.assertRaises(ValueError):read(x.a.utc(journal['observed_at_utc'])+timedelta(hours=2))
            (folder/'alarm-enablement.tfplan').write_bytes(b'tampered')
            with self.assertRaises(ValueError):read()

    def test_post_state_exact_three_flags_and_noops(self):
        with tempfile.TemporaryDirectory() as td:
            _,_,post,plan,_=completed_fixture(Path(td))
            after=copy.deepcopy(post);after['serial']+=1
            changes=x.w.managed(plan)
            canonical={'values':{'root_module':{'resources':[{'address':addr,'mode':'managed','values':copy.deepcopy(c['after'])}
                for addr,c in changes.items()]}}}
            for row in after['resources']:
                address=row['type']+'.'+row['name'];row['instances'][0]['attributes']=copy.deepcopy(changes[address]['after'])
            self.assertEqual(len(x.verify_post(post,after,plan,canonical)),74)
            values=canonical['values']['root_module']['resources']
            for addr,field,value in ((next(iter(x.e.ALARMS)),'actions_enabled',False),
                                     (next(iter(x.e.ALARMS)),'threshold',999),
                                     (next(iter(x.e.ALARMS)),'ok_actions',[TOPIC]),
                                     (x.e.TOPIC_ADDRESS,'policy','{}'),
                                     ('aws_ecs_service.app','name','wrong')):
                c=copy.deepcopy(canonical);row=next(y for y in c['values']['root_module']['resources'] if y['address']==addr)
                row['values'][field]=value
                with self.subTest(addr=addr,field=field),self.assertRaises(ValueError):x.verify_post(post,after,plan,c)
            with self.assertRaises(ValueError):x.verify_post(post,{**after,'serial':post['serial']},plan,canonical)
            with self.assertRaises(ValueError):x.verify_post(post,{**after,'resources':after['resources'][:-1]},plan,canonical)

    def test_live_flags_and_non_ok_preflight(self):
        f=live_tests.TestLive();f.setUp()
        x.live_alarms(f.alarms,f.rows,A,TOPIC,False,require_ok=True)
        r=copy.deepcopy(f.alarms);r['MetricAlarms'][0]['StateValue']='ALARM'
        with self.assertRaises(ValueError):x.live_alarms(r,f.rows,A,TOPIC,False,require_ok=True)
        with self.assertRaises(ValueError):x.live_alarms(f.alarms,f.rows,A,TOPIC,True)
        for alarm in r['MetricAlarms']:alarm['ActionsEnabled']=True
        self.assertEqual(len(x.live_alarms(r,f.rows,A,TOPIC,True)),3)
        r['MetricAlarms'][0]['Threshold']=999
        with self.assertRaises(ValueError):x.live_alarms(r,f.rows,A,TOPIC,True)

    def test_cost_window_and_separate_scope(self):
        gate=x.APPLY_AUTHORIZATION;review=gate['cost_review'];when=x.a.utc(review['reviewed_at_utc'])+timedelta(minutes=5)
        args=(review['approved_apply_evidence'],review['approved_live_evidence'],x.a.COST_AUTHORIZATION)
        self.assertEqual(sum(x.cost_gate(gate,when,*args,start=True)),2800)
        for k,val in (('owner_approved',False),('plan_evidence','wrong'),('test_or_publish_authorized',True),
                      ('project2_authorized',True),('limit_inr',3000)):
            with self.subTest(k=k),self.assertRaises(ValueError):x.cost_gate({**gate,k:val},when,*args)
        with self.assertRaises(ValueError):x.cost_gate(gate,x.a.utc(gate['review_deadline_utc'])-timedelta(minutes=9),*args,start=True)
        with self.assertRaises(ValueError):x.cost_gate(gate,x.a.utc(gate['review_deadline_utc'])+timedelta(seconds=1),*args)

    def test_attempt_journal_blocks_uncertain_retry(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);x.no_attempt(root)
            folder=root/'stage7-monitoring-enable-apply-fixture';folder.mkdir()
            with self.assertRaises(ValueError):x.no_attempt(root)
            write(folder,'results.json',{'apply_attempted':False});x.no_attempt(root)
            write(folder,'results.json',{'apply_attempted':True})
            with self.assertRaises(ValueError):x.no_attempt(root)
            write(folder,'results.json',{'apply_attempted':False});(root/x.MARKER).write_text('attempt')
            with self.assertRaises(ValueError):x.no_attempt(root)


if __name__=='__main__':unittest.main()
