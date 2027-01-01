import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from test_stage7_monitoring_plan import fixture,A,E
from test_stage7_monitoring_apply import state_fixture,RAW,TOPIC,HEAD,KEY,OWNER,BACKEND,NEW_KEY,NEW_KEY_ID,write,manifest
import test_stage7_monitoring_live_review as live_tests

spec=importlib.util.spec_from_file_location('enable_plan',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-enable-plan.py')
e=importlib.util.module_from_spec(spec);spec.loader.exec_module(e)
SUB=''+TOPIC+':aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
SUBADDR='aws_sns_topic_subscription.stage7_email'
ATTRS={'PendingConfirmation':'false','ConfirmationWasAuthenticated':'false'}


def scenario():
    baseline,_,inputs,expected=fixture()
    _,post=state_fixture(baseline,expected)
    values=e.w.state_rows(post)
    values[SUBADDR].update(arn=SUB,pending_confirmation=True,confirmation_was_authenticated=True)
    values[e.p.ADD].update(metrics=None,tags=None)
    values[e.TOPIC_ADDRESS]['policy']='{}'
    canonical={'values':{'root_module':{'resources':[{'address':k,'mode':'managed','values':copy.deepcopy(v)}
        for k,v in values.items()]}}}
    changes=[]
    for addr,x in values.items():
        after=copy.deepcopy(x)
        if addr in e.ALARMS:after['actions_enabled']=True
        changes.append({'address':addr,'mode':'managed','change':{'before':copy.deepcopy(x),'after':after,
            'actions':['update'] if addr in e.ALARMS else ['no-op'],'after_unknown':{}}})
    plan={'applyable':True,'complete':True,'errored':False,'variables':{k:{'value':v} for k,v in inputs.items()},
        'resource_changes':changes}
    return plan,canonical,baseline,inputs,SUB,ATTRS


def drift(args,addr,changes):
    plan=args[0];row=next(x for x in plan['resource_changes'] if x['address']==addr);before=copy.deepcopy(row['change']['before'])
    after={**before,**changes};row['change']['before']=copy.deepcopy(after);row['change']['after']=copy.deepcopy(after)
    if addr in e.ALARMS:row['change']['after']['actions_enabled']=True
    plan.setdefault('resource_drift',[]).append({'mode':'managed','address':addr,'change':{'actions':['update'],'before':before,'after':after}})


class TestEnablePlan(unittest.TestCase):
    def test_candidate_exactly_three_flags(self):
        result=e.candidate_source(RAW)
        self.assertEqual(result,RAW.replace(b'"actions_enabled": false',b'"actions_enabled": true'))
        self.assertEqual(result.count(b'"actions_enabled": true'),3)
        for bad in (result,RAW.replace(b'"actions_enabled": false',b'"actions_enabled": true',1)):
            with self.assertRaises(ValueError):e.candidate_source(bad)

    def test_exact_plan(self):
        args=scenario()
        self.assertEqual(e.verify_plan(*args),[])
        rows=e.w.managed(args[0])
        self.assertEqual(sum(c['actions']==['update'] for c in rows.values()),3)
        self.assertEqual(sum(c['actions']==['no-op'] for c in rows.values()),71)

    def test_known_metadata_drift(self):
        args=scenario()
        drift(args,e.p.ADD,{'metrics':[],'tags':{}})
        drift(args,SUBADDR,{'pending_confirmation':False,'confirmation_was_authenticated':False})
        self.assertEqual(set(e.verify_plan(*args)),{e.p.ADD,SUBADDR})

    def test_reported_metadata_drift_exact(self):
        args=scenario();values=e.state_values(args[1])
        for addr in e.ALARMS:drift(args,addr,{'ok_actions':[],'insufficient_data_actions':[]})
        policy=values[e.POLICY_ADDRESS]['policy']
        drift(args,e.TOPIC_ADDRESS,{'policy':json.dumps(json.loads(policy),sort_keys=True)})
        drift(args,SUBADDR,{'pending_confirmation':False})
        self.assertEqual(set(e.verify_plan(*args)),e.ALARMS|{e.TOPIC_ADDRESS,SUBADDR})
        # The provider may serialize known empty recovery sets as null again.
        row=next(x for x in args[0]['resource_changes'] if x['address'] in e.ALARMS)
        row['change']['after']['ok_actions']=None
        e.verify_plan(*args)
        row['change']['after']['ok_actions']=[TOPIC]
        with self.assertRaises(ValueError):e.verify_plan(*args)

    def test_policy_and_alarm_drift_fail_closed(self):
        alarm=next(iter(e.ALARMS))
        for addr,delta in ((alarm,{'ok_actions':[TOPIC]}),(alarm,{'actions_enabled':True}),
                (alarm,{'threshold':999}),(e.TOPIC_ADDRESS,{'policy':'{"Statement":[]}'}),
                (e.TOPIC_ADDRESS,{'policy':'{}','kms_master_key_id':'wrong'})):
            args=scenario();drift(args,addr,delta)
            with self.subTest(addr=addr,delta=delta),self.assertRaises(ValueError):e.verify_plan(*args)
        args=scenario();policy=e.state_values(args[1])[e.POLICY_ADDRESS]['policy']
        drift(args,e.TOPIC_ADDRESS,{'policy':policy})
        e.verify_plan(*args)
        row=next(x for x in args[0]['resource_changes'] if x['address']==e.TOPIC_ADDRESS)
        row['change']['actions']=['update']
        with self.assertRaises(ValueError):e.verify_plan(*args)

    def test_exact_interrupted_archive(self):
        args=scenario();plan,canonical,baseline,inputs,sub,attrs=args
        values=e.state_values(canonical)
        for addr in e.ALARMS:drift(args,addr,{'ok_actions':[],'insufficient_data_actions':[]})
        drift(args,e.TOPIC_ADDRESS,{'policy':values[e.POLICY_ADDRESS]['policy']})
        drift(args,SUBADDR,{'pending_confirmation':False})
        _,_,_,expected=fixture();_,post=state_fixture(baseline,expected)
        for row in post['resources']:
            address=row['type']+'.'+row['name']
            row['instances'][0]['attributes']=copy.deepcopy(values[address])
        when=e.a.utc(e.PLAN_AUTHORIZATION['shared_cost_review']['reviewed_at_utc'])+timedelta(minutes=5)
        plan['timestamp']=when.isoformat()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder=root/e.INTERRUPTED_NAME;folder.mkdir()
            applied=root/e.d.DELIVERY_COST_AUTHORIZATION['approved_apply_evidence'];applied.mkdir()
            live=root/e.d.DELIVERY_COST_AUTHORIZATION['approved_live_evidence'];live.mkdir()
            for f in (applied,live):(f/'checksums.txt').write_text('fixture')
            archives=((applied,{}),(live,{}))
            source_hashes={'fixture.tf':'hash'};candidate=e.candidate_source(RAW)
            labels=('version','workspace','validate','identity','state-head-before','state-before','state-show','alarms',
                'key-alias','key-policy','topic','subscriptions','subscription','plan','show')
            for label in labels:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_text('')
            (folder/'workspace.stdout').write_text('default\n')
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (folder/'candidate-monitoring.tf.json').write_bytes(candidate)
            saved=folder/'alarm-enablement.tfplan';saved.write_bytes(b'fixture')
            os.utime(saved,(when.timestamp(),when.timestamp()))
            fixture_live=live_tests.TestLive();fixture_live.setUp()
            key_meta={'KeyId':NEW_KEY_ID,'Arn':NEW_KEY,'AWSAccountId':A,'Enabled':True,'KeyState':'Enabled',
                'KeyManager':'CUSTOMER','KeyUsage':'ENCRYPT_DECRYPT','KeySpec':'SYMMETRIC_DEFAULT','MultiRegion':False,
                'Origin':'AWS_KMS','Description':values['aws_kms_key.stage7_alerts']['description']}
            for name,value in {
                'version.stdout':{'terraform_version':'1.17.2','provider_selections':{'registry.terraform.io/hashicorp/aws':'6.75.0'}},
                'validate.stdout':{'valid':True,'error_count':0,'warning_count':0},'identity.stdout':OWNER,
                'state-head-before.stdout':HEAD,'state-before.stdout':post,'state-show.stdout':canonical,
                'alarms.stdout':fixture_live.alarms,'key-alias.stdout':{'KeyMetadata':key_meta},
                'key-policy.stdout':{'Policy':values['aws_kms_key.stage7_alerts']['policy']},
                'topic.stdout':{'Attributes':fixture_live.attrs},'subscriptions.stdout':{'Subscriptions':[fixture_live.subscription]},
                'subscription.stdout':{'Attributes':{**fixture_live.subscription,**attrs}},'show.stdout':plan,
                'approved-workload.tfvars.json':inputs}.items():write(folder,name,value)
            journal={'source_commit':e.INTERRUPTED_SOURCE,'tracked_source_hashes':source_hashes,
                'candidate_sha256':e.p.digest(candidate),'backend_sha256':e.p.digest(BACKEND),
                'archives':{f.name:e.p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives},
                'plan_cost_authorization':e.PLAN_AUTHORIZATION,'aws_reads':8,'publish_calls':0,
                'observed_at_utc':(when+timedelta(seconds=1)).isoformat()}
            journal.update({k:False for k in ('plan_verified','apply_attempted','alarm_actions_enabled','cloudwatch_delivery_verified',
                'formal_acceptance','aws_mutations','state_unchanged_verified')})
            write(folder,'results.json',journal);manifest(folder)
            with patch.object(e,'datetime') as clock:
                clock.now.return_value=when+timedelta(minutes=1)
                def review():
                    return e.read_interrupted(folder,root,archives,source_hashes,candidate,BACKEND,baseline,inputs,post,HEAD,KEY,A,OWNER,sub,applied,live,e.a.COST_AUTHORIZATION)
                self.assertEqual(set(review()[7]),e.ALARMS|{e.TOPIC_ADDRESS,SUBADDR})
                # A changed binary must fail manifest validation before any AWS reads.
                saved.write_bytes(b'tampered')
                with self.assertRaises(ValueError):review()
                saved.write_bytes(b'fixture');os.utime(saved,(when.timestamp(),when.timestamp()))
                policy=json.loads(fixture_live.attrs['Policy']);policy['Statement']=[]
                write(folder,'topic.stdout',{'Attributes':{**fixture_live.attrs,'Policy':json.dumps(policy)}});manifest(folder)
                with self.assertRaises(ValueError):review()

    def test_wrong_drift_blocked(self):
        for addr,delta in ((e.p.ADD,{'metrics':['Other']}),(SUBADDR,{'pending_confirmation':False,'endpoint':'wrong'}),
                           ('aws_ecs_service.app',{'name':'wrong'})):
            args=scenario();drift(args,addr,delta)
            with self.subTest(addr=addr),self.assertRaises(ValueError):e.verify_plan(*args)

    def test_unknown_replacement_extra_change_blocked(self):
        for field,value in (('actions',['delete','create']),('after_unknown',{'arn':True}),('replace_paths',[['id']]),
            ('importing',{'id':'x'})):
            args=scenario()
            alarm=next(x for x in args[0]['resource_changes'] if x['address'] in e.ALARMS)
            alarm['change'][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):e.verify_plan(*args)
        args=scenario();alarm=next(x for x in args[0]['resource_changes'] if x['address'] in e.ALARMS)
        alarm['change']['after']['threshold']=999
        with self.assertRaises(ValueError):e.verify_plan(*args)

    def test_no_other_update_or_missing_alarm(self):
        args=scenario();row=next(x for x in args[0]['resource_changes'] if x['address'] not in e.ALARMS)
        row['change']['actions']=['update']
        with self.assertRaises(ValueError):e.verify_plan(*args)
        args=scenario();row=next(x for x in args[0]['resource_changes'] if x['address'] in e.ALARMS)
        row['change']['actions']=['no-op']
        with self.assertRaises(ValueError):e.verify_plan(*args)

    def test_duplicate_and_moved_address(self):
        args=scenario();args[0]['resource_changes'].append(copy.deepcopy(args[0]['resource_changes'][0]))
        with self.assertRaises(ValueError):e.verify_plan(*args)
        args=scenario();args[0]['resource_changes'][0]['previous_address']='unexpected'
        with self.assertRaises(ValueError):e.verify_plan(*args)

    def test_scope_cost_and_deadline(self):
        gate=e.PLAN_AUTHORIZATION;review=gate['shared_cost_review']
        when=e.a.utc(review['reviewed_at_utc'])+timedelta(minutes=5)
        args=(review['approved_apply_evidence'],review['approved_live_evidence'],e.a.COST_AUTHORIZATION)
        gross,reserve=e.deadline(gate,when,*args,plan=True)
        self.assertEqual(str(gross+reserve),'2190')
        for k,v in (('apply_authorized',True),('alarm_activation_authorized',True),('project2_authorized',True),('limit_inr',2300),('scope','apply')):
            with self.subTest(k=k),self.assertRaises(ValueError):e.deadline({**gate,k:v},when,*args)
        expiry=e.a.utc(gate['review_deadline_utc'])
        with self.assertRaises(ValueError):e.deadline(gate,expiry+timedelta(seconds=1),*args)
        with self.assertRaises(ValueError):e.deadline(gate,expiry-timedelta(minutes=9),*args,plan=True)
        self.assertNotIn(('sns','publish'),e.d.OPERATIONS)
        self.assertNotIn(('cloudwatch','enable-alarm-actions'),e.d.OPERATIONS)


    def test_renewed_cost_gate_is_fresh_plan_only(self):
        gate=e.RENEWED_PLAN_AUTHORIZATION
        reviewed=e.a.utc(gate['reviewed_at_utc'])
        expires=e.a.utc(gate['review_deadline_utc'])
        args=(gate['approved_apply_evidence'],gate['approved_live_evidence'],e.a.COST_AUTHORIZATION)
        gross,reserve=e.renewed_deadline(gate,reviewed+timedelta(minutes=5),*args,plan=True)
        self.assertEqual(str(gross+reserve),'2800')
        for k,v in (('apply_authorized',True),('alarm_activation_authorized',True),
                    ('project2_authorized',True),('publish_authorized',True),('replay_authorized',True),
                    ('limit_inr',2801),('billing_uncertainty_inr',0),('january_bill_status','ZERO'),
                    ('project1_tagged_december_usd','0')):
            with self.subTest(k=k),self.assertRaises(ValueError):
                e.renewed_deadline({**gate,k:v},reviewed,*args)
        for when in (reviewed-timedelta(seconds=1),expires+timedelta(seconds=1)):
            with self.assertRaises(ValueError):e.renewed_deadline(gate,when,*args)
        with self.assertRaises(ValueError):e.renewed_deadline(gate,expires-timedelta(minutes=9),*args,plan=True)
        with self.assertRaises(ValueError):e.renewed_deadline(gate,reviewed,'other',*args[1:])
        with self.assertRaises(ValueError):e.renewed_deadline(gate,reviewed,*args[:2],{})
        with self.assertRaises(ValueError):e.deadline(e.PLAN_AUTHORIZATION,reviewed,*args)

if __name__=='__main__':unittest.main()
