import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from test_stage7_monitoring_plan import fixture,SRC,A,E
from test_stage7_budget_apply import KEY,HEAD

spec=importlib.util.spec_from_file_location('monitor_apply',Path(__file__).resolve().parents[1]/'verify/stage7-monitoring-apply.py')
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
m,p,w=a.m,a.p,a.w
ROOT=Path(__file__).resolve().parents[2]
RAW=(ROOT/m.SOURCE).read_bytes()
OWNER={'Account':A,'Arn':'fixture-operator'}
BACKEND=b'fixture-exact-backend'
NEW_KEY_ID='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
NEW_KEY=f'arn:aws:kms:{p.REGION}:{A}:key/{NEW_KEY_ID}'
TOPIC=f'arn:aws:sns:{p.REGION}:{A}:{m.TOPIC}'


def state_fixture(baseline,expected):
    def row(addr,attrs):
        t,n=addr.split('.',1)
        return {'mode':'managed','type':t,'name':n,'instances':[{'attributes':attrs}]}
    old={'lineage':'fixture','serial':7,'resources':[row(addr,copy.deepcopy(c['after'])) for addr,c in w.managed(baseline).items()]}
    new=copy.deepcopy(old);new['serial']=8
    subs={'${aws_kms_key.stage7_alerts.key_id}':NEW_KEY_ID,'${aws_kms_key.stage7_alerts.arn}':NEW_KEY,
        '${aws_sns_topic.stage7_alerts.arn}':TOPIC}
    for addr,fields in expected.items():
        attrs={k:copy.deepcopy(v) for k,v in fields.items() if k not in ('lifecycle','depends_on')}
        for k,v in attrs.items():
            if isinstance(v,str):attrs[k]=subs.get(v,v)
            if isinstance(v,list):attrs[k]=[subs.get(x,x) if isinstance(x,str) else x for x in v]
        if 'tags' in fields:attrs['tags_all']=m.TAGS
        if addr=='aws_kms_key.stage7_alerts':attrs.update(arn=NEW_KEY,key_id=NEW_KEY_ID)
        if addr=='aws_sns_topic.stage7_alerts':attrs['arn']=TOPIC
        if addr.startswith('aws_cloudwatch_metric_alarm.'):attrs.update(ok_actions=None,insufficient_data_actions=None,metric_query=[])
        new['resources'].append(row(addr,attrs))
    return old,new


def write(folder,name,value):
    (folder/name).write_text(json.dumps(value))


def manifest(folder):
    (folder/'checksums.txt').write_text(''.join(p.digest(f.read_bytes())+'  '+f.name+'\n'
        for f in sorted(folder.iterdir()) if f.is_file() and f.name!='checksums.txt'))


def archive_fixture(root,replay=False):
    old,plan,inputs,expected=fixture();before,_=state_fixture(old,expected)
    base_inputs={k:v for k,v in inputs.items() if k!=m.EMAIL}
    budget=root/'stage7-budget-final-review-fixture';budget.mkdir();(budget/'checksums.txt').write_text('fixture')
    now=datetime.now(timezone.utc);plan['timestamp']=(now-timedelta(seconds=1)).isoformat()
    for addr,c in w.managed(plan).items():
        if addr.startswith('aws_cloudwatch_metric_alarm.stage7_'):c['after'].update(ok_actions=None,insufficient_data_actions=None)
    original=root/'stage7-monitoring-plan-original';original.mkdir()
    labels=['identity','state-head-before','alarm-absence','dashboard-absence','topic-absence','alias-absence',
        'version','workspace','state-before','validate','plan','show']
    for label in labels:
        for suffix in ('.stdout','.stderr'):(original/(label+suffix)).write_text('')
    write(original,'identity.stdout',OWNER);write(original,'state-head-before.stdout',HEAD)
    write(original,'alarm-absence.stdout',{'MetricAlarms':[],'CompositeAlarms':[]})
    for label,code in (('dashboard-absence','ResourceNotFound'),('topic-absence','NotFound'),('alias-absence','NotFoundException')):
        write(original,label+'.stderr',{'Code':code,'Message':'absent'})
    write(original,'version.stdout',{'terraform_version':'1.17.2','provider_selections':{'registry.terraform.io/hashicorp/aws':'6.75.0'}})
    (original/'workspace.stdout').write_text('default')
    write(original,'state-before.stdout',before);write(original,'validate.stdout',{'valid':True,'error_count':0,'warning_count':0})
    write(original,'show.stdout',plan);write(original,'approved-workload.tfvars.json',inputs)
    (original/'terraform-cli.tfrc').write_text('disable_checkpoint = true')
    (original/'monitoring.tfplan').write_bytes(b'synthetic plan')
    j={'source_commit':m.INTERRUPTED_SOURCE,'budget_final_evidence':budget.name,
        'budget_final_manifest_sha256':p.digest((budget/'checksums.txt').read_bytes()),'aws_reads':6,
        'plan_verified':False,'apply_attempted':False,'aws_mutations':False,'formal_acceptance':False,
        'observed_at_utc':now.isoformat()}
    write(original,'results.json',j);manifest(original)
    if replay:
        archive=root/'stage7-monitoring-plan-replay';archive.mkdir()
        for n in ('approved-workload.tfvars.json','terraform-cli.tfrc','monitoring.tfplan','identity.stdout','identity.stderr',
                  'version.stdout','version.stderr','workspace.stdout','workspace.stderr','show.stdout','show.stderr'):
            (archive/n).write_bytes((original/n).read_bytes())
        j.update(source_commit='b'*40,aws_reads=2,archived_aws_reads=6,replayed_archive=original.name,
            replayed_archive_manifest_sha256=p.digest((original/'checksums.txt').read_bytes()),
            original_plan_time_utc=plan['timestamp'])
    else:
        archive=original;j['aws_reads']=7
    write(archive,'state-after.stdout',before);write(archive,'state-head-after.stdout',HEAD)
    for n in ('state-after.stderr','state-head-after.stderr'):(archive/n).write_text('')
    j.update(plan_verified=True,plan_sha256=p.digest((archive/'monitoring.tfplan').read_bytes()),
        source_sha256=p.digest(RAW),backend_sha256=p.digest(BACKEND),create_count=9,existing_noops=65,
        state_lineage=before['lineage'],state_serial=before['serial'])
    write(archive,'results.json',j);manifest(archive)
    def load():
        return a.completed_plan(archive,root,budget,old,base_inputs,before,HEAD,BACKEND,KEY,A,OWNER,SRC,RAW,datetime.now(timezone.utc))
    return archive,original,j,load


class TestMonitoringApply(unittest.TestCase):
    def test_cost_gate_closed(self):
        with self.assertRaises(ValueError):a.verify_cost_authorization(None,datetime.now(timezone.utc))

    def test_cost_gate_valid_and_rejections(self):
        now=datetime.now(timezone.utc)
        gate={'owner_approved':True,'limit_inr':2000,'evidence_reference':'fixture','approved_plan_evidence':'stage7-monitoring-plan-fixture',
            'conservative_gross_inr':'1300','bounded_test_reserve_inr':'400','reviewed_at_utc':now.isoformat(),
            'apply_authorized_until_utc':(now+timedelta(minutes=30)).isoformat(),
            'test_window_hours':6,'test_review_deadline_utc':(now+timedelta(hours=6)).isoformat()}
        self.assertEqual(tuple(map(str,a.verify_cost_authorization(gate,now))),('1300','400'))
        for key,val in [('owner_approved',False),('limit_inr',2500),('conservative_gross_inr','NaN'),
            ('conservative_gross_inr','1800'),('bounded_test_reserve_inr','0'),('bounded_test_reserve_inr','-1'),
            ('evidence_reference',''),('approved_plan_evidence','wrong-folder'),('apply_authorized_until_utc',(now-timedelta(seconds=1)).isoformat()),
            ('apply_authorized_until_utc',(now+timedelta(hours=2)).isoformat()),
            ('test_window_hours',12),('test_review_deadline_utc',(now+timedelta(hours=7)).isoformat())]:
            with self.subTest(key=key,val=val),self.assertRaises(ValueError):
                a.verify_cost_authorization({**gate,key:val},now)

    def test_prior_apply_attempt_is_never_retried(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);a.no_prior_attempt(root)
            folder=root/'stage7-monitoring-apply-fixture';folder.mkdir()
            with self.assertRaises(ValueError):a.no_prior_attempt(root)
            write(folder,'results.json',{'apply_attempted':False});a.no_prior_attempt(root)
            write(folder,'results.json',{'apply_attempted':True})
            with self.assertRaises(ValueError):a.no_prior_attempt(root)

    def test_original_plan_age_not_copy_age(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'original';f.write_bytes(b'plan')
            now=datetime.now(timezone.utc)
            a.fresh(f,{},now.isoformat(),now)
            t=(now-timedelta(hours=2)).timestamp();os.utime(f,(t,t))
            with self.assertRaises(ValueError):a.fresh(f,{},now.isoformat(),now)

    def test_completed_original_and_replay(self):
        for replay in (False,True):
            with self.subTest(replay=replay),tempfile.TemporaryDirectory() as td:
                archive,original,j,load=archive_fixture(Path(td),replay)
                self.assertEqual(load()[3],archive/'monitoring.tfplan')
                write(archive,'results.json',{**j,'apply_attempted':True});manifest(archive)
                with self.assertRaises(ValueError):load()
                write(archive,'results.json',j);manifest(archive)
                old=(datetime.now(timezone.utc)-timedelta(hours=2)).timestamp()
                os.utime(original/'monitoring.tfplan',(old,old))
                with self.assertRaises(ValueError):load()

    def test_post_state_exact_scoped_resources(self):
        old,_,_,expected=fixture();before,after=state_fixture(old,expected)
        a.verify_post_state(before,after,old,expected,A,KEY)
        for addr,k,value in (
            ('aws_cloudwatch_metric_alarm.stage7_memory','actions_enabled',True),
            ('aws_cloudwatch_metric_alarm.stage7_memory','ok_actions',['arn:unexpected']),
            ('aws_sns_topic.stage7_alerts','arn','arn:unexpected'),
            ('aws_sns_topic_subscription.stage7_email','endpoint','wrong@example.invalid'),
            ('aws_kms_alias.stage7_alerts','target_key_id','unexpected'),
            ('aws_kms_key.stage7_alerts','policy','{}'),
            ('aws_example.old4','id','wrong')):
            d=copy.deepcopy(after);w.state_rows(d)[addr][k]=value
            with self.subTest(addr=addr,k=k),self.assertRaises(ValueError):a.verify_post_state(before,d,old,expected,A,KEY)
        d=copy.deepcopy(after);d['resources'].pop()
        with self.assertRaises(ValueError):a.verify_post_state(before,d,old,expected,A,KEY)
        with self.assertRaises(ValueError):a.verify_post_state(before,after,old,expected,A,NEW_KEY)


if __name__=='__main__':unittest.main()
