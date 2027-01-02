"""Offline exact candidate and archived successful apply reconciliation."""
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_eventbridge_fresh_apply import fresh_fixture
from test_stage7_eventbridge_apply import post_apply_fixture,proposal
from test_stage7_monitoring_apply import OWNER,HEAD,KEY,TOPIC,write,manifest
from test_stage7_monitoring_enable_plan import SUB
from test_stage7_monitoring_plan import A

spec=importlib.util.spec_from_file_location('reconcile',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-reconcile.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def applied_fixture(root):
    plan,pj,pargs=fresh_fixture(root)
    pm=r.p.m.native.complete_manifest(plan)
    show=json.loads((plan/'show.stdout').read_text())
    before,after,_,canonical,postcanon,source,account,key=post_apply_fixture()
    inputs=json.loads((plan/'approved-workload.tfvars.json').read_text())
    raw=(json.dumps(source,indent=2)+'\n').encode()
    rows=r.w.state_rows(before)
    folder=root/r.APPLY_NAME;folder.mkdir();(root/r.a.MARKER).write_text(folder.name+'\n')
    labels=('version','workspace','canonical-before','show-approved','identity','state-head-before','state-before',
        'rule-absence','group-absence','alias-absence','alarms','topic','subscriptions','subscription',
        'apply','state-after','canonical-after','state-head-after','state-old-version','rule-after')
    for label in labels:
        for suff in ('.stdout','.stderr'):(folder/(label+suff)).write_bytes(b'')
    for label in ('version','workspace','identity','state-head-before','state-before','rule-absence','group-absence',
                  'alias-absence','alarms','topic','subscriptions','subscription'):
        for suff in ('.stdout','.stderr'):(folder/(label+suff)).write_bytes((plan/(label+suff)).read_bytes())
    for name in ('terraform-cli.tfrc','candidate-deployment-events.tf.json','approved-workload.tfvars.json'):
        (folder/name).write_bytes((plan/name).read_bytes())
    (folder/'approved-eventbridge.tfplan').write_bytes((plan/'eventbridge.tfplan').read_bytes())
    newhead={**HEAD,'VersionId':'new-protected-version'}
    for name,val in {'canonical-before.stdout':canonical,'show-approved.stdout':show,'state-after.stdout':after,
        'canonical-after.stdout':postcanon,'state-head-after.stdout':newhead,'state-old-version.stdout':HEAD,
        'rule-after.stdout':{'Name':r.g.RULE,'Arn':f'arn:aws:events:us-east-1:{A}:rule/{r.g.RULE}',
            'EventBusName':'default','State':'DISABLED','Description':'Project1 ECS deployment failure events',
            'EventPattern':json.dumps(proposal()['event_pattern'])}}.items():write(folder,name,val)
    (folder/'apply.stdout').write_text('Apply complete! Resources: 6 added, 0 changed, 0 destroyed.\n')
    stamp=r.a.a.utc(r.a.FRESH_APPLY_AUTHORIZATION['approved_at_utc'])+timedelta(minutes=4)
    j={'source_commit':r.APPLY_COMMIT,'plan_evidence':plan.name,'plan_manifest_sha256':r.p.digest((plan/'checksums.txt').read_bytes()),
        'plan_sha256':pm['eventbridge.tfplan'],'candidate_sha256':r.p.digest(raw),'authorization':r.a.FRESH_APPLY_AUTHORIZATION,
        'aws_reads':12,'observed_at_utc':stamp.isoformat(),
        **{k:True for k in ('apply_attempted','apply_returned_zero','apply_succeeded','state_verified','rule_disabled_verified')},
        **{k:False for k in ('delivery_verified','source_reconciled','formal_acceptance','event_published')}}
    write(folder,'results.json',j);manifest(folder)
    args=(folder,root,plan,pm,pj,show,before,canonical,raw,source,inputs,HEAD,KEY,A,OWNER,rows,TOPIC,SUB,stamp+timedelta(seconds=1))
    return folder,j,args

class ReconcileTests(unittest.TestCase):
    def test_tracked_candidate_is_exact_portable_bytes(self):
        raw=(json.dumps(r.g.candidate(proposal(),A),indent=2)+'\n').encode()
        tracked=Path(__file__).resolve().parents[1]/'terraform/workload'/r.g.FILE
        reconciled=tracked.read_bytes()
        self.assertEqual(reconciled.count(b'"retention_in_days": 365,'),1)
        historical=reconciled.replace(b'"retention_in_days": 365,',b'"retention_in_days": 7,')
        r.verify_tracked_source(raw,historical,activation_reconciled=True)
        self.assertNotIn(A.encode(),raw)
        check={'candidate-deployment-events.tf.json':r.p.digest(raw)}
        j={'candidate_sha256':r.p.digest(raw)}
        r.exact_source(raw,historical.replace(b'"state": "ENABLED"',b'"state": "DISABLED"'),j,check)
        with self.assertRaises(ValueError):r.exact_source(raw,raw+b' ',j,check)

    def test_successful_archive_and_marker(self):
        with tempfile.TemporaryDirectory() as td:
            folder,j,args=applied_fixture(Path(td))
            result=r.applied_archive(*args)
            self.assertEqual(result[2],j);self.assertEqual(len(r.w.state_rows(result[3])),80)
            for k,val in [('state_verified',False),('rule_disabled_verified',False),('apply_succeeded',False),
                          ('source_commit','other'),('aws_reads',13),('authorization',{})]:
                write(folder,'results.json',{**j,k:val});manifest(folder)
                with self.subTest(k=k),self.assertRaises(ValueError):r.applied_archive(*args)
            write(folder,'results.json',j);manifest(folder)
            (folder.parent/r.a.MARKER).write_text('other')
            with self.assertRaises(ValueError):r.applied_archive(*args)

    def test_tampered_candidate_and_post_rule(self):
        with tempfile.TemporaryDirectory() as td:
            folder,j,args=applied_fixture(Path(td))
            path=folder/'candidate-deployment-events.tf.json';raw=path.read_bytes()
            path.write_bytes(raw+b' ');manifest(folder)
            with self.assertRaises(ValueError):r.applied_archive(*args)
            path.write_bytes(raw);manifest(folder)
            rule=json.loads((folder/'rule-after.stdout').read_text());rule['State']='ENABLED'
            write(folder,'rule-after.stdout',rule);manifest(folder)
            with self.assertRaises(ValueError):r.applied_archive(*args)
