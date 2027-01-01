"""Recovery accepts only the exact legacy state mirror; never a second apply."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_eventbridge_enable_plan import activation_fixture
from test_stage7_eventbridge_enable_apply import plan_archive
from test_stage7_eventbridge_apply import post_apply_fixture
from test_stage7_monitoring_apply import write,manifest

spec=importlib.util.spec_from_file_location('enable_recovery',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-enable-recovery.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def legacy_fixture():
    show,can,_,_=activation_fixture()
    _,before,*_=post_apply_fixture()
    addr=r.ep.RULE_ADDRESS
    r.l.state_values(can)[addr]['is_enabled']=False
    r.w.state_rows(before)[addr]['is_enabled']=False
    row=r.w.managed(show)[addr];row['before']['is_enabled']=False;row['after']['is_enabled']=False
    after=deepcopy(before);after['serial']+=1
    r.w.state_rows(after)[addr].update(state='ENABLED',is_enabled=True)
    post=deepcopy(can);r.l.state_values(post)[addr].update(state='ENABLED',is_enabled=True)
    return before,after,show,can,post

class ActivationRecoveryTests(unittest.TestCase):
    def test_exact_legacy_mirror_without_evidence_mutation(self):
        before,after,show,can,post=legacy_fixture()
        snapshot=deepcopy((before,after,show,can,post))
        self.assertTrue(r.verify_legacy_post(before,after,show,can,post)['is_enabled'])
        self.assertEqual((before,after,show,can,post),snapshot)
        with self.assertRaises(ValueError):r.ea.verify_post(before,after,show,can,post)

    def test_reject_wrong_legacy_or_rule_state_extra_diff(self):
        before,after,show,can,post=legacy_fixture();addr=r.ep.RULE_ADDRESS
        for key,value in [('is_enabled',False),('is_enabled',1),('state','DISABLED'),('description','other'),('arn','other')]:
            bad=deepcopy(post);r.l.state_values(bad)[addr][key]=value
            with self.assertRaises(ValueError):r.verify_legacy_post(before,after,show,can,bad)
        bad=deepcopy(post);del r.l.state_values(bad)[addr]['is_enabled']
        with self.assertRaises(ValueError):r.verify_legacy_post(before,after,show,can,bad)
        bad=deepcopy(show);r.w.managed(bad)[addr]['after']['is_enabled']=None
        with self.assertRaises(ValueError):r.verify_legacy_post(before,after,bad,can,post)

    def test_reject_raw_state_drift_other_identity_or_config(self):
        before,after,show,can,post=legacy_fixture()
        bad=deepcopy(after);r.w.state_rows(bad)[r.ep.RULE_ADDRESS]['is_enabled']=False
        with self.assertRaises(ValueError):r.verify_legacy_post(before,bad,show,can,post)
        bad=deepcopy(after);r.w.state_rows(bad)[r.ep.RULE_ADDRESS]['arn']='other'
        with self.assertRaises(ValueError):r.verify_legacy_post(before,bad,show,can,post)
        bad=deepcopy(post);r.l.state_values(bad)['aws_cloudwatch_log_group.'+r.g.NAME]['retention_in_days']=30
        with self.assertRaises(ValueError):r.verify_legacy_post(before,after,show,can,bad)

    def test_exact_interrupted_apply_archive(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);pf,pj,ctx,_=plan_archive(root)
            before,after,show,can,post=legacy_fixture()
            stamp=r.a.a.utc(r.ea.AUTHORIZATION['approved_at_utc'])+timedelta(seconds=100)
            show['timestamp']=r.ea.PLAN_OBSERVED;ctx['canonical']=can;ctx['state']=before
            write(pf,'show.stdout',show);manifest(pf)
            pm=r.p.m.native.complete_manifest(pf);candidate=r.ep.candidate_source(ctx['raw'])
            plan=(pf,pm,pj,show,candidate)
            folder=root/r.APPLY_NAME;folder.mkdir();(root/r.ea.MARKER).write_text(folder.name+'\n')
            for label in r.LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
            for name in ('identity','state-head-before'):
                (folder/(name+'.stdout')).write_bytes((pf/(name+'.stdout')).read_bytes())
            version={'terraform_version':'1.17.2','provider_selections':{r.PROVIDER:'6.75.0'}}
            write(pf,'version.stdout',version);manifest(pf);pm=r.p.m.native.complete_manifest(pf);plan=(pf,pm,pj,show,candidate)
            for name,value in {'version.stdout':version,'canonical-before.stdout':can,'show-approved.stdout':show,
                'state-before.stdout':before,'state-after.stdout':after,'canonical-after.stdout':post,
                'rule-before.stdout':json.loads((pf/'rule.stdout').read_bytes()),
                'targets-before.stdout':json.loads((pf/'targets.stdout').read_bytes()),
                'approved-workload.tfvars.json':ctx['inputs']}.items():write(folder,name,value)
            (folder/'workspace.stdout').write_text('default\n')
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (folder/'candidate-deployment-events.tf.json').write_bytes(candidate)
            (folder/'approved-eventbridge-enablement.tfplan').write_bytes((pf/'eventbridge-enablement.tfplan').read_bytes())
            (folder/'apply.stdout').write_text('Apply complete! Resources: 0 added, 1 changed, 0 destroyed.\n')
            j={'source_commit':r.APPLY_COMMIT,'authorization':r.ea.AUTHORIZATION,'plan_evidence':pf.name,
                'plan_manifest_sha256':r.p.digest((pf/'checksums.txt').read_bytes()),'plan_sha256':pm['eventbridge-enablement.tfplan'],
                'candidate_sha256':r.p.digest(candidate),'aws_reads':4,'observed_at_utc':stamp.isoformat(),
                **{k:True for k in ('apply_attempted','apply_returned_zero','apply_succeeded')},
                **{k:False for k in ('state_verified','rule_enabled_verified','source_reconciled','final_noop','formal_acceptance','event_published')}}
            write(folder,'results.json',j);manifest(folder)
            self.assertEqual(r.attempted_archive(folder,root,ctx,plan,stamp)[2],j)
            for k,value in [('apply_succeeded',False),('state_verified',True),('aws_reads',5),('event_published',True)]:
                write(folder,'results.json',{**j,k:value});manifest(folder)
                with self.assertRaises(ValueError):r.attempted_archive(folder,root,ctx,plan,stamp)
            write(folder,'results.json',j);manifest(folder)
            (folder/'apply.stdout').write_text('tampered')
            with self.assertRaises(ValueError):r.attempted_archive(folder,root,ctx,plan,stamp)

    def test_cost_window_and_marker(self):
        end=r.a.a.utc(r.SCOPE['review_deadline_utc'])
        r.time_gate(end-timedelta(minutes=3),start=True)
        with self.assertRaises(ValueError):r.time_gate(end-timedelta(seconds=1),start=True)
        with self.assertRaises(ValueError):r.time_gate(end+timedelta(seconds=1))
        self.assertEqual(r.SCOPE['max_direct_reads'],6)
        self.assertTrue(all(r.SCOPE[k] is False for k in ('apply','plan','publish_event','deploy_application','project2')))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);r.no_attempt(root)
            (root/r.MARKER).write_text('attempt')
            with self.assertRaises(ValueError):r.no_attempt(root)
            (root/r.MARKER).unlink();(root/'stage7-eventbridge-enable-recovery-unknown').mkdir()
            with self.assertRaises(ValueError):r.no_attempt(root)
