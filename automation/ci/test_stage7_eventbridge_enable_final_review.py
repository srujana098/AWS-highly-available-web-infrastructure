"""Exact activated-source reconciliation, recovery archive and final no-op scope."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_eventbridge_enable_apply import plan_archive
from test_stage7_eventbridge_enable_recovery import legacy_fixture
from test_stage7_eventbridge_plan import fixture
from test_stage7_monitoring_enable_plan import SUB,ATTRS
from test_stage7_monitoring_apply import write,manifest

spec=importlib.util.spec_from_file_location('activation_final',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-enable-final-review.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def recovered_fixture(root):
    pf,pj,ctx,_=plan_archive(root)
    before,after,show,can,post=legacy_fixture();ctx['canonical']=can;ctx['state']=before
    pm=r.p.m.native.complete_manifest(pf);candidate=r.ep.candidate_source(ctx['raw'])
    plan=(pf,pm,pj,show,candidate)
    applied=root/r.rec.APPLY_NAME;applied.mkdir()
    version={'terraform_version':'1.17.2','provider_selections':{r.rec.PROVIDER:'6.75.0'}}
    write(applied,'version.stdout',version)
    stamp=r.a.a.utc(r.ea.AUTHORIZATION['approved_at_utc'])+timedelta(minutes=2)
    aj={'observed_at_utc':stamp.isoformat(),'candidate_sha256':r.p.digest(candidate)}
    write(applied,'results.json',aj);manifest(applied)
    attempt=(applied,r.p.m.native.complete_manifest(applied),aj,after,post)
    folder=root/r.RECOVERY_NAME;folder.mkdir();(root/r.rec.MARKER).write_text(folder.name+'\n')
    for label in r.LABELS:
        for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
    (folder/'workspace.stdout').write_text('default\n')
    (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
    head={**ctx['head'],'VersionId':'new-protected-recovery-version'}
    rule=json.loads((pf/'rule.stdout').read_text());rule['State']='ENABLED'
    for name,value in {'version.stdout':version,'show-approved.stdout':show,
        'canonical-archived.stdout':post,'canonical-current.stdout':post,
        'identity.stdout':json.loads((pf/'identity.stdout').read_text()),
        'state-head-before.stdout':head,'state-head-after.stdout':head,'state-old-version.stdout':ctx['head'],
        'state-current.stdout':after,'rule.stdout':rule,'targets.stdout':json.loads((pf/'targets.stdout').read_text())}.items():
        write(folder,name,value)
    j={'source_commit':r.RECOVERY_COMMIT,'scope':r.rec.SCOPE,'owner_approved':True,
        'aws_reads':6,'state_pulls':1,'apply_evidence':applied.name,'apply_manifest_sha256':r.p.digest((applied/'checksums.txt').read_bytes()),
        'plan_evidence':pf.name,'plan_manifest_sha256':r.p.digest((pf/'checksums.txt').read_bytes()),
        'candidate_sha256':r.p.digest(candidate),'approved_at_utc':(stamp+timedelta(seconds=10)).isoformat(),
        'observed_at_utc':(stamp+timedelta(minutes=1)).isoformat(),'managed':80,'existing_noops':79,'update_count':1,
        **{k:True for k in ('legacy_mirror_verified','state_verified','rule_enabled_verified')},
        **{k:False for k in ('source_reconciled','final_noop','formal_acceptance','aws_mutations','apply_attempted','event_published')}}
    write(folder,'results.json',j);manifest(folder)
    return folder,j,ctx,plan,attempt,stamp+timedelta(minutes=2)

class ActivationFinalTests(unittest.TestCase):
    def test_only_exact_single_flag_source_change(self):
        _,_,_,source=fixture();raw=(json.dumps(source,indent=2)+'\n').encode();candidate=r.ep.candidate_source(raw)
        reconciled=(Path(__file__).resolve().parents[1]/'terraform/workload'/r.g.FILE).read_bytes()
        self.assertEqual(reconciled.count(b'"retention_in_days": 365,'),1)
        current=reconciled.replace(b'"retention_in_days": 365,',b'"retention_in_days": 7,')
        self.assertEqual(current,candidate)
        r.ep.r.verify_tracked_source(raw,current,activation_reconciled=True)
        r.ep.r.verify_tracked_source(raw,raw)
        for bad in (raw,candidate+b' ',candidate.replace(b'"retention_in_days": 7',b'"retention_in_days": 8')):
            with self.assertRaises(ValueError):r.ep.r.verify_tracked_source(raw,bad,activation_reconciled=True)
        with self.assertRaises(ValueError):r.ep.r.verify_tracked_source(raw,candidate)

    def test_completed_recovery_and_exact_journal(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder,j,ctx,plan,attempt,now=recovered_fixture(root)
            self.assertEqual(r.recovery_archive(folder,root,ctx,plan,attempt,now)[2],j)
            for k,value in [('owner_approved',False),('state_verified',False),('rule_enabled_verified',False),
                ('aws_mutations',True),('aws_reads',7),('managed',79),('state_pulls',2)]:
                write(folder,'results.json',{**j,k:value});manifest(folder)
                with self.assertRaises(ValueError):r.recovery_archive(folder,root,ctx,plan,attempt,now)
            write(folder,'results.json',j);manifest(folder)
            (root/r.rec.MARKER).write_text('other')
            with self.assertRaises(ValueError):r.recovery_archive(folder,root,ctx,plan,attempt,now)

    def test_reject_recovered_rule_or_target_or_state_version_change(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder,j,ctx,plan,attempt,now=recovered_fixture(root)
            for label,key,value in [('rule','State','DISABLED'),('targets','Targets',[]),
                    ('state-head-after','VersionId','other'),('state-current','serial',999)]:
                old=json.loads((folder/(label+'.stdout')).read_text())
                write(folder,label+'.stdout',{**old,key:value});manifest(folder)
                with self.assertRaises(ValueError):r.recovery_archive(folder,root,ctx,plan,attempt,now)
                write(folder,label+'.stdout',old);manifest(folder)

    def test_final_noop_enabled_state_and_no_new_waiver(self):
        _,_,plan,_,canonical=legacy_fixture();_,_,inputs,_=fixture()
        vals=r.l.state_values(canonical)
        for row in plan['resource_changes']:
            addr=row['address']
            if addr in r.g.NEW:row['change']={'before':deepcopy(vals[addr]),'after':deepcopy(vals[addr]),'actions':['no-op'],'after_unknown':{}}
        self.assertEqual(r.l.verify_noop(plan,canonical,inputs,SUB,ATTRS),[])
        addr=r.ep.RULE_ADDRESS
        for k,v in [('state','DISABLED'),('is_enabled',False)]:
            bad=deepcopy(plan);r.w.managed(bad)[addr]['after'][k]=v
            with self.assertRaises(ValueError):r.l.verify_noop(bad,canonical,inputs,SUB,ATTRS)
        bad=deepcopy(plan);r.w.managed(bad)[addr]['actions']=['update']
        with self.assertRaises(ValueError):r.l.verify_noop(bad,canonical,inputs,SUB,ATTRS)

    def test_readonly_scope_expiry_and_attempt_guard(self):
        end=r.a.a.utc(r.SCOPE['review_deadline_utc'])
        r.time_gate(end-timedelta(minutes=11),start=True)
        with self.assertRaises(ValueError):r.time_gate(end-timedelta(minutes=9),start=True)
        with self.assertRaises(ValueError):r.time_gate(end+timedelta(seconds=1))
        self.assertEqual((r.SCOPE['max_direct_reads'],r.SCOPE['state_pulls'],r.SCOPE['managed_noops']),(3,2,80))
        self.assertTrue(all(r.SCOPE[k] is False for k in ('apply','publish_event','deploy_application','project2')))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);r.no_attempt(root);(root/r.MARKER).write_text('old')
            with self.assertRaises(ValueError):r.no_attempt(root)
