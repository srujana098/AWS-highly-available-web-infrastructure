import runpy
"""Exact applied CloudTrail reconciliation, archived activation and read-only no-op tests."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

from test_stage7_cloudtrail_enable_plan import activation
from test_stage7_monitoring_apply import write,manifest,HEAD,KEY,OWNER

spec=importlib.util.spec_from_file_location('cloudtrail_enable_final',Path(__file__).resolve().parents[1]/'verify/stage7-cloudtrail-enable-final-review.py')
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)

def post_fixture(*,persist_mirror=True):
    plan,ctx,live=activation();before=ctx['state'];after=deepcopy(before);after['serial']+=1
    canonical=deepcopy(ctx['canonical'])
    for row in canonical['values']['root_module']['resources']:
        if row['address'] in f.w.managed(plan) and (persist_mirror or row['address']==f.ep.TRAIL):
            row['values']=deepcopy(f.w.managed(plan)[row['address']]['after'])
    f.ea.verify_post(before,after,plan,ctx['canonical'],canonical)
    final=deepcopy(plan);trail=f.w.managed(final)[f.ep.TRAIL]
    trail['actions']=['no-op'];trail['before']=deepcopy(trail['after'])
    next(x for x in final['prior_state']['values']['root_module']['resources'] if x['address']==f.ep.TRAIL)['values']=deepcopy(trail['after'])
    if persist_mirror:final['resource_drift']=[]
    live['trail-status']['IsLogging']=True
    return final,{**ctx,'canonical':canonical,'activation_plan':(None,None,None,plan)},live

class FinalReviewTests(unittest.TestCase):
    def test_exact_enabled_source(self):
        repo=Path(__file__).resolve().parents[2];raw=(json.dumps(f.cp.candidate(),indent=2)+'\n').encode()
        self.assertEqual((repo/f.REL).read_bytes(),runpy.run_path(str(Path(__file__).resolve().parents[1]/"verify/stage7-audit-notification-plan.py"))["candidate_source"](runpy.run_path(str(Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-cloudwatch-plan.py"))["candidate_source"](runpy.run_path(str(Path(__file__).resolve().parents[1]/"verify/stage7-cloudtrail-multiregion-corrected-plan.py"))["candidate_source"](f.ep.candidate_source(raw)))))
        self.assertEqual(f.ep.candidate_source(raw),raw.replace(b'"enable_logging": false',b'"enable_logging": true'))

    def test_final_noop_persisted_and_unpersisted_mirror(self):
        for persist in (True,False):
            show,ctx,live=post_fixture(persist_mirror=persist)
            fields=f.verify_final_noop(show,ctx,live)['bucket_mirror_fields']
            self.assertEqual(fields,[] if persist else sorted(f.ep.rec.FIELDS))
            for mutate in (
                lambda x:f.w.managed(x)[f.ep.TRAIL].update(actions=['update']),
                lambda x:f.w.managed(x)[f.ep.TRAIL]['after'].update(enable_logging=False),
                lambda x:f.w.managed(x)[f.ep.rec.BUCKET]['after'].update(force_destroy=True),
                lambda x:x['variables'][f.cp.VAR].update(value='unrelated'),
                lambda x:f.w.managed(x)['aws_kms_key.'+f.cp.NAME]['after'].update(enable_key_rotation=False),
            ):
                bad=deepcopy(show);mutate(bad)
                with self.assertRaises(ValueError):f.verify_final_noop(bad,ctx,live)
            live['trail-status']['IsLogging']=False
            with self.assertRaises(ValueError):f.verify_final_noop(show,ctx,live)

    def test_completed_exact_apply_archive(self):
        plan,ctx,live=activation();before=ctx['state'];after=deepcopy(before);after['serial']+=1
        canonical=deepcopy(ctx['canonical'])
        for row in canonical['values']['root_module']['resources']:
            if row['address'] in f.w.managed(plan):row['values']=deepcopy(f.w.managed(plan)[row['address']]['after'])
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);original=root/f.ea.PLAN_NAME;original.mkdir()
            end=f.ep.utc(f.DEADLINE);now=end-timedelta(minutes=5);approved=now-timedelta(minutes=10)
            stamp=approved+timedelta(minutes=3);pstamp=approved-timedelta(minutes=5)
            plan['timestamp']=pstamp.isoformat()
            ver={'terraform_version':'1.17.2','provider_selections':{f.cp.PROVIDER:'6.75.0'}}
            write(original,'version.stdout',ver)
            saved=original/'cloudtrail-enablement.tfplan';saved.write_bytes(b'fixture saved plan');os.utime(saved,(pstamp.timestamp(),pstamp.timestamp()))
            manifest(original);pm=f.p.m.native.complete_manifest(original)
            pj={'observed_at_utc':(pstamp+timedelta(minutes=1)).isoformat()}
            ctx.update(head=HEAD,key=KEY,owner={**OWNER,'Account':ctx['account']},live=live)
            raw=(json.dumps(f.cp.candidate(),indent=2)+'\n').encode();candidate=f.ep.candidate_source(raw)
            folder=root/f.APPLY_NAME;folder.mkdir();(root/f.ea.MARKER).write_text(folder.name+'\n')
            for label in f.LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n');(folder/'workspace.stdout').write_text('default\n')
            (folder/'candidate-cloudtrail.tf.json').write_bytes(candidate)
            (folder/'approved-cloudtrail-enablement.tfplan').write_bytes(saved.read_bytes())
            (folder/'apply.stdout').write_text('Apply complete! Resources: 0 added, 1 changed, 0 destroyed.\n')
            newhead={**HEAD,'VersionId':'enabled-cloudtrail-version'}
            afterlive=deepcopy(live);afterlive['trail-status']['IsLogging']=True
            for label,obj in {'version':ver,'canonical-before':ctx['canonical'],'show-approved':plan,'identity':ctx['owner'],
                'state-head-before':HEAD,'state-old-version':HEAD,'state-head-after':newhead,'state-before':before,
                'state-after':after,'canonical-after':canonical,
                **{x+'-before':live[x] for x in f.ea.TRAIL_LABELS},**{x+'-after':afterlive[x] for x in f.ea.TRAIL_LABELS}}.items():
                write(folder,label+'.stdout',obj)
            write(folder,'approved-workload.tfvars.json',ctx['inputs'])
            j={'source_commit':f.APPLY_COMMIT,'scope':f.ea.SCOPE,'owner_approved':True,'plan_evidence':original.name,
                'plan_manifest_sha256':f.p.digest((original/'checksums.txt').read_bytes()),'plan_sha256':pm[saved.name],
                'candidate_sha256':f.p.digest(candidate),'aws_reads':12,'state_pulls':2,'managed':90,'existing_noops':89,'update_count':1,
                'approved_at_utc':approved.isoformat(),'observed_at_utc':stamp.isoformat(),
                **{k:True for k in ('apply_attempted','apply_returned_zero','apply_succeeded','state_verified','logging_enabled_verified')},
                **{k:False for k in ('source_reconciled','final_noop','data_event_test','formal_acceptance')}}
            write(folder,'results.json',j);manifest(folder)
            bundle=(original,pm,pj,plan,candidate,live)
            self.assertEqual(f.applied_archive(folder,root,ctx,bundle,now)[2],j)
            for key,val in [('state_verified',False),('logging_enabled_verified',False),('existing_noops',88),('apply_succeeded',False)]:
                write(folder,'results.json',{**j,key:val});manifest(folder)
                with self.assertRaises(ValueError):f.applied_archive(folder,root,ctx,bundle,now)

    def test_final_scope(self):
        end=f.ep.utc(f.DEADLINE);f.time_gate(end-timedelta(minutes=11),start=True)
        with self.assertRaises(ValueError):f.time_gate(end-timedelta(minutes=9),start=True)
        self.assertTrue(all(f.SCOPE[k] is False for k in ('apply','data_event_test','deploy_application','project2')))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);f.no_attempt(root);(root/f.MARKER).write_text('attempt')
            with self.assertRaises(ValueError):f.no_attempt(root)

if __name__=='__main__':unittest.main()
