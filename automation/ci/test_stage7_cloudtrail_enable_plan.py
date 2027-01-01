"""Exact one-flag CloudTrail activation plan and recovery-chain tests."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_cloudtrail_live_recovery import fixture
from test_stage7_monitoring_apply import write,manifest,HEAD,KEY,OWNER

spec=importlib.util.spec_from_file_location('cloudtrail_enable_plan',Path(__file__).resolve().parents[1]/'verify/stage7-cloudtrail-enable-plan.py')
e=importlib.util.module_from_spec(spec);spec.loader.exec_module(e)

def activation():
    show,ctx,live=fixture();row=e.w.managed(show)[e.TRAIL];row['actions']=['update'];row['after']['enable_logging']=True
    next(x for x in show['planned_values']['root_module']['resources'] if x['address']==e.TRAIL)['values']['enable_logging']=True
    return show,ctx,live

class ActivationPlanTests(unittest.TestCase):
    def test_exact_candidate(self):
        raw=(json.dumps(e.cp.candidate(),indent=2)+'\n').encode()
        new=e.candidate_source(raw)
        self.assertEqual(new,raw.replace(b'"enable_logging": false',b'"enable_logging": true'))
        with self.assertRaises(ValueError):e.candidate_source(new)

    def test_exact_one_update(self):
        show,ctx,live=activation()
        self.assertEqual(e.verify_plan(show,ctx,live)['bucket_mirror_fields'],sorted(e.rec.FIELDS))
        self.assertEqual(sum(c['actions']==['no-op'] for c in e.w.managed(show).values()),89)
        for mutate in (
            lambda x:e.w.managed(x)[e.TRAIL].update(actions=['delete','create']),
            lambda x:e.w.managed(x)[e.TRAIL]['after'].update(enable_logging=False),
            lambda x:e.w.managed(x)[e.TRAIL]['after'].update(is_multi_region_trail=True),
            lambda x:e.w.managed(x)[e.rec.BUCKET].update(actions=['update']),
            lambda x:e.w.managed(x)['aws_kms_key.'+e.cp.NAME]['after'].update(enable_key_rotation=False),
            lambda x:x['planned_values']['root_module']['resources'].clear(),
            lambda x:x.update(applyable=False),
            lambda x:x['variables'][e.cp.VAR].update(value='unrelated'),
        ):
            bad=deepcopy(show);mutate(bad)
            with self.assertRaises(ValueError):e.verify_plan(bad,ctx,live)
        live['trail-status']['IsLogging']=True
        with self.assertRaises(ValueError):e.verify_plan(show,ctx,live)

    def test_completed_recovery_archive(self):
        show,ctx,live=fixture()
        review=e.rec.verify_reviewed_noop(show,ctx,live)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);original=root/e.rec.NAME;original.mkdir()
            end=e.utc(e.r.DEADLINE)
            prior={'observed_at_utc':(end-timedelta(minutes=10)).isoformat()}
            version={'terraform_version':'1.17.2','provider_selections':{e.cp.PROVIDER:'6.75.0'}}
            write(original,'version.stdout',version);manifest(original)
            mf=e.p.m.native.complete_manifest(original)
            ctx.update(head=HEAD,key=KEY,owner={**OWNER,'Account':ctx['account']})
            folder=root/e.RECOVERY;folder.mkdir();(root/e.rec.MARKER).write_text(folder.name+'\n')
            for label in e.REC_LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (folder/'workspace.stdout').write_text('default\n')
            for label,obj in {'version':version,'show':show,'identity':ctx['owner'],'state-head-before':HEAD,
                'state-head-after':HEAD,'state-current':ctx['state']}.items():write(folder,label+'.stdout',obj)
            j={'source_commit':e.RECOVERY_COMMIT,'scope':e.rec.SCOPE,'owner_approved':True,
                'review_evidence':original.name,'review_manifest_sha256':e.p.digest((original/'checksums.txt').read_bytes()),
                'reviewed_metadata_drift':review,'aws_reads':3,'state_pulls':1,'managed_noops':90,
                'approved_at_utc':(end-timedelta(minutes=8)).isoformat(),'observed_at_utc':(end-timedelta(minutes=7)).isoformat(),
                **{k:True for k in ('source_reconciled','live_configuration_verified','final_noop','state_unchanged_verified')},
                **{k:False for k in ('apply_attempted','aws_mutations','logging_enabled','data_event_test','formal_acceptance')}}
            write(folder,'results.json',j);manifest(folder)
            self.assertEqual(e.completed_recovery(folder,root,ctx,(original,mf,prior,show,review),end)[2],j)
            for key,value in [('state_unchanged_verified',False),('managed_noops',89),('aws_reads',4),('logging_enabled',True)]:
                write(folder,'results.json',{**j,key:value});manifest(folder)
                with self.assertRaises(ValueError):e.completed_recovery(folder,root,ctx,(original,mf,prior,show,review),end)

    def test_scope_expiry_and_attempt(self):
        end=e.utc(e.DEADLINE)
        e.time_gate(end-timedelta(minutes=11),start=True)
        with self.assertRaises(ValueError):e.time_gate(end-timedelta(minutes=9),start=True)
        with self.assertRaises(ValueError):e.time_gate(end,end-timedelta(hours=2))
        self.assertTrue(all(e.SCOPE[k] is False for k in ('apply','enable_logging','data_event_test','deploy_application','project2')))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);e.no_attempt(root);(root/e.MARKER).write_text('attempt')
            with self.assertRaises(ValueError):e.no_attempt(root)

if __name__=='__main__':unittest.main()
