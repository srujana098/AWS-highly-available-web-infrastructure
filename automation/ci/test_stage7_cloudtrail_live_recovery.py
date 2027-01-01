"""Offline narrow CloudTrail S3 computed mirror recovery tests."""
from copy import deepcopy
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_cloudtrail_live_review import context_fixture,live_rows
from test_stage7_monitoring_apply import write,manifest,HEAD,KEY,OWNER

spec=importlib.util.spec_from_file_location('cloudtrail_recovery',Path(__file__).resolve().parents[1]/'verify/stage7-cloudtrail-live-recovery.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def fixture():
    *_,show,ctx,canonical=context_fixture()
    vals=r.ca.canonical_values(canonical)
    old=vals[r.BUCKET]
    old.update(lifecycle_rule=[],policy='',server_side_encryption_configuration=[{'rule':[{'apply_server_side_encryption_by_default':[{'sse_algorithm':'AES256','kms_master_key_id':''}]}]}],
        versioning=[{'enabled':False,'mfa_delete':False}])
    live=live_rows(ctx)
    new={**deepcopy(old),'lifecycle_rule':[{'id':'project1-audit-retention','enabled':True,'prefix':'','tags':{},
        'abort_incomplete_multipart_upload_days':7,'expiration':[{'date':'','days':30,'expired_object_delete_marker':False}],
        'noncurrent_version_expiration':[{'days':30}],'transition':[],'noncurrent_version_transition':[]}],
        'policy':live['sink-policy']['Policy'],'server_side_encryption_configuration':[{'rule':[{'bucket_key_enabled':False,
        'apply_server_side_encryption_by_default':[{'sse_algorithm':'aws:kms','kms_master_key_id':ctx['cloudtrail_keyarn']}]}]}],
        'versioning':[{'enabled':True,'mfa_delete':False}]}
    for row in show['resource_changes']:
        if row['address'] in r.cp.NEW:
            val=new if row['address']==r.BUCKET else vals[row['address']]
            row['change']={'actions':['no-op'],'before':deepcopy(val),'after':deepcopy(val),'after_unknown':{}}
    roots=deepcopy(canonical['values'])
    next(x for x in roots['root_module']['resources'] if x['address']==r.BUCKET)['values']=deepcopy(new)
    show.update(prior_state={'values':deepcopy(roots)},planned_values=deepcopy(roots),
        resource_drift=[{'address':r.BUCKET,'mode':'managed','change':{'actions':['update'],'before':deepcopy(old),'after':deepcopy(new)}}])
    return show,ctx,live

class RecoveryTests(unittest.TestCase):
    def test_exact_mirror(self):
        show,ctx,live=fixture()
        self.assertEqual(r.verify_reviewed_noop(show,ctx,live)['bucket_mirror_fields'],sorted(r.FIELDS))
        self.assertEqual(r.verify_reviewed_noop({**show,'resource_drift':[]},ctx,live)['bucket_mirror_fields'],sorted(r.FIELDS))

    def test_deliberate_rejections(self):
        for mutate in (
            lambda x:r.w.managed(x)[r.BUCKET].update(actions=['update']),
            lambda x:r.w.managed(x)[r.BUCKET]['after'].update(force_destroy=True),
            lambda x:r.w.managed(x)[r.BUCKET]['before']['versioning'][0].update(enabled=False),
            lambda x:r.w.managed(x)[r.BUCKET]['before']['lifecycle_rule'][0]['expiration'][0].update(days=31),
            lambda x:r.w.managed(x)[r.BUCKET]['before'].update(policy='{}'),
            lambda x:r.w.managed(x)[r.BUCKET]['before']['server_side_encryption_configuration'][0]['rule'][0].update(bucket_key_enabled=True),
            lambda x:x['resource_drift'].append(deepcopy(x['resource_drift'][0])),
            lambda x:x['resource_drift'][0]['change']['before'].update(force_destroy=True),
            lambda x:x['prior_state']['values']['root_module']['resources'].clear(),
            lambda x:r.w.managed(x)['aws_cloudtrail.'+r.cp.TRAIL_NAME].update(actions=['update']),
        ):
            show,ctx,live=fixture();mutate(show)
            with self.assertRaises(ValueError):r.verify_reviewed_noop(show,ctx,live)

    def test_exact_legacy_security_not_just_action_counts(self):
        show,ctx,live=fixture();value=r.w.managed(show)[r.BUCKET]['before']
        r.exact_legacy(value,ctx,live)
        for mutate in (
            lambda x:x['lifecycle_rule'][0].update(prefix='other/'),
            lambda x:x['lifecycle_rule'][0].update(transition=[{}]),
            lambda x:x['lifecycle_rule'][0]['noncurrent_version_expiration'][0].update(days=60),
            lambda x:x['versioning'][0].update(enabled=False),
            lambda x:x.update(policy='{}'),
            lambda x:x['server_side_encryption_configuration'][0]['rule'][0]['apply_server_side_encryption_by_default'][0].update(kms_master_key_id='other'),
        ):
            bad=deepcopy(value);mutate(bad)
            with self.assertRaises(ValueError):r.exact_legacy(bad,ctx,live)
        live['sink-policy-status']['PolicyStatus']['IsPublic']=True
        with self.assertRaises(ValueError):r.verify_reviewed_noop(show,ctx,live)

    def test_exact_archived_review(self):
        show,ctx,live=fixture()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);applied=root/'stage7-cloudtrail-apply-fixture';applied.mkdir()
            now=r.r.a.a.utc(r.r.DEADLINE)-timedelta(minutes=5)
            approval=now-timedelta(minutes=10);stamp=approval+timedelta(minutes=4)
            version={'terraform_version':'1.17.2','provider_selections':{r.cp.PROVIDER:'6.75.0'}}
            write(applied,'results.json',{'observed_at_utc':(approval-timedelta(minutes=1)).isoformat()})
            write(applied,'version.stdout',version);manifest(applied)
            ctx.update(applied=applied,archives=((applied,r.p.m.native.complete_manifest(applied)),),
                cloudtrail_raw=b'fixture',head=HEAD,key=KEY,owner={**OWNER,'Account':ctx['account']})
            folder=root/r.NAME;folder.mkdir();(root/r.r.MARKER).write_text(folder.name+'\n')
            for label in r.LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n')
            (folder/'workspace.stdout').write_text('default\n')
            (folder/'plan.stdout').write_text('No changes. Your infrastructure matches the configuration.\n')
            (folder/'cloudtrail-disabled-noop.tfplan').write_bytes(b'synthetic saved binary')
            show['timestamp']=(approval+timedelta(minutes=1)).isoformat()
            for label,obj in {'version':version,'validate':{'valid':True,'error_count':0,'warning_count':0},
                'canonical-after':ctx['canonical'],'identity':ctx['owner'],'state-head-before':HEAD,
                'state-before':ctx['state'],'show':show,**live}.items():
                write(folder,label+'.stdout',obj)
            write(folder,'approved-workload.tfvars.json',ctx['inputs'])
            j={'source_commit':r.COMMIT,'scope':r.r.SCOPE,'owner_approved':True,
                'apply_evidence':applied.name,'apply_manifest_sha256':r.p.digest((applied/'checksums.txt').read_bytes()),
                'archives':{applied.name:r.p.digest((applied/'checksums.txt').read_bytes())},
                'source_candidate_sha256':r.p.digest(ctx['cloudtrail_raw']),
                'approved_at_utc':approval.isoformat(),'observed_at_utc':stamp.isoformat(),
                'source_reconciled':True,'live_configuration_verified':True,'aws_reads':20,'state_pulls':1,
                **{k:False for k in ('final_noop','state_unchanged_verified','apply_attempted','aws_mutations','logging_enabled','data_event_test','formal_acceptance')}}
            write(folder,'results.json',j);manifest(folder)
            self.assertEqual(r.archived_review(folder,root,ctx,now)[4]['bucket_mirror_fields'],sorted(r.FIELDS))
            write(folder,'results.json',{**j,'state_pulls':2});manifest(folder)
            with self.assertRaises(ValueError):r.archived_review(folder,root,ctx,now)

    def test_no_retry(self):
        with tempfile.TemporaryDirectory() as root:
            root=Path(root);r.no_attempt(root)
            (root/r.MARKER).write_text('attempt')
            with self.assertRaises(ValueError):r.no_attempt(root)

if __name__=='__main__':unittest.main()
