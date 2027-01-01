"""Bounded, read-only retry of the exact S3 GetBucketVersioning transport timeout."""
from datetime import timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_stage7_eventbridge_reconcile import applied_fixture
from test_stage7_eventbridge_apply import proposal
from test_stage7_monitoring_apply import OWNER,HEAD,KEY,TOPIC,write,manifest
from test_stage7_monitoring_enable_plan import SUB,ATTRS
from test_stage7_monitoring_plan import A

spec=importlib.util.spec_from_file_location('live_retry',Path(__file__).resolve().parents[1]/'verify/stage7-eventbridge-live-retry.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

def gate_fixture():
    now=r.a.a.utc(r.l.REVIEW_AUTHORIZATION['approved_at_utc'])+timedelta(minutes=12)
    gate={'owner_approved':True,'scope':'one-project1-eventbridge-read-only-noop-timeout-retry',
        'interrupted_evidence':r.INTERRUPTED,'interrupted_commit':r.INTERRUPTED_COMMIT,
        'original_review':r.l.REVIEW_AUTHORIZATION,'limit_inr':4000,'max_direct_reads':3,'managed_noops':80,'parallelism':4,
        'approved_at_utc':now.isoformat(),'review_deadline_utc':(now+timedelta(hours=1)).isoformat(),
        **{k:False for k in ('apply_authorized','activate_rule','publish_event','deploy_application','project2')}}
    return gate,now

def diagnostic(bucket):
    return ("Error: reading S3 Bucket Versioning ("+bucket+"): timeout while waiting for state to become "
        "'Enabled, Suspended, Disabled' (last state: 'Enabled', timeout: 2m0s): operation error S3: GetBucketVersioning, "
        "https response error StatusCode: 0, RequestID: , HostID: , canceled, context deadline exceeded\n")

def failed_fixture(root):
    applied,j,args=applied_fixture(root)
    canonical=json.loads((applied/'canonical-after.stdout').read_text())
    replacements={'aws_example.old4':'aws_s3_bucket.access_logs','aws_example.old5':'aws_s3_bucket_versioning.access_logs'}
    for row in canonical['values']['root_module']['resources']:
        if row['address'] in replacements:row['address']=replacements[row['address']]
    items=r.l.state_values(canonical);bucket='project1-web-logs-synthetic'
    items['aws_s3_bucket.access_logs']['bucket']=bucket
    items['aws_s3_bucket_versioning.access_logs'].update(bucket=bucket,versioning_configuration=[{'status':'Enabled'}])
    after=json.loads((applied/'state-after.stdout').read_text())
    source=r.g.candidate(proposal(),A);raw=(json.dumps(source,indent=2)+'\n').encode()
    kid=items['aws_kms_key.'+r.g.NAME]['key_id'];key=items['aws_kms_key.'+r.g.NAME]
    log=items['aws_cloudwatch_log_group.'+r.g.NAME];lp=items['aws_cloudwatch_log_resource_policy.'+r.g.NAME]
    target=r.g.expected_fields(source,A)['aws_cloudwatch_event_target.'+r.g.NAME]
    head=json.loads((applied/'state-head-after.stdout').read_text())
    ctx={'canonical':canonical,'state':after,'head':head,'key':KEY,'account':A,'owner':OWNER,
        'folder':applied,'inputs':json.loads((applied/'approved-workload.tfvars.json').read_text()),
        'source':source,'raw':raw,'kid':kid,'sub':SUB,'subscription_attributes':ATTRS}
    folder=root/r.INTERRUPTED;folder.mkdir();(root/r.l.MARKER).write_text(folder.name+'\n')
    labels=('version','workspace','validate','canonical-after','identity','state-head-before','state-before',
        'rule','targets','key-alias','key-rotation','key-policy','log-group','log-policy','plan')
    for label in labels:
        for suf in ('.stdout','.stderr'):(folder/(label+suf)).write_bytes(b'')
    for name in ('terraform-cli.tfrc','approved-workload.tfvars.json','version.stdout','workspace.stdout','identity.stdout'):
        (folder/name).write_bytes((applied/name).read_bytes())
    (folder/'eventbridge-noop.tfplan').write_bytes(b'opaque errored plan never decoded or reused')
    (folder/'plan.stderr').write_text(diagnostic(bucket))
    for name,val in {'validate.stdout':{'valid':True,'error_count':0,'warning_count':0},
        'canonical-after.stdout':canonical,'state-head-before.stdout':head,'state-before.stdout':after,
        'rule.stdout':json.loads((applied/'rule-after.stdout').read_text()),
        'targets.stdout':{'Targets':[{'Id':target['target_id'],'Arn':target['arn']}]},
        'key-alias.stdout':{'KeyMetadata':{'KeyId':kid,'Arn':key['arn'],'AWSAccountId':A,'KeyManager':'CUSTOMER',
            'Enabled':True,'KeyState':'Enabled','KeyUsage':'ENCRYPT_DECRYPT','Description':key['description'],
            'Origin':'AWS_KMS','KeySpec':'SYMMETRIC_DEFAULT','MultiRegion':False}},
        'key-rotation.stdout':{'KeyId':kid,'KeyRotationEnabled':True},'key-policy.stdout':{'Policy':key['policy']},
        'log-group.stdout':{'logGroups':[{'logGroupName':log['name'],'arn':log['arn']+':*','retentionInDays':7,'kmsKeyId':log['kms_key_id']}]},
        'log-policy.stdout':{'resourcePolicies':[{'resourceArn':log['arn'],'policyScope':'RESOURCE','revisionId':'revision',
            'policyDocument':lp['policy_document']}]}}.items():write(folder,name,val)
    stamp=r.a.a.utc(r.l.REVIEW_AUTHORIZATION['approved_at_utc'])+timedelta(minutes=5)
    journal={'source_commit':r.INTERRUPTED_COMMIT,'authorization':r.l.REVIEW_AUTHORIZATION,
        'source_candidate_sha256':r.p.digest(raw),'apply_evidence':applied.name,
        'apply_manifest_sha256':r.p.digest((applied/'checksums.txt').read_bytes()),'aws_reads':9,
        'source_reconciled':True,'live_configuration_verified':True,'observed_at_utc':stamp.isoformat(),
        **{k:False for k in ('state_unchanged_verified','final_noop','rule_enabled','event_published','aws_mutations','formal_acceptance','delivery_verified')}}
    write(folder,'results.json',journal);manifest(folder)
    return folder,journal,ctx,stamp+timedelta(minutes=1)

class LiveRetryTests(unittest.TestCase):
    def test_actual_owner_retry_authorization(self):
        gate=r.RETRY_AUTHORIZATION
        now=r.a.a.utc(gate['approved_at_utc'])
        self.assertEqual(r.cost_gate(gate,now,start=True),(3850,150))
        self.assertEqual(r.a.a.utc(gate['review_deadline_utc'])-now,timedelta(hours=1))
        with self.assertRaises(ValueError):
            r.cost_gate(gate,r.a.a.utc(gate['review_deadline_utc'])+timedelta(seconds=1))

    def test_independent_exact_retry(self):
        gate,now=gate_fixture()
        with patch.object(r,'RETRY_AUTHORIZATION',None):
            with self.assertRaises(ValueError):r.cost_gate(gate,now)
        with patch.object(r,'RETRY_AUTHORIZATION',gate):
            self.assertEqual(r.cost_gate(gate,now,start=True),(3850,150))
            for k,val in [('apply_authorized',True),('activate_rule',True),('publish_event',True),('project2',True),
                          ('parallelism',10),('max_direct_reads',4),('limit_inr',8000)]:
                with self.assertRaises(ValueError):r.cost_gate({**gate,k:val},now)
            with self.assertRaises(ValueError):r.cost_gate(gate,now+timedelta(minutes=51),start=True)

    def test_exact_interrupted_archive_and_diagnostic(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder,j,ctx,now=failed_fixture(root)
            before=(folder/'eventbridge-noop.tfplan').read_bytes()
            self.assertEqual(r.interrupted_archive(folder,root,ctx,now)[0],folder)
            self.assertEqual((folder/'eventbridge-noop.tfplan').read_bytes(),before)
            msg=diagnostic('project1-web-logs-synthetic')
            for bad in (msg+'Error: another error\n',msg.replace('last state: \'Enabled\'','last state: \'Suspended\''),
                        msg.replace('project1-web-logs-synthetic','project1-web-logs-other')):
                with self.assertRaises(ValueError):r.verify_timeout(bad,'',ctx['canonical'])
            with self.assertRaises(ValueError):r.verify_timeout(msg,'Plan: 0 to add, 1 to change, 0 to destroy',ctx['canonical'])
            (folder/'eventbridge-noop.tfplan').unlink();manifest(folder)
            with self.assertRaises(ValueError):r.interrupted_archive(folder,root,ctx,now)

    def test_incomplete_or_modified_evidence_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder,j,ctx,now=failed_fixture(root)
            for k,val in [('live_configuration_verified',False),('aws_reads',10),('final_noop',True),('aws_mutations',True)]:
                write(folder,'results.json',{**j,k:val});manifest(folder)
                with self.assertRaises(ValueError):r.interrupted_archive(folder,root,ctx,now)
            write(folder,'results.json',j);manifest(folder)
            (root/r.l.MARKER).write_text('other')
            with self.assertRaises(ValueError):r.interrupted_archive(folder,root,ctx,now)
