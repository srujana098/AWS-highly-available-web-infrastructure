"""Bounded CloudTrail object selection, encrypted log decode, event scope and archive checks."""
from copy import deepcopy
from datetime import timedelta
import gzip
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_cloudtrail_enable_final_review import post_fixture
from test_stage7_monitoring_apply import write,manifest,HEAD,KEY,OWNER

spec=importlib.util.spec_from_file_location('ct_delivery',Path(__file__).resolve().parents[1]/'verify/stage7-cloudtrail-delivery-review.py')
x=importlib.util.module_from_spec(spec);spec.loader.exec_module(x)

def event_fixture(ctx,stamp,*,state=True):
    bucket=ctx['bucket'] if state else ctx['log']
    key=x.p.STATE_PATH if state else 'web/AWSLogs/'+ctx['account']+'/example.log.gz'
    return {'eventSource':'s3.amazonaws.com','eventCategory':'Data','recipientAccountId':ctx['account'],
        'awsRegion':x.p.REGION,'requestParameters':{'bucketName':bucket,'key':key},
        'userIdentity':{'accountId':ctx['account'],'arn':ctx['owner']['Arn']},
        'eventName':'GetObject' if state else 'PutObject','readOnly':state,'eventTime':stamp.isoformat(),
        'eventID':'01234567-89ab-cdef-0123-456789abcdef','resources':[{'type':'AWS::S3::Object','ARN':'arn:aws:s3:::'+bucket+'/'+key}]}

class DeliveryTests(unittest.TestCase):
    def test_exact_matching_and_privacy(self):
        _,ctx,_=post_fixture();ctx['owner']={**OWNER,'Account':ctx['account']}
        now=x.ep.utc('2027-01-01T17:00:00+00:00');stamp=now-timedelta(minutes=10);early=now-timedelta(minutes=20)
        state=event_fixture(ctx,stamp);log=event_fixture(ctx,stamp,state=False)
        self.assertEqual({z['source'] for z in x.matches([state,log],ctx,early,now)},{'state-bucket','access-log-bucket'})
        self.assertNotIn(ctx['bucket'],json.dumps(x.matches([state],ctx,early,now)))
        for mutate in (
            lambda z:z.update(eventCategory='Management'),lambda z:z.update(awsRegion='other'),
            lambda z:z.update(eventName='PutObject'),lambda z:z.update(errorCode='AccessDenied'),
            lambda z:z['requestParameters'].update(key='another-object'),lambda z:z['userIdentity'].update(arn='other'),
            lambda z:z.update(eventTime=(early-timedelta(seconds=1)).isoformat()),lambda z:z.update(resources=[]),
            lambda z:z.update(recipientAccountId='000000000000'),
        ):
            bad=deepcopy(state);mutate(bad);self.assertEqual(x.matches([bad],ctx,early,now),[])
        log['requestParameters']['key']='other/log';self.assertEqual(x.matches([log],ctx,early,now),[])

    def test_bounded_list(self):
        _,ctx,_=post_fixture();now=x.ep.utc('2027-01-01T17:00:00+00:00');start=now-timedelta(minutes=20)
        account=ctx['account'];prefix=x.prefix_for(account,start)
        key=prefix+account+'_CloudTrail_us-east-1_20270101T1650Z_abCD123.json.gz'
        row={'Key':key,'Size':321,'ETag':'"'+'a'*32+'"','StorageClass':'STANDARD'}
        result={'Prefix':prefix,'IsTruncated':False,'KeyCount':1,'Contents':[row]}
        self.assertEqual(x.select_logs(result,account,start,now)[0][:3],(key,321,row['ETag']))
        newer=key.replace('T1650Z','T1655Z')
        mixed={**result,'KeyCount':2,'Contents':[{**row,'Key':newer},row]}
        self.assertEqual([z[0] for z in x.select_logs(mixed,account,start,now)],[key,newer])
        self.assertEqual(x.select_logs({**result,'Contents':[{**row,'Size':x.MAX_BYTES+1}]},account,start,now),[])
        with self.assertRaises(ValueError):x.select_logs({**result,'IsTruncated':True},account,start,now)
        self.assertEqual(x.select_logs({**result,'Contents':[{**row,'Key':prefix+'not-a-log'}]},account,start,now),[])

    def test_encrypted_bounded_decode(self):
        _,ctx,_=post_fixture();now=x.ep.utc('2027-01-01T17:00:00+00:00');ctx['owner']={**OWNER,'Account':ctx['account']}
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'sample.gz';raw=gzip.compress(json.dumps({'Records':[event_fixture(ctx,now)]}).encode())
            path.write_bytes(raw);etag='"'+'a'*32+'"';size=len(raw)
            choice=('fixture-key',size,etag,now);meta={'ContentLength':size,'ContentRange':f'bytes 0-{size-1}/{size}',
                'ETag':etag,'ServerSideEncryption':'aws:kms','SSEKMSKeyId':ctx['cloudtrail_keyarn']}
            self.assertEqual(x.decode(path,choice,meta,ctx['cloudtrail_keyarn'])[1],x.p.digest(raw))
            for key,val in [('ContentLength',size+1),('ServerSideEncryption','AES256'),('SSEKMSKeyId','other')]:
                with self.assertRaises(ValueError):x.decode(path,choice,{**meta,key:val},ctx['cloudtrail_keyarn'])

    def test_exact_final_archive(self):
        show,ctx,live=post_fixture()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);applied=root/'activation-applied';applied.mkdir()
            end=x.ep.utc(x.f.DEADLINE);approved=end-timedelta(minutes=20);observed=approved+timedelta(minutes=3)
            version={'terraform_version':'1.17.2','provider_selections':{x.cp.PROVIDER:'6.75.0'}}
            write(applied,'version.stdout',version);write(applied,'results.json',{'observed_at_utc':(approved-timedelta(minutes=2)).isoformat()});manifest(applied)
            ctx.update(activation_apply=applied,archives=((applied,x.p.m.native.complete_manifest(applied)),),
                cloudtrail_raw=b'fixture',head=HEAD,key=KEY,owner={**OWNER,'Account':ctx['account']},live=live)
            folder=root/x.FINAL_NAME;folder.mkdir();(root/x.f.MARKER).write_text(folder.name+'\n')
            for label in x.LABELS:
                for suffix in ('.stdout','.stderr'):(folder/(label+suffix)).write_bytes(b'')
            (folder/'terraform-cli.tfrc').write_text('disable_checkpoint = true\n');(folder/'workspace.stdout').write_text('default\n')
            (folder/'cloudtrail-enabled-noop.tfplan').write_bytes(b'fixture plan');(folder/'plan.stdout').write_text('No changes. Your infrastructure matches the configuration.\n')
            for label,obj in {'version':version,'validate':{'valid':True,'error_count':0,'warning_count':0},
                'canonical-enabled':ctx['canonical'],'identity':ctx['owner'],'state-head-before':HEAD,'state-head-after':HEAD,
                'state-before':ctx['state'],'state-after':ctx['state'],'show':show,**{z:live[z] for z in x.ea.TRAIL_LABELS}}.items():write(folder,label+'.stdout',obj)
            write(folder,'approved-workload.tfvars.json',ctx['inputs'])
            j={'source_commit':x.FINAL_COMMIT,'scope':x.f.SCOPE,'owner_approved':True,'source_candidate_sha256':x.p.digest(ctx['cloudtrail_raw']),
                'apply_evidence':applied.name,'apply_manifest_sha256':x.p.digest((applied/'checksums.txt').read_bytes()),
                'archives':{z.name:x.p.digest((z/'checksums.txt').read_bytes()) for z,_ in ctx['archives']},
                'approved_at_utc':approved.isoformat(),'observed_at_utc':observed.isoformat(),
                'managed_noops':90,'aws_reads':7,'state_pulls':2,'reviewed_metadata_drift':x.f.verify_final_noop(show,ctx,live),
                **{k:True for k in ('source_reconciled','archived_live_activation_verified','live_logging_verified','final_noop','state_unchanged_verified')},
                **{k:False for k in ('apply_attempted','aws_mutations','data_event_test','formal_acceptance')}}
            write(folder,'results.json',j);manifest(folder)
            self.assertEqual(x.completed_final(folder,root,ctx,end)[2],j)
            write(folder,'results.json',{**j,'managed_noops':89});manifest(folder)
            with self.assertRaises(ValueError):x.completed_final(folder,root,ctx,end)

    def test_no_repeat_and_scope(self):
        self.assertEqual(x.MAX_READS,15)
        self.assertTrue(all(x.SCOPE[k] is False for k in ('state_download','source_object_write','new_test_event','apply','deploy_application','project2')))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);x.no_attempt(root);(root/x.MARKER).write_text('attempt')
            with self.assertRaises(ValueError):x.no_attempt(root)

if __name__=='__main__':unittest.main()
