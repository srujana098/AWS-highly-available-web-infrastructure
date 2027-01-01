"""Privately sample actual delivered CloudTrail data events; no new event test or state download."""
from datetime import datetime,timezone,timedelta
import gzip
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('cloudtrail_final',Path(__file__).with_name('stage7-cloudtrail-enable-final-review.py'))
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
ea,ep,cp,p,v,d,require=f.ea,f.ep,f.cp,f.p,f.v,f.d,f.require
FINAL_NAME='stage7-cloudtrail-enable-final-review-kk7wcfuk'
FINAL_COMMIT='ae75b052d76836860f9038134af48ebbdbaf6ebb'
APPROVAL='VERIFY-PROJECT1-CLOUDTRAIL-DELIVERY'
MARKER='stage7-cloudtrail-delivery-review-attempt.txt'
DEADLINE='2027-01-01T19:45:00+00:00'
MAX_LIST=64
MAX_FILES=8
MAX_BYTES=512*1024
MAX_DECODE=8*1024*1024
MAX_READS=7+MAX_FILES # identity, two protected HEADs, trail config/status/selectors, one list, up to eight GETs
LABELS=('version','workspace','validate','canonical-enabled','identity','state-head-before','state-before',
        'trail','trail-status','trail-selectors','trail-tags','plan','show','state-after','state-head-after')
SCOPE={'scope':'one-project1-private-actual-cloudtrail-data-event-delivery-sample','limit_inr':4000,
    'gross_proxy_inr':3850,'shared_reserve_inr':150,'review_deadline_utc':DEADLINE,'max_direct_reads':MAX_READS,
    'max_list_keys':MAX_LIST,'max_files':MAX_FILES,'max_bytes_per_file':MAX_BYTES,'max_decoded_bytes_per_file':MAX_DECODE,
    'state_download':False,'source_object_write':False,'new_test_event':False,'apply':False,'deploy_application':False,'project2':False}

def time_gate(now,approved=None):
    require(now<=ep.utc(DEADLINE),'Delivery review window expired; obtain renewed approval')
    if approved is not None:require(approved<=now and (now-approved).total_seconds()<=3600,'Delivery approval expired or invalid')

def completed_final(folder,root,ctx,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-cloudtrail-enable-final-review-')
    require(folder.name==FINAL_NAME,'Exact completed enabled CloudTrail final review required')
    mf=p.m.native.complete_manifest(folder);j=json.loads((folder/'results.json').read_text());marker=root/f.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and set(mf)=={'terraform-cli.tfrc','approved-workload.tfvars.json','cloudtrail-enabled-noop.tfplan','results.json'}
        |{label+s for label in LABELS for s in ('.stdout','.stderr')}
        and j.get('source_commit')==FINAL_COMMIT and j.get('scope')==f.SCOPE and j.get('owner_approved') is True
        and j.get('source_candidate_sha256')==p.digest(ctx['cloudtrail_raw'])
        and j.get('apply_evidence')==ctx['activation_apply'].name
        and j.get('apply_manifest_sha256')==p.digest((ctx['activation_apply']/'checksums.txt').read_bytes())
        and j.get('archives')=={path.name:p.digest((path/'checksums.txt').read_bytes()) for path,_ in ctx['archives']}
        and all(j.get(k) is True for k in ('source_reconciled','archived_live_activation_verified','live_logging_verified','final_noop','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('apply_attempted','aws_mutations','data_event_test','formal_acceptance'))
        and (j.get('managed_noops'),j.get('aws_reads'),j.get('state_pulls'))==(90,7,2)
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==ctx['inputs']
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and (folder/'cloudtrail-enabled-noop.tfplan').stat().st_size>0
        and b'No changes.' in (folder/'plan.stdout').read_bytes(),'Completed exact CloudTrail no-op archive differs')
    approved=ep.utc(j['approved_at_utc']);stamp=ep.utc(j['observed_at_utc'])
    prior=json.loads((ctx['activation_apply']/'results.json').read_text())
    require(ep.utc(prior['observed_at_utc'])<=approved<=stamp<=now,'Final review chronology differs')
    f.time_gate(approved,start=True);f.time_gate(stamp)
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(ctx['activation_apply'],'version');valid=read('validate');ident=read('identity')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(cp.PROVIDER)=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0
        and read('canonical-enabled')==ctx['canonical'] and ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],
        'Final review tools, operator or canonical state differs')
    for suffix in ('before','after'):
        p.verify_head(ctx['head'],read('state-head-'+suffix),ctx['key'])
        p.verify_state_same(ctx['state'],read('state-'+suffix))
    live={**ctx['live'],**{label:read(label) for label in ea.TRAIL_LABELS}}
    require(j.get('reviewed_metadata_drift')==f.verify_final_noop(read('show'),ctx,live),'Archived final 90-resource no-op differs')
    return folder,mf,j

def prefix_for(account,stamp):
    require(re.fullmatch(r'\d{12}',account) is not None,'Invalid account')
    return f'AWSLogs/{account}/CloudTrail/{p.REGION}/{stamp:%Y/%m/%d}/'

def select_logs(response,account,start,now):
    prefix=prefix_for(account,start)
    require(response.get('Prefix')==prefix and response.get('IsTruncated') is False,'Bounded exact date listing truncated or differs; do not expand scope')
    rows=response.get('Contents',[]);require(isinstance(rows,list) and len(rows)==response.get('KeyCount') and len(rows)<=MAX_LIST,'Unexpected log listing size')
    pattern=re.compile(re.escape(prefix+account+'_CloudTrail_'+p.REGION+'_')+r'(\d{8}T\d{4}Z)_[A-Za-z0-9]+\.json\.gz')
    seen=set();chosen=[]
    for row in rows:
        key=row.get('Key');size=row.get('Size');etag=row.get('ETag')
        require(isinstance(key,str) and key.startswith(prefix) and key not in seen and type(size) is int and size>=0,'Unexpected listed log identity')
        seen.add(key);match=pattern.fullmatch(key)
        if not match or not 0<size<=MAX_BYTES or row.get('StorageClass')!='STANDARD':continue
        stamp=datetime.strptime(match.group(1),'%Y%m%dT%H%MZ').replace(tzinfo=timezone.utc)
        if not start-timedelta(minutes=1)<=stamp<=now+timedelta(minutes=1):continue
        require(isinstance(etag,str) and re.fullmatch(r'"[A-Fa-f0-9]{32}(?:-\d+)?"',etag),'Unexpected selected log ETag')
        chosen.append((key,size,etag,stamp))
    # The original read-only window expired before any calls. Target the
    # earliest eligible files after final verification, not unrelated newer logs.
    return sorted(chosen,key=lambda x:(x[3],x[0]))[:MAX_FILES]

def decode(path,selected,meta,keyarn):
    _,size,etag,_=selected
    require(path.is_file() and not path.is_symlink() and path.stat().st_size==size==meta.get('ContentLength')
        and meta.get('ContentRange')==f'bytes 0-{size-1}/{size}' and meta.get('ETag')==etag
        and meta.get('ServerSideEncryption')=='aws:kms' and meta.get('SSEKMSKeyId')==keyarn and not meta.get('DeleteMarker'),
        'Exact encrypted downloaded log object differs')
    raw=path.read_bytes()
    with gzip.open(path,'rb') as stream:expanded=stream.read(MAX_DECODE+1)
    require(0<len(expanded)<=MAX_DECODE,'Oversized or empty decompressed log')
    parsed=json.loads(expanded);records=parsed.get('Records')
    require(isinstance(records,list) and bool(records) and all(isinstance(z,dict) for z in records),'Unexpected CloudTrail record format')
    return records,p.digest(raw)

def matches(records,ctx,earliest,latest):
    """Return privacy-safe proofs for exact scoped successful real S3 data events."""
    out=[];account=ctx['account'];state=ctx['bucket'];log=ctx['log']
    for row in records:
        if not (row.get('eventSource')=='s3.amazonaws.com' and row.get('eventCategory')=='Data'
            and row.get('recipientAccountId')==account and row.get('awsRegion')==p.REGION
            and not row.get('errorCode') and not row.get('errorMessage')):continue
        req=row.get('requestParameters') or {};bucket=req.get('bucketName');key=req.get('key')
        if bucket not in (state,log) or not isinstance(key,str) or not key:continue
        event=row.get('eventName');identity=row.get('userIdentity') or {}
        if bucket==state:
            # Match actual approved operator's read of exactly the protected state object.
            if not (key==p.STATE_PATH and event in ('GetObject','HeadObject') and row.get('readOnly') is True
                and identity.get('accountId')==account and identity.get('arn')==ctx['owner']['Arn']):continue
            source='state-bucket'
        else:
            # Natural ALB log access/write, not a generated test; exact existing log prefix only.
            if not (key.startswith('web/AWSLogs/'+account+'/') and event in ('GetObject','HeadObject','PutObject','CompleteMultipartUpload')):continue
            source='access-log-bucket'
        resources=row.get('resources') or []
        if not any(x.get('type')=='AWS::S3::Object' and x.get('ARN')=='arn:aws:s3:::'+bucket+'/'+key for x in resources):continue
        t=ep.utc(row['eventTime'])
        if not earliest<=t<=latest:continue
        eid=row.get('eventID')
        require(isinstance(eid,str) and re.fullmatch(r'[0-9a-fA-F-]{36}',eid),'Unexpected event identity')
        out.append({'source':source,'event_name':event,'event_time_utc':t.isoformat(),'read_only':row.get('readOnly'),
                    'event_id_sha256':p.digest(eid.encode()),'record_sha256':p.digest(json.dumps(row,sort_keys=True,separators=(',',':')).encode())})
    return out

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-cloudtrail-delivery-review-*')),
        'Prior or uncertain delivery review; preserve evidence')

def main():
    require(len(sys.argv)==25,'Pass 23 historical context evidence directories and final enabled no-op archive')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security';repo=Path(__file__).resolve().parents[2]
    time_gate(now());no_attempt(root);ctx=f.context(sys.argv[1:-1],root,repo,now())
    final,mf,j=completed_final(Path(sys.argv[-1]),root,ctx,now());archives=(*ctx['archives'],(final,mf))
    account=ctx['account'];dest=cp.names(ctx['bucket'])
    earliest=ep.utc(j['approved_at_utc']).replace(microsecond=0)
    require(earliest.date()==now().date(),'Delivery review date differs; no broader listing')
    require(len({dest,ctx['bucket'],ctx['log']})==3,'Exact separate delivery bucket scope differs')
    env={k:x for k,x in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json')
    def git(*args):
        result=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(result.returncode==0,'Git source check failed');return result.stdout.decode().strip()
    commit=git('rev-parse','HEAD')
    def guard():
        tf=repo/'automation/terraform/workload'
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and git('rev-parse','HEAD')==commit and not git('diff','--name-only',FINAL_COMMIT,'HEAD','--','automation/terraform')
            and {z.name:p.digest(z.read_bytes()) for z in tf.iterdir() if z.is_file() and z.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}==ctx['hashes']
            and (tf/cp.FILE).read_bytes()==ctx['cloudtrail_raw']
            and all(p.m.native.complete_manifest(path)==m for path,m in archives),'Exact source or historical evidence differs')
    guard();require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Exact enabled 90-noop archive PASS. Read ONLY: actual delivery into existing encrypted dedicated CloudTrail log bucket.')
    print('At most 15 scoped metadata/download reads; one dated prefix listing (64 keys), max eight log files, 512 KiB each.')
    print('Inspect real existing state read events and any natural access-log-bucket events. No new object test, state download, write, Terraform, deployment or Project 2.')
    print('Raw logs inspected in temporary private storage, then deleted; only sanitized summaries/checksums retained.')
    print('Same INR 4000 estimate, 3850 + shared reserve 150; new delivery-only deadline',DEADLINE,'UTC. Actual bill/headroom unverified; not a hard cap.')
    require(input('Type '+APPROVAL+' to authorize bounded private read-only sample: ').strip()==APPROVAL,'Owner declined delivery review')
    approved=now();time_gate(approved,approved);guard();no_attempt(root)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-cloudtrail-delivery-review-',dir=root));print('Private CloudTrail delivery evidence directory:',out,flush=True)
    reads=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':approved.isoformat(),
        'final_evidence':final.name,'final_manifest_sha256':p.digest((final/'checksums.txt').read_bytes()),
        'archives':{path.name:p.digest((path/'checksums.txt').read_bytes()) for path,_ in archives},
        'source_reconciled':True,'archived_final_noop':True,'state_unchanged_verified':False,
        'state_data_event_delivery':False,'access_log_data_event_delivery':False,'actual_delivery_verified':False,
        'samples':[],'matched_events':[],'raw_logs_archived':False,'new_test_event':False,'state_download':False,'aws_mutations':False,'formal_acceptance':False}
    def aws(service,op,*args):
        nonlocal reads
        time_gate(now(),approved);reads+=1
        require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('cloudtrail','get-trail'),('cloudtrail','get-trail-status'),('cloudtrail','get-event-selectors'),
            ('s3api','list-objects-v2'),('s3api','get-object')},'Unexpected scoped read')
        result=subprocess.run(['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],cwd=repo,env=env,capture_output=True,timeout=60)
        require(result.returncode==0,'Scoped AWS read failed; preserve evidence, no retry')
        return json.loads(result.stdout)
    def head():return aws('s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    try:
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
        ident=aws('sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
        p.verify_head(ctx['head'],head(),ctx['key'])
        arn=ctx['trailarn'];live={**ctx['live'],
            'trail':aws('cloudtrail','get-trail','--name',arn),'trail-status':aws('cloudtrail','get-trail-status','--name',arn),
            'trail-selectors':aws('cloudtrail','get-event-selectors','--trail-name',arn)}
        ea.verify_enabled_trail(ctx,live)
        prefix=prefix_for(account,earliest)
        start_after=prefix+account+'_CloudTrail_'+p.REGION+'_'+(earliest-timedelta(minutes=1)).strftime('%Y%m%dT%H%M')
        selected=select_logs(aws('s3api','list-objects-v2','--bucket',dest,'--expected-bucket-owner',account,
            '--prefix',prefix,'--start-after',start_after,'--max-keys',str(MAX_LIST)),account,earliest,now())
        seen=set()
        with tempfile.TemporaryDirectory(prefix='private-cloudtrail-log-',dir=root) as td:
            for i,obj in enumerate(selected):
                key,size,etag,stamp=obj;path=Path(td)/f'log-{i}.json.gz'
                meta=aws('s3api','get-object','--bucket',dest,'--expected-bucket-owner',account,'--key',key,
                         '--if-match',etag,'--range',f'bytes=0-{size-1}',str(path))
                try:
                    records,sha=decode(path,obj,meta,ctx['cloudtrail_keyarn'])
                    found=matches(records,ctx,earliest,now());unique=[]
                    for proof in found:
                        if proof['event_id_sha256'] not in seen:seen.add(proof['event_id_sha256']);unique.append(proof)
                    report['samples'].append({'compressed_bytes':size,'sha256':sha,'records_checked':len(records),'new_matches':len(unique)})
                    report['matched_events'].extend(unique)
                finally:
                    if path.exists():path.unlink()
                if {x['source'] for x in report['matched_events']}=={'state-bucket','access-log-bucket'}:break
        p.verify_head(ctx['head'],head(),ctx['key']);guard();time_gate(now(),approved)
        report['state_unchanged_verified']=True
        sources={x['source'] for x in report['matched_events']}
        report.update(state_data_event_delivery='state-bucket' in sources,access_log_data_event_delivery='access-log-bucket' in sources,
            actual_delivery_verified=bool(sources))
        print('Bounded CloudTrail sample:',len(report['samples']),'encrypted files; matching unique events:',len(report['matched_events']))
        print('Protected state read event delivery:', 'PASS' if report['state_data_event_delivery'] else 'NOT OBSERVED')
        print('Natural access-log-bucket event delivery:', 'PASS' if report['access_log_data_event_delivery'] else 'NOT OBSERVED')
        require(sources,'No matching real data event in bounded sample; delivery may be delayed, do not repeat without review')
        print('STAGE 7 CLOUDTRAIL REAL DATA EVENT DELIVERY PASS: actual matching production data event(s) delivered to existing encrypted audit sink.')
        print('Protected state version unchanged; no test event generated. Sampled coverage only; remaining controls/formal acceptance pending.')
    finally:
        report.update(aws_reads=reads,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; preserve private evidence, no AWS mutations.',file=sys.stderr);sys.exit(1)
