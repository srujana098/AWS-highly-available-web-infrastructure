"""Validate bounded samples of Project 1 S3 server access logs privately.
Read only: no state-object GET, no target traffic, resources or Project 2 changes.
Raw files are temporary, never printed, uploaded or archived.
"""
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('restoration',Path(__file__).with_name('stage7-monitoring-cloudwatch-restoration-review.py'))
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
q,p,m,e,a,d,w,require=r.q,r.p,r.m,r.e,r.a,r.d,r.w,r.require
BASE='a90369c29a551aa001affb40a734d919199f0b4a'
DELIVERY='stage6-s3-delivery-review-j2sph2fr'
APPROVAL='VERIFY-PROJECT1-S3-AUDIT-CONTENT'
MAX_READS=11
MAX_BYTES=256*1024
MAX_FILES=2
PREFIXES=('state/','alb-logs/')
AUTHORIZATION={'owner_approved':True,'scope':'project1-two-audit-prefixes-private-sampled-content-only',
    'limit_inr':2800,'cost_review':e.RENEWED_PLAN_AUTHORIZATION,'review_deadline_utc':q.AUTHORIZATION['review_deadline_utc'],
    'max_files_per_prefix':MAX_FILES,'max_bytes_per_file':MAX_BYTES,'max_direct_reads':MAX_READS,
    'aws_mutations_authorized':False,'state_object_read_authorized':False,'project2_authorized':False}
KEY_SUFFIX=r'\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-[A-Za-z0-9]+'
RECORD=re.compile(r'^(?P<owner>[0-9a-fA-F]{64}) (?P<bucket>\S+) \[(?P<date>[^\]]+)\] '
    r'(?P<remote>\S+) (?P<requester>\S+) (?P<request_id>\S+) (?P<operation>[A-Z][A-Z0-9_.-]*) (?P<key>\S+) '
    r'(?:"[^\r\n]*?"|-) (?P<status>[1-5][0-9]{2}|-) (?P<error>\S+) '
    r'(?:\d+|-) (?:\d+|-) (?:\d+|-) (?:\d+|-)(?: |$)')


def cost_gate(gate,now):
    require(gate==AUTHORIZATION,'Exact content-only approval differs')
    c=gate['cost_review']
    return e.renewed_deadline(c,now,c['approved_apply_evidence'],c['approved_live_evidence'],a.COST_AUTHORIZATION)


def delivery_archive(folder,root):
    folder=p.m.scope.checked_folder(folder,root,'stage6-s3-delivery-review-')
    require(folder.name==DELIVERY,'Exact prior delivery evidence required')
    manifest=p.m.native.complete_manifest(folder);j=json.loads((folder/'results.json').read_text())
    require(set(manifest)=={'results.json'} and j.get('all_prefixes_observed') is True
        and j.get('aws_reads')==3 and j.get('aws_mutations') is False and j.get('log_contents_read') is False
        and j.get('formal_acceptance') is False and set(j['samples'])==set(PREFIXES)
        and all(v.get('nonempty_sample_count')==8 and v.get('status')=='OBSERVED' for v in j['samples'].values()),
        'Prior two-prefix delivery sample differs')
    return folder,manifest


def selected_objects(response,prefix):
    require(prefix in PREFIXES and isinstance(response,dict) and response.get('Prefix')==prefix,
        'Unexpected audit prefix listing')
    rows=response.get('Contents',[]);require(isinstance(rows,list) and len(rows)<=8 and len(rows)==response.get('KeyCount'),
        'Unexpected sample size')
    keys=set();valid=[]
    for row in rows:
        k=row.get('Key');size=row.get('Size');et=row.get('ETag')
        require(isinstance(k,str) and k.startswith(prefix) and k not in keys and type(size) is int and size>=0,
            'Unexpected sample object identity')
        keys.add(k)
        if re.fullmatch(re.escape(prefix)+KEY_SUFFIX,k) and 0<size<=MAX_BYTES and row.get('StorageClass')=='STANDARD':
            require(isinstance(et,str) and re.fullmatch(r'"[0-9a-fA-F]{32}"',et),'Unknown selected object ETag')
            valid.append((k,size,et))
    require(bool(valid),'No eligible bounded standard-class audit log object; no fallback read')
    return valid[:MAX_FILES]


def parse_log(raw,source,now):
    require(isinstance(raw,bytes) and 0<len(raw)<=MAX_BYTES,'Empty or oversized audit log file')
    records=raw.decode('utf-8',errors='strict').splitlines()
    require(bool(records),'No audit records')
    count=object_ops=success=error=0
    for line in records:
        match=RECORD.match(line)
        require(match is not None,'Unsupported S3 log record format; raw record not disclosed')
        v=match.groupdict()
        require(v['bucket']==source and v['request_id']!='-' and v['operation']!='-',
            'Audit record source/operation identity differs')
        stamp=datetime.strptime(v['date'],'%d/%b/%Y:%H:%M:%S %z')
        require(stamp<=now and stamp.utcoffset().total_seconds()==0,'Invalid audit timestamp')
        count+=1;object_ops+=int(v['key']!='-')
        success+=int(v['status'][0] in ('2','3'))
        error+=int(v['status'][0] in ('4','5'))
    return {'records_verified':count,'object_key_present_count':object_ops,'http_2xx_3xx_count':success,'http_4xx_5xx_count':error}


def logging_matches(response,sink,prefix):
    cfg=response.get('LoggingEnabled')
    require(isinstance(cfg,dict) and cfg.get('TargetBucket')==sink and cfg.get('TargetPrefix')==prefix
        and not cfg.get('TargetGrants') and (not cfg.get('TargetObjectKeyFormat') or cfg['TargetObjectKeyFormat']=={'SimplePrefix':{}}),
        'Exact existing server-access logging destination differs')


def verify_object_response(meta,selected,raw):
    _,size,etag=selected
    require(meta.get('ContentLength')==size==len(raw) and meta.get('ETag')==etag
        and meta.get('ContentRange')==f'bytes 0-{size-1}/{size}'
        and meta.get('ServerSideEncryption')=='AES256' and not meta.get('DeleteMarker'),
        'Downloaded object size/ETag/encryption differs')


def main():
    require(len(sys.argv)==4,'Usage: stage7-s3-audit-content-review.py STAGE6 BUDGET PRIOR_DELIVERY')
    root=Path.home()/'.local/share/project1-security';repo=Path(__file__).resolve().parents[2]
    budget,bm,base,inputs,state,head,backend,bucket,key,account,owner=m.read_final(Path(sys.argv[1]),Path(sys.argv[2]),root)
    prior,pm=delivery_archive(Path(sys.argv[3]),root)
    alb=w.state_rows(state)[w.BUCKET]['bucket'];sink=inputs[w.VAR]
    require(sink==w.b.sink_name(bucket) and len({bucket,alb,sink})==3,'Exact private sink or source scope differs')
    w.verify_logging(w.state_rows(state)[w.ADD],alb,sink)
    now=lambda:datetime.now(timezone.utc);cost_gate(AUTHORIZATION,now())
    env={k:z for k,z in os.environ.items() if not k.startswith(('AWS_ENDPOINT_URL','TF_','TERRAFORM_','CHECKPOINT_'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',
        AWS_CLI_AUTO_PROMPT='off',AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json')
    def git(*args):
        res=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(res.returncode==0,'Git check failed');return res.stdout.decode().strip()
    def guard():
        require(git('branch','--show-current')=='feature/terraform-docker-automation'
            and not git('status','--porcelain') and not git('diff','--name-only',BASE,'HEAD','--','automation/terraform'),
            'Tracked infrastructure source differs')
    guard();require(sys.stdin.isatty(),'Use own interactive terminal')
    print('Read-only Project 1 S3 audit-content sample: two exact existing source buckets, one audit sink; up to 2 existing log files per prefix, 256 KiB each.')
    print('Maximum 11 direct AWS reads: identity, 3 logging settings, 1 sink policy, 2 small lists, up to 4 private GETs. No Terraform state-object download, test traffic, upload or AWS changes.')
    print('Raw log files are read in temporary private storage and deleted; only anonymous counts and checksums retained. No Project 2.')
    print('Same INR 2800 allowance; expires',AUTHORIZATION['review_deadline_utc'],'UTC. Requests may be metered; not a hard cap.')
    require(input('Type '+APPROVAL+' to approve read-only content check: ').strip()==APPROVAL,'Owner declined')
    cost_gate(AUTHORIZATION,now());guard();os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-s3-audit-content-review-',dir=root));print('Private summary evidence directory:',out,flush=True)
    report={'source_commit':git('rev-parse','HEAD'),'authorization':AUTHORIZATION,'budget_evidence':budget.name,
        'budget_manifest_sha256':p.digest((budget/'checksums.txt').read_bytes()),'prior_delivery_evidence':prior.name,
        'prior_delivery_manifest_sha256':p.digest((prior/'checksums.txt').read_bytes()),'samples':{},
        'raw_logs_archived':False,'aws_mutations':False,'state_objects_read':False,'formal_acceptance':False,'content_verified':False}
    calls=0
    def aws(service,op,*args):
        nonlocal calls
        cost_gate(AUTHORIZATION,now());calls+=1
        require(calls<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','get-bucket-logging'),
            ('s3api','get-bucket-policy'),('s3api','list-objects-v2'),('s3api','get-object')},'Unexpected AWS operation')
        z=subprocess.run(['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],cwd=repo,env=env,capture_output=True,timeout=60)
        require(z.returncode==0,'Scoped AWS read failed; no retry')
        return w.b.decode_aws_json(z.stdout,service,op)
    def owner_args(b):return ('--bucket',b,'--expected-bucket-owner',account)
    try:
        ident=aws('sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==owner['Arn'],'Operator differs')
        for source,prefix in zip((bucket,alb),PREFIXES):
            logging_matches(aws('s3api','get-bucket-logging',*owner_args(source)),sink,prefix)
        require(not aws('s3api','get-bucket-logging',*owner_args(sink)).get('LoggingEnabled'),'Unexpected audit sink logging; no object read')
        policy=aws('s3api','get-bucket-policy',*owner_args(sink))
        require(p.m.native.policy_equal(policy['Policy'],w.b.sink_policy(account,bucket,alb,sink)),'Exact audit sink policy differs')
        chosen={prefix:selected_objects(aws('s3api','list-objects-v2',*owner_args(sink),'--prefix',prefix,'--max-keys','8'),prefix)
            for prefix in PREFIXES}
        # The temporary directory is removed even when inspection fails.
        with tempfile.TemporaryDirectory(prefix='private-s3-log-sample-',dir=root) as td:
            for source,prefix in zip((bucket,alb),PREFIXES):
                summaries=[]
                for i,(k,size,etag) in enumerate(chosen[prefix]):
                    path=Path(td)/f'log-{i}.tmp'
                    require(not path.exists(),'Unexpected temporary log file')
                    meta=aws('s3api','get-object',*owner_args(sink),'--key',k,'--if-match',etag,
                        '--range',f'bytes=0-{size-1}',str(path))
                    require(path.is_file() and not path.is_symlink() and path.stat().st_size==size,'Unexpected private file')
                    raw=path.read_bytes()
                    try:
                        verify_object_response(meta,(k,size,etag),raw)
                        summaries.append({**parse_log(raw,source,now()),'bytes':len(raw),'sha256':p.digest(raw)})
                    finally:
                        del raw;path.unlink()
                report['samples'][prefix]={'files_verified':len(summaries),'records_verified':sum(z['records_verified'] for z in summaries),
                    'file_summaries':summaries}
                print(prefix,'PASS:',len(summaries),'files;',report['samples'][prefix]['records_verified'],'records checked.')
        guard();require(p.m.native.complete_manifest(budget)==bm and p.m.native.complete_manifest(prior)==pm,'Prior evidence changed')
        report['content_verified']=True
        print('PROJECT 1 S3 AUDIT CONTENT SAMPLE PASS: exact two log sources and sampled request fields verified.')
        print('Best-effort sampled S3 records only, not proof of complete event history, CloudTrail coverage or formal acceptance.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)


if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no AWS mutations; do not share raw logs.',file=sys.stderr);sys.exit(1)
