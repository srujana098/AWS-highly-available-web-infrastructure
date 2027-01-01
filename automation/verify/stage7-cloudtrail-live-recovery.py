"""Recover one completed disabled CloudTrail no-op review, without another plan/apply."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('cloudtrail_live',Path(__file__).with_name('stage7-cloudtrail-live-review.py'))
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
cp,ca,p,v,w,d,require=r.cp,r.ca,r.p,r.v,r.w,r.d,r.require
COMMIT='435e4a399c30bed45273a4048601db721fd96b56'
NAME='stage7-cloudtrail-live-review-gwywvrhf'
MARKER='stage7-cloudtrail-live-recovery-attempt.txt'
APPROVAL='RECOVER-PROJECT1-CLOUDTRAIL-NOOP'
BUCKET='aws_s3_bucket.'+cp.NAME
FIELDS={'lifecycle_rule','policy','server_side_encryption_configuration','versioning'}
LIVE_LABELS=('trail','trail-status','trail-selectors','trail-tags','sink-head','sink-public','sink-policy-status',
    'sink-policy','sink-encryption','sink-versioning','sink-ownership','sink-lifecycle','sink-tags','sink-logging',
    'key','key-rotation','key-policy','key-tags')
LABELS=('version','workspace','validate','canonical-after','identity','state-head-before','state-before',*LIVE_LABELS,'plan','show')
SCOPE={'scope':'recover-exact-disabled-cloudtrail-noop','limit_inr':4000,'gross_proxy_inr':3850,'shared_reserve_inr':150,
       'review_deadline_utc':r.DEADLINE,'max_direct_reads':3,'state_pulls':1,'plan':False,'apply':False,
       'logging_enabled':False,'data_event_test':False,'deploy_application':False,'project2':False}

def delta(a,b):
    return {k for k in a.keys()|b.keys() if (k in a)!=(k in b) or a.get(k)!=b.get(k)}

def block(xs,allowed):
    require(isinstance(xs,list) and len(xs)==1 and isinstance(xs[0],dict) and set(xs[0])<=set(allowed),
        'Unexpected S3 legacy mirror block')
    return xs[0]

def exact_legacy(value,ctx,live):
    # Legacy inline fields are computed duplicates of separate managed controls.
    # Match the refreshed values to the independently checked live security settings.
    life=block(value['lifecycle_rule'],('id','enabled','prefix','tags','abort_incomplete_multipart_upload_days',
        'expiration','noncurrent_version_expiration','transition','noncurrent_version_transition'))
    require(life.get('id')=='project1-audit-retention' and life.get('enabled') is True
        and life.get('prefix') in (None,'') and life.get('tags') in (None,{})
        and life.get('abort_incomplete_multipart_upload_days')==7
        and life.get('transition') in (None,[]) and life.get('noncurrent_version_transition') in (None,[]),
        'Legacy lifecycle scope differs')
    expiry=block(life.get('expiration'),('date','days','expired_object_delete_marker'))
    require(expiry.get('days')==cp.RETENTION and expiry.get('date') in (None,'')
        and expiry.get('expired_object_delete_marker') in (None,False),'Legacy expiration differs')
    nc=block(life.get('noncurrent_version_expiration'),('days',))
    require(nc.get('days')==cp.RETENTION,'Legacy noncurrent expiration differs')
    v.verify_policy(value['policy'],live['sink-policy']['Policy'])
    enc=block(value['server_side_encryption_configuration'],('rule',))
    rule=block(enc.get('rule'),('apply_server_side_encryption_by_default','bucket_key_enabled'))
    alg=block(rule.get('apply_server_side_encryption_by_default'),('sse_algorithm','kms_master_key_id'))
    require(alg=={'sse_algorithm':'aws:kms','kms_master_key_id':ctx['cloudtrail_keyarn']}
        and rule.get('bucket_key_enabled') in (None,False),'Legacy encryption differs')
    ver=block(value['versioning'],('enabled','mfa_delete'))
    require(ver.get('enabled') is True and ver.get('mfa_delete') in (None,False),'Legacy versioning differs')

def verify_reviewed_noop(show,ctx,live):
    r.verify_trail(ctx,live);r.verify_sink(ctx,live);r.verify_key(ctx,live)
    actual=ca.canonical_values(ctx['canonical']);row=w.managed(show)[BUCKET]
    old=actual[BUCKET];new=row['before']
    require(isinstance(new,dict) and delta(old,new)==FIELDS and row['actions']==['no-op']
        and new==row['after'] and not row.get('replace_paths') and not row.get('importing')
        and not cp.unknown(row.get('after_unknown')),'Not the exact observed four-field refresh-only case')
    exact_legacy(new,ctx,live)
    for root in (show['prior_state']['values']['root_module'],show['planned_values']['root_module']):
        matched=[x['values'] for x in root['resources'] if x['address']==BUCKET]
        require(matched==[new],'Decoded prior/planned bucket does not match reviewed mirror')
    drift=[x for x in show.get('resource_drift',[]) if x['address'] in cp.NEW]
    require(len(drift)<=1,'Unexpected additional CloudTrail refresh drift')
    if drift:
        z=drift[0];c=z['change']
        require(z['address']==BUCKET and z.get('mode')=='managed' and c['actions']==['update']
            and c['before']==old and c['after']==new and not c.get('replace_paths') and not c.get('importing')
            and not cp.unknown(c.get('after_unknown')),'Unexpected CloudTrail drift record')
    # Only this checked mirror is substituted in an in-memory verification copy.
    # The original binary/decoded plan, source and remote state are never edited.
    reviewed=deepcopy(show);reviewed['resource_drift']=[x for x in show.get('resource_drift',[]) if x['address']!=BUCKET]
    base=deepcopy(ctx['canonical'])
    next(x for x in base['values']['root_module']['resources'] if x['address']==BUCKET)['values']=deepcopy(new)
    other=r.verify_noop(reviewed,{**ctx,'canonical':base})
    return {'bucket_mirror_fields':sorted(FIELDS),'other_reviewed_metadata_drift':other}

def archived_review(folder,root,ctx,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-cloudtrail-live-review-')
    require(folder.name==NAME,'Exact previously reported review required')
    marker=root/r.MARKER;mf=p.m.native.complete_manifest(folder)
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and set(mf)=={'terraform-cli.tfrc','approved-workload.tfvars.json','cloudtrail-disabled-noop.tfplan','results.json'}
        |{label+s for label in LABELS for s in ('.stdout','.stderr')},'Exact interrupted review inventory differs')
    j=json.loads((folder/'results.json').read_text())
    require(j.get('source_commit')==COMMIT and j.get('scope')==r.SCOPE and j.get('owner_approved') is True
        and j.get('apply_evidence')==ctx['applied'].name
        and j.get('apply_manifest_sha256')==p.digest((ctx['applied']/'checksums.txt').read_bytes())
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in ctx['archives']}
        and j.get('source_candidate_sha256')==p.digest(ctx['cloudtrail_raw'])
        and all(j.get(k) is True for k in ('source_reconciled','live_configuration_verified'))
        and all(j.get(k) is False for k in ('final_noop','state_unchanged_verified','apply_attempted','aws_mutations','logging_enabled','data_event_test','formal_acceptance'))
        and (j.get('aws_reads'),j.get('state_pulls'))==(20,1)
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==ctx['inputs'],
        'Interrupted review journal differs')
    approved=r.a.a.utc(j['approved_at_utc']);stamp=r.a.a.utc(j['observed_at_utc'])
    require(r.a.a.utc(json.loads((ctx['applied']/'results.json').read_text())['observed_at_utc'])<=approved<=stamp<=now,
        'Review chronology differs')
    r.time_gate(approved,start=True);r.time_gate(stamp)
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(ctx['applied'],'version')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(cp.PROVIDER)=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and read('canonical-after')==ctx['canonical'],'Archived tools or canonical state differs')
    valid=read('validate')
    require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Archived validation differs')
    ident=read('identity');require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Archived operator differs')
    p.verify_head(ctx['head'],read('state-head-before'),ctx['key'])
    p.verify_state_same(ctx['state'],read('state-before'))
    require(b'No changes.' in (folder/'plan.stdout').read_bytes() and not (folder/'plan.stderr').read_bytes().strip(),
        'Archived plan output does not establish successful no-op')
    show=read('show');require(approved<=r.a.a.utc(show['timestamp'])<=stamp,'Archived plan time differs')
    result=verify_reviewed_noop(show,ctx,{label:read(label) if (folder/(label+'.stdout')).read_bytes().strip() else {} for label in LIVE_LABELS})
    return folder,mf,j,show,result

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-cloudtrail-live-recovery-*')),
        'Prior or uncertain recovery attempt; preserve evidence')

def main():
    require(len(sys.argv)==21,'Pass the original 19 evidence directories and interrupted live-review directory')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    r.time_gate(now());no_attempt(root);ctx=r.context(sys.argv[1:-1],root,repo,now())
    folder,mf,j,show,review=archived_review(Path(sys.argv[-1]),root,ctx,now())
    archives=(*ctx['archives'],(folder,mf))
    env={k:x for k,x in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        result=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(result.returncode==0,'Git source check failed');return result.stdout.decode().strip()
    commit=git('rev-parse','HEAD')
    def guard():
        rel=tf.relative_to(repo).as_posix();backend=tf/'.terraform/terraform.tfstate'
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and git('rev-parse','HEAD')==commit and not git('diff','--name-only',COMMIT,'HEAD','--','automation/terraform')
            and (tf/cp.FILE).read_bytes()==ctx['cloudtrail_raw'],'Exact reconciled source differs')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual==set(ctx['hashes']) and all((tf/x).is_file() and not (tf/x).is_symlink()
            and p.digest((tf/x).read_bytes())==ctx['hashes'][x] for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default')
            and all(p.m.native.complete_manifest(f)==m for f,m in archives),'Source/provider/backend or evidence differs')
    guard();require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Archived full live configuration and 90 no-ops PASS: exact four legacy S3 fields mirror approved controls.')
    print('Read ONLY: three direct metadata reads, one protected state pull and local binary plan decoding. No new plan or apply.')
    print('Same INR 4000 proxy (3850 + shared reserve 150); expires',r.DEADLINE,'UTC; not a hard cap. Project 2 untouched.')
    require(input('Type '+APPROVAL+' to authorize read-only recovery: ').strip()==APPROVAL,'Owner declined recovery')
    r.time_gate(now());guard();no_attempt(root);os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-cloudtrail-live-recovery-',dir=root));print('Private recovery evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    reads=pulls=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':now().isoformat(),
        'review_evidence':folder.name,'review_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'reviewed_metadata_drift':review,'source_reconciled':True,'live_configuration_verified':True,
        'final_noop':False,'state_unchanged_verified':False,'apply_attempted':False,'aws_mutations':False,
        'logging_enabled':False,'data_event_test':False,'formal_acceptance':False}
    def call(label,args,timeout=120):
        r.time_gate(now());res=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(res.stdout);(out/(label+'.stderr')).write_bytes(res.stderr)
        require(res.returncode==0,label+' failed; preserve evidence');return res.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=3 and (service,op) in {('sts','get-caller-identity'),('s3api','head-object')},'Unexpected direct read')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def head(label):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',ctx['account'])
    def terraform(label,args):
        nonlocal pulls
        require(args in (['version','-json'],['workspace','show'],['show','-json',str(folder/'cloudtrail-disabled-noop.tfplan')],
            ['state','pull']),'Unexpected Terraform operation')
        if args==['state','pull']:pulls+=1;require(pulls==1,'Excess state pulls')
        return call(label,['terraform','-chdir='+str(tf),*args])
    try:
        version=json.loads(terraform('version',['version','-json']));old=v.read_json(folder,'version')
        require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
            and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
        require(json.loads(terraform('show',['show','-json',str(folder/'cloudtrail-disabled-noop.tfplan')]))==show,
            'Archived binary plan re-decode differs')
        guard();r.time_gate(now())
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
        ident=aws('identity','sts','get-caller-identity');require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
        p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
        p.verify_state_same(ctx['state'],json.loads(terraform('state-current',['state','pull'])))
        p.verify_head(ctx['head'],head('state-head-after'),ctx['key'])
        guard();r.time_gate(now());require((reads,pulls)==(3,1),'Unexpected read/pull count')
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=90)
        print('STAGE 7 CLOUDTRAIL NO-OP RECOVERY PASS: archived exact live configuration, 90 no-ops and four verified S3 mirror fields; protected state unchanged.')
        print('Logging remains DISABLED; activation, delivery and formal acceptance pending. No repeat plan/apply.')
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; preserve private evidence.',file=sys.stderr);sys.exit(1)
