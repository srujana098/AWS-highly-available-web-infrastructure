"""Exact enabled CloudTrail source reconciliation and one read-only final no-op."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('cloudtrail_enable_apply',Path(__file__).with_name('stage7-cloudtrail-enable-apply.py'))
ea=importlib.util.module_from_spec(spec);spec.loader.exec_module(ea)
ep,r,cp,ca,p,v,w,d,require=ea.ep,ea.r,ea.cp,ea.ca,ea.p,ea.v,ea.w,ea.d,ea.require
APPLY_NAME='stage7-cloudtrail-enable-apply-k6b899y5'
APPLY_COMMIT='f9a3b4e9b27fd6cd4e8bbe3324575e89f19ccf07'
REL='automation/terraform/workload/'+cp.FILE
MARKER='stage7-cloudtrail-enable-final-review-attempt.txt'
APPROVAL='VERIFY-PROJECT1-CLOUDTRAIL-FINAL-NOOP'
DEADLINE=ea.DEADLINE
MAX_READS=7
LABELS=('version','workspace','canonical-before','show-approved','identity','state-head-before','state-before',
        *(label+'-before' for label in ea.TRAIL_LABELS),'apply','state-after','canonical-after','state-head-after','state-old-version',
        *(label+'-after' for label in ea.TRAIL_LABELS))
SCOPE={'scope':'one-project1-enabled-cloudtrail-final-noop-review','limit_inr':4000,'gross_proxy_inr':3850,
       'shared_reserve_inr':150,'review_deadline_utc':DEADLINE,'max_direct_reads':MAX_READS,'state_pulls':2,
       'managed_noops':90,'parallelism':4,'apply':False,'data_event_test':False,'deploy_application':False,'project2':False}

def time_gate(now,*,start=False):
    require(now<=ep.utc(DEADLINE),'Final read-only review window expired; obtain renewed approval')
    if start:require((ep.utc(DEADLINE)-now).total_seconds()>=600,'Less than ten minutes remain; no final plan')

def applied_archive(folder,root,ctx,plan,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-cloudtrail-enable-apply-')
    require(folder.name==APPLY_NAME,'Exact reported successful activation apply required')
    mf=p.m.native.complete_manifest(folder);j=json.loads((folder/'results.json').read_text());marker=root/ea.MARKER
    original,pm,pj,show,candidate,archived_live=plan
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and set(mf)=={'terraform-cli.tfrc','approved-workload.tfvars.json','candidate-cloudtrail.tf.json','approved-cloudtrail-enablement.tfplan','results.json'}
        |{label+s for label in LABELS for s in ('.stdout','.stderr')}
        and j.get('source_commit')==APPLY_COMMIT and j.get('scope')==ea.SCOPE and j.get('owner_approved') is True
        and j.get('plan_evidence')==original.name and j.get('plan_manifest_sha256')==p.digest((original/'checksums.txt').read_bytes())
        and j.get('plan_sha256')==pm['cloudtrail-enablement.tfplan']==mf['approved-cloudtrail-enablement.tfplan']
        and j.get('candidate_sha256')==p.digest(candidate)==mf['candidate-cloudtrail.tf.json']
        and (folder/'candidate-cloudtrail.tf.json').read_bytes()==candidate
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==ctx['inputs']
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and (j.get('aws_reads'),j.get('state_pulls'),j.get('managed'),j.get('existing_noops'),j.get('update_count'))==(12,2,90,89,1)
        and all(j.get(k) is True for k in ('apply_attempted','apply_returned_zero','apply_succeeded','state_verified','logging_enabled_verified'))
        and all(j.get(k) is False for k in ('source_reconciled','final_noop','data_event_test','formal_acceptance'))
        and b'Apply complete! Resources: 0 added, 1 changed, 0 destroyed.' in (folder/'apply.stdout').read_bytes(),
        'Exact completed activation archive or journal differs')
    approved=ep.utc(j['approved_at_utc']);stamp=ep.utc(j['observed_at_utc'])
    require(ep.utc(pj['observed_at_utc'])<=approved<=stamp<=now,'Activation chronology differs')
    ea.cost_gate(approved,approved,start=True);ea.freshness(original,pj,show,approved,start=True)
    read=lambda label:v.read_json(folder,label);version=read('version');old=v.read_json(original,'version')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(cp.PROVIDER)=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and read('canonical-before')==ctx['canonical'] and read('show-approved')==show,'Archived tools or exact saved plan differs')
    ident=read('identity');require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Archived operator differs')
    p.verify_head(ctx['head'],read('state-head-before'),ctx['key'])
    before=read('state-before');p.verify_state_same(ctx['state'],before)
    live={**ctx['live'],**{label:read(label+'-before') for label in ea.TRAIL_LABELS}}
    ep.verify_plan(show,ctx,live)
    after=read('state-after');canonical=read('canonical-after');ea.verify_post(before,after,show,ctx['canonical'],canonical)
    head=read('state-head-after');p.verify_head(head,head,ctx['key'])
    require(head['VersionId']!=ctx['head']['VersionId'],'New protected state version missing')
    p.verify_head(ctx['head'],read('state-old-version'),ctx['key'])
    enabled={**ctx['live'],**{label:read(label+'-after') for label in ea.TRAIL_LABELS}}
    ea.verify_enabled_trail(ctx,enabled)
    return folder,mf,j,after,canonical,head,enabled

def context(args,root,repo,now):
    require(len(args)==23,'Pass 21 historical context directories, activation plan and successful apply')
    ctx=ep.context(args[:-2],root,repo,now,activation_reconciled=True)
    plan=ea.completed_plan(Path(args[-2]),root,ctx,now,check_age=False)
    applied=applied_archive(Path(args[-1]),root,ctx,plan,now)
    folder,mf,j,state,canonical,head,enabled=applied;archives=(*ctx['archives'],(plan[0],plan[1]),(folder,mf))
    candidate=plan[4]
    require(candidate==ep.candidate_source(ctx['cloudtrail_raw'])==(repo/REL).read_bytes()
        and j['candidate_sha256']==p.digest(candidate) and all(p.m.native.complete_manifest(f)==m for f,m in archives),
        'Exact enabled CloudTrail reconciliation failed')
    return {**ctx,'archives':archives,'activation_plan':plan,'activation_apply':folder,'activation_manifest':mf,
        'state':state,'canonical':canonical,'head':head,'cloudtrail_raw':candidate,'live':enabled,
        'hashes':{**ctx['hashes'],cp.FILE:p.digest(candidate)}}

def verify_final_noop(show,ctx,live):
    ea.verify_enabled_trail(ctx,live);r.verify_sink(ctx,live);r.verify_key(ctx,live)
    actual=ca.canonical_values(ctx['canonical']);bucket=ep.rec.BUCKET
    require(actual[ep.TRAIL]['enable_logging'] is True,'Archived activated trail differs')
    row=w.managed(show)[bucket];approved=w.managed(ctx['activation_plan'][3])[bucket]['after']
    # A successful apply may persist the already verified four inline mirror fields.
    # If not, accept only the exact previously reviewed refresh values and exact
    # old-to-new drift; all other rows still go through the strict no-op verifier.
    if row['before']==actual[bucket]:
        if actual[bucket]==approved:ep.rec.exact_legacy(actual[bucket],ctx,live)
        return {'bucket_mirror_fields':[],'other_reviewed_metadata_drift':r.verify_noop(show,ctx)}
    require(row['before']==approved,'Unexpected new bucket refresh values')
    normalized={**live,'trail-status':{**live['trail-status'],'IsLogging':False}}
    return ep.rec.verify_reviewed_noop(show,ctx,normalized)

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-cloudtrail-enable-final-review-*')),
        'Prior or uncertain final review attempt; preserve evidence')

def main():
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    ctx=context(sys.argv[1:],root,repo,now());archives=ctx['archives'];account=ctx['account']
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
            and git('rev-parse','HEAD')==commit and git('diff','--name-status',APPLY_COMMIT,'HEAD','--','automation/terraform')=='M\t'+REL
            and (tf/cp.FILE).read_bytes()==ctx['cloudtrail_raw'],'Only exact enabled source change permitted')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual==set(ctx['hashes']) and all((tf/x).is_file() and not (tf/x).is_symlink()
            and p.digest((tf/x).read_bytes())==ctx['hashes'][x] for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default')
            and all(p.m.native.complete_manifest(f)==m for f,m in archives),'Source/provider/backend or historical evidence differs')
    guard();print('STAGE 7 CLOUDTRAIL ACTIVATION SOURCE RECONCILIATION PASS: exact enabled candidate matches Git and applied state; 90 managed.',flush=True)
    time_gate(now(),start=True);no_attempt(root);require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Read ONLY: seven direct metadata reads (including fresh enabled trail status/config/selectors/tags), two state pulls, pinned provider refresh/no-op and temporary lock.')
    print('Expected 90 managed no-ops. No apply, data-event test, deployment or Project 2.')
    print('Same INR 4000 proxy (3850 + shared reserve 150); expires',DEADLINE,'UTC. Not a hard cap; actual bill/headroom unverified.')
    require(input('Type '+APPROVAL+' to authorize final read-only review: ').strip()==APPROVAL,'Owner declined final review')
    approved=now();time_gate(approved,start=True);guard();no_attempt(root)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-cloudtrail-enable-final-review-',dir=root));print('Private CloudTrail final review evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    vf=out/'approved-workload.tfvars.json';vf.write_text(json.dumps(ctx['inputs'],indent=2)+'\n')
    saved=out/'cloudtrail-enabled-noop.tfplan';reads=pulls=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':approved.isoformat(),
        'source_candidate_sha256':p.digest(ctx['cloudtrail_raw']),'apply_evidence':ctx['activation_apply'].name,
        'apply_manifest_sha256':p.digest((ctx['activation_apply']/'checksums.txt').read_bytes()),
        'archives':{f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives},
        'source_reconciled':True,'archived_live_activation_verified':True,'live_logging_verified':False,
        'final_noop':False,'state_unchanged_verified':False,'apply_attempted':False,'aws_mutations':False,
        'data_event_test':False,'formal_acceptance':False}
    planargs=['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-parallelism=4',
        '-var-file='+str(vf),'-out='+str(saved)]
    def call(label,args,timeout=120):
        time_gate(now());result=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(result.stdout);(out/(label+'.stderr')).write_bytes(result.stderr)
        require(result.returncode==0,label+' failed or changes detected; no apply; preserve evidence');return result.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('cloudtrail','get-trail'),('cloudtrail','get-trail-status'),('cloudtrail','get-event-selectors'),('cloudtrail','list-tags')},'Unexpected direct read')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def head(label):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    def terraform(label,args,timeout=120):
        nonlocal pulls
        require(args in (['version','-json'],['workspace','show'],['validate','-json'],['state','pull'],
            ['show','-json',str(ctx['activation_apply']/'state-after.stdout')],['show','-json',str(saved)],planargs),'Unexpected Terraform operation')
        if args==['state','pull']:pulls+=1;require(pulls<=2,'Excess state pulls')
        return call(label,['terraform','-chdir='+str(tf),*args],timeout)
    try:
        version=json.loads(terraform('version',['version','-json']));old=v.read_json(ctx['activation_apply'],'version')
        require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
            and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differs')
        valid=json.loads(terraform('validate',['validate','-json']))
        require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Pinned configuration validation differs')
        require(json.loads(terraform('canonical-enabled',['show','-json',str(ctx['activation_apply']/'state-after.stdout')]))==ctx['canonical'],'Applied state re-decode differs')
        guard();time_gate(now(),start=True)
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
        ident=aws('identity','sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
        p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
        before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],before)
        arn=ctx['trailarn'];live=deepcopy(ctx['live'])
        for label,op,args in (('trail','get-trail',('--name',arn)),('trail-status','get-trail-status',('--name',arn)),
            ('trail-selectors','get-event-selectors',('--trail-name',arn)),('trail-tags','list-tags',('--resource-id-list',arn))):
            live[label]=aws(label,'cloudtrail',op,*args)
        ea.verify_enabled_trail(ctx,live);report['live_logging_verified']=True
        guard();time_gate(now(),start=True)
        terraform('plan',planargs,420)
        final=json.loads(terraform('show',['show','-json',str(saved)]));report['reviewed_metadata_drift']=verify_final_noop(final,ctx,live)
        p.verify_state_same(before,json.loads(terraform('state-after',['state','pull'])))
        p.verify_head(ctx['head'],head('state-head-after'),ctx['key'])
        guard();time_gate(now());require((reads,pulls)==(MAX_READS,2),'Unexpected read/pull count')
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=90)
        print('STAGE 7 CLOUDTRAIL ENABLED FINAL NO-OP PASS: live logging ENABLED, exact reconciled source, 90 managed no-ops; protected state unchanged.')
        print('Actual data-event delivery and remaining Stage 7 controls/formal acceptance pending. No apply.')
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; preserve evidence.',file=sys.stderr);sys.exit(1)
