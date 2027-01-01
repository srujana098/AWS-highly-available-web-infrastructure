"""Reconcile exact applied activation source; separately approve final read-only no-op."""
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('activation_recovery',Path(__file__).with_name('stage7-eventbridge-enable-recovery.py'))
rec=importlib.util.module_from_spec(spec);spec.loader.exec_module(rec)
ea,ep,a,g,p,l,d,v,w,require=rec.ea,rec.ep,rec.a,rec.g,rec.p,rec.l,rec.d,rec.v,rec.w,rec.require
RECOVERY_NAME='stage7-eventbridge-enable-recovery-28lt9e5l'
RECOVERY_COMMIT='a769daf81571ae83d3819ec895bc6614a0149091'
REL='automation/terraform/workload/'+g.FILE
APPROVAL='VERIFY-PROJECT1-EVENTBRIDGE-FINAL-NOOP'
MARKER='stage7-eventbridge-enable-final-review-attempt.txt'
LABELS=('version','workspace','show-approved','canonical-archived','identity','state-head-before',
    'state-old-version','state-current','canonical-current','rule','targets','state-head-after')
MAX_READS=3
SCOPE={'scope':'one-project1-post-activation-final-noop-review','limit_inr':4000,'gross_proxy_inr':3850,
    'shared_reserve_inr':150,'max_direct_reads':MAX_READS,'state_pulls':2,'managed_noops':80,'parallelism':4,
    'review_deadline_utc':rec.SCOPE['review_deadline_utc'],'apply':False,'publish_event':False,
    'deploy_application':False,'project2':False}

def time_gate(now,*,start=False):
    rec.time_gate(now)
    if start:require((a.a.utc(SCOPE['review_deadline_utc'])-now).total_seconds()>=600,
        'Less than ten minutes remain; no final plan')

def recovery_archive(folder,root,ctx,plan,attempt,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-enable-recovery-')
    require(folder.name==RECOVERY_NAME,'Exact reported successful activation recovery required')
    mf=p.m.native.complete_manifest(folder)
    require(set(mf)=={'terraform-cli.tfrc','results.json'}|{label+s for label in LABELS for s in ('.stdout','.stderr')},
        'Exact completed recovery archive inventory differs')
    applied,am,aj,after,canonical=attempt
    j=json.loads((folder/'results.json').read_text());marker=root/rec.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==RECOVERY_COMMIT and j.get('scope')==rec.SCOPE
        and j.get('owner_approved') is True and j.get('aws_reads')==rec.MAX_READS and j.get('state_pulls')==1
        and j.get('apply_evidence')==applied.name and j.get('apply_manifest_sha256')==p.digest((applied/'checksums.txt').read_bytes())
        and j.get('plan_evidence')==plan[0].name and j.get('plan_manifest_sha256')==p.digest((plan[0]/'checksums.txt').read_bytes())
        and j.get('candidate_sha256')==aj['candidate_sha256']==p.digest(plan[4])
        and all(j.get(k) is True for k in ('legacy_mirror_verified','state_verified','rule_enabled_verified'))
        and all(j.get(k) is False for k in ('source_reconciled','final_noop','formal_acceptance','aws_mutations','apply_attempted','event_published'))
        and (j.get('managed'),j.get('existing_noops'),j.get('update_count'))==(80,79,1)
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n',
        'Successful recovery journal, source or historical evidence differs')
    approved=a.a.utc(j['approved_at_utc']);stamp=a.a.utc(j['observed_at_utc'])
    require(a.a.utc(aj['observed_at_utc'])<=approved<=stamp<=now,'Recovery chronology differs')
    rec.time_gate(approved,start=True);rec.time_gate(stamp)
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(applied,'version')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(rec.PROVIDER)=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and read('show-approved')==plan[3] and read('canonical-archived')==read('canonical-current')==canonical,
        'Archived pinned tools or canonical applied state differs')
    ident=read('identity');require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Recovery operator differs')
    latest=read('state-head-before');p.verify_head(latest,read('state-head-after'),ctx['key'])
    require(latest['VersionId']!=ctx['head']['VersionId'],'New protected state version missing')
    p.verify_head(ctx['head'],read('state-old-version'),ctx['key'])
    p.verify_state_same(after,read('state-current'))
    ea.verify_enabled_rule(read('rule'),ctx['source'],ctx['account']);l.verify_target(read('targets'),ctx['source'],ctx['account'])
    return folder,mf,j,after,canonical,latest

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink()
        and not list(root.glob('stage7-eventbridge-enable-final-review-*')),
        'Prior or uncertain final review attempt; preserve evidence')

def context(args,root,repo,now,*,cloudtrail_source=None):
    require(len(args)==16,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY INTERRUPTED RETRY DELIVERY ENABLE_PLAN ENABLE_APPLY RECOVERY')
    ctx=ep.context(args[:-3],root,repo,now,activation_reconciled=True,cloudtrail_source=cloudtrail_source)
    plan=ea.completed_plan(Path(args[-3]),root,ctx,now,check_age=False)
    attempted=rec.attempted_archive(Path(args[-2]),root,ctx,plan,now)
    folder,mf,j,state,canonical,head=recovery_archive(Path(args[-1]),root,ctx,plan,attempted,now)
    archives=(*ctx['archives'],(plan[0],plan[1]),(attempted[0],attempted[1]),(folder,mf))
    tf=repo/'automation/terraform/workload';candidate=plan[4]
    require((tf/g.FILE).read_bytes()==candidate==ep.candidate_source(ctx['raw'])
        and j['candidate_sha256']==p.digest(candidate)
        and all(p.m.native.complete_manifest(f)==m for f,m in archives),
        'Exact activation reconciliation failed')
    return {**ctx,'archives':archives,'recovery':folder,'recovery_manifest':mf,'state':state,
        'canonical':canonical,'head':head,'raw':candidate,'hashes':{**ctx['hashes'],g.FILE:p.digest(candidate)}}

def main():
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    ctx=context(sys.argv[1:],root,repo,now())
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
            and git('rev-parse','HEAD')==commit and git('diff','--name-status',RECOVERY_COMMIT,'HEAD','--','automation/terraform')=='M\t'+REL
            and (tf/g.FILE).read_bytes()==ctx['raw'],'Only exact activated source diff permitted')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual==set(ctx['hashes']) and all((tf/x).is_file() and not (tf/x).is_symlink()
            and p.digest((tf/x).read_bytes())==ctx['hashes'][x] for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default')
            and all(p.m.native.complete_manifest(f)==m for f,m in ctx['archives']),
            'Source/provider/backend, overrides or historical evidence differ')
    guard()
    print('STAGE 7 EVENTBRIDGE ACTIVATION SOURCE RECONCILIATION PASS: exact ENABLED candidate matches Git and verified applied state; 80 managed.',flush=True)
    time_gate(now(),start=True);no_attempt(root);require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Read ONLY: three exact direct reads, two state pulls, pinned Terraform refresh/no-op plan and temporary state lock.')
    print('Expected 80 no-ops. No apply, publishing, induced failure, deployment or Project 2.')
    print('Same INR 4000 proxy: 3850 plus shared reserve 150; expires',SCOPE['review_deadline_utc'],'UTC. Not a hard cap.')
    require(input('Type '+APPROVAL+' to approve final read-only no-op: ').strip()==APPROVAL,'Owner declined final no-op')
    time_gate(now(),start=True);guard();no_attempt(root)
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-eventbridge-enable-final-review-',dir=root));print('Private final review evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(ctx['inputs'],indent=2)+'\n')
    saved=out/'eventbridge-enabled-noop.tfplan'
    reads=pulls=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':now().isoformat(),
        'source_candidate_sha256':p.digest(ctx['raw']),'recovery_evidence':ctx['recovery'].name,
        'recovery_manifest_sha256':p.digest((ctx['recovery']/'checksums.txt').read_bytes()),
        'archives':{f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in ctx['archives']},
        'source_reconciled':True,'archived_live_activation_verified':True,'final_noop':False,'state_unchanged_verified':False,
        'apply_attempted':False,'aws_mutations':False,'event_published':False,'formal_acceptance':False}
    planargs=['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-parallelism=4',
        '-var-file='+str(varfile),'-out='+str(saved)]
    def call(label,args,timeout=120):
        time_gate(now());result=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(result.stdout);(out/(label+'.stderr')).write_bytes(result.stderr)
        require(result.returncode==0,label+' failed or changes detected; no apply; preserve evidence')
        return result.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object')},'Unexpected scoped read')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def head(label):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',ctx['account'])
    def terraform(label,args,timeout=120):
        nonlocal pulls
        require(args in (['version','-json'],['workspace','show'],['validate','-json'],['state','pull'],
            ['show','-json',str(ctx['recovery']/'state-current.stdout')],['show','-json',str(saved)],planargs),'Unexpected Terraform operation')
        if args==['state','pull']:pulls+=1;require(pulls<=2,'Excess state pulls')
        return call(label,['terraform','-chdir='+str(tf),*args],timeout)
    try:
        version=json.loads(terraform('version',['version','-json']));old=v.read_json(ctx['recovery'],'version')
        require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
            and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
        valid=json.loads(terraform('validate',['validate','-json']))
        require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Pinned configuration validation differs')
        require(json.loads(terraform('canonical-enabled',['show','-json',str(ctx['recovery']/'state-current.stdout')]))==ctx['canonical'],
            'Recovered state redecode differs')
        guard();time_gate(now(),start=True)
        fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
        ident=aws('identity','sts','get-caller-identity')
        require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
        p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
        before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],before)
        guard();time_gate(now(),start=True)
        terraform('plan',planargs,420)
        final=json.loads(terraform('show',['show','-json',str(saved)]))
        report['reviewed_metadata_drift']=l.verify_noop(final,ctx['canonical'],ctx['inputs'],ctx['sub'],ctx['subscription_attributes'])
        p.verify_state_same(before,json.loads(terraform('state-after',['state','pull'])))
        p.verify_head(ctx['head'],head('state-head-after'),ctx['key'])
        guard();time_gate(now());require(reads==MAX_READS and pulls==2,'Unexpected read/pull count')
        report.update(final_noop=True,state_unchanged_verified=True,managed_noops=80)
        print('STAGE 7 EVENTBRIDGE ENABLED FINAL NO-OP PASS: live activation archived, exact reconciled source, 80 current managed no-ops; protected state unchanged.')
        print('EventBridge component verified within tested scope. Real ECS-origin deployment failure was not induced. CloudTrail and Stage 7 formal acceptance remain pending.')
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; preserve private evidence.',file=sys.stderr);sys.exit(1)
