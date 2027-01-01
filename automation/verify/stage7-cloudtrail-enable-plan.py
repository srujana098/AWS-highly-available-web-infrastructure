"""One scoped private Terraform plan to enable the existing Project 1 trail."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('cloudtrail_recovery',Path(__file__).with_name('stage7-cloudtrail-live-recovery.py'))
rec=importlib.util.module_from_spec(spec);spec.loader.exec_module(rec)
r,cp,ca,p,v,w,d,require=rec.r,rec.cp,rec.ca,rec.p,rec.v,rec.w,rec.d,rec.require
RECOVERY='stage7-cloudtrail-live-recovery-z5vsoerv'
RECOVERY_COMMIT='416a321b39e3a9da9184d72de334f7de0114788c'
APPROVAL='PLAN-PROJECT1-CLOUDTRAIL-ENABLE'
MARKER='stage7-cloudtrail-enable-plan-attempt.txt'
TRAIL='aws_cloudtrail.'+cp.TRAIL_NAME
MAX_READS=7
DEADLINE='2027-01-01T17:15:00+00:00'
SCOPE={'scope':'one-project1-cloudtrail-enable-plan-only','limit_inr':4000,'gross_proxy_inr':3850,'shared_reserve_inr':150,
       'review_deadline_utc':DEADLINE,'direct_reads':MAX_READS,'state_pulls':2,'updates':1,'existing_noops':89,
       'parallelism':4,'apply':False,'enable_logging':False,'data_event_test':False,'deploy_application':False,'project2':False}
REC_LABELS=('version','workspace','show','identity','state-head-before','state-current','state-head-after')

def utc(s):return r.a.a.utc(s)

def time_gate(now,approved=None,*,start=False):
    end=utc(DEADLINE)
    require(now<=end,'Activation plan-only review window expired; obtain renewed approval')
    if approved is not None:
        require(approved<=now and (now-approved).total_seconds()<=3600,'Activation approval expired or invalid')
    if start:
        require((end-now).total_seconds()>=600,'Less than ten minutes remain; no activation plan')

def candidate_source(raw):
    old=json.loads(raw);edit=deepcopy(old);target=edit['resource']['aws_cloudtrail']
    require(set(target)=={cp.TRAIL_NAME} and target[cp.TRAIL_NAME]['enable_logging'] is False
        and raw.count(b'"enable_logging": false')==1,'Exact disabled trail source required')
    target[cp.TRAIL_NAME]['enable_logging']=True
    result=raw.replace(b'"enable_logging": false',b'"enable_logging": true')
    require(json.loads(result)==edit,'Only enable_logging may change')
    return result

def verify_plan(show,ctx,live):
    require(show.get('applyable') is True and show.get('complete') is True and show.get('errored') is False
        and not show.get('deferred_changes') and not show.get('action_invocations'),'Activation plan incomplete or not applyable')
    actual=ca.canonical_values(ctx['canonical']);change=w.managed(show)[TRAIL];before=change['before'];after=change['after']
    require(before==actual[TRAIL] and before['enable_logging'] is False
        and after=={**before,'enable_logging':True} and change['actions']==['update']
        and not change.get('replace_paths') and not change.get('importing') and not cp.unknown(change.get('after_unknown'))
        and not any(z['address']==TRAIL for z in show.get('resource_drift',[])),
        'Only exact existing trail logging false to true permitted')
    for key,root in (('before',show['prior_state']['values']['root_module']),('after',show['planned_values']['root_module'])):
        require([z['values'] for z in root['resources'] if z['address']==TRAIL]==[change[key]],'Exact prior/planned trail differs')
    # No-op verifier is reused only after independently proving the exact update.
    neutral=deepcopy(show);row=w.managed(neutral)[TRAIL];row['actions']=['no-op'];row['after']=deepcopy(before)
    return rec.verify_reviewed_noop(neutral,ctx,live)

def completed_recovery(folder,root,ctx,interrupted,now):
    original,mf,prior,show,review=interrupted
    folder=p.m.scope.checked_folder(folder,root,'stage7-cloudtrail-live-recovery-')
    require(folder.name==RECOVERY,'Exact reported successful recovery required')
    marker=root/rec.MARKER;manifest=p.m.native.complete_manifest(folder);j=json.loads((folder/'results.json').read_text())
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and set(manifest)=={'terraform-cli.tfrc','results.json'}|{label+s for label in REC_LABELS for s in ('.stdout','.stderr')}
        and j.get('source_commit')==RECOVERY_COMMIT and j.get('scope')==rec.SCOPE and j.get('owner_approved') is True
        and j.get('review_evidence')==original.name and j.get('review_manifest_sha256')==p.digest((original/'checksums.txt').read_bytes())
        and j.get('reviewed_metadata_drift')==review and (j.get('aws_reads'),j.get('state_pulls'),j.get('managed_noops'))==(3,1,90)
        and all(j.get(k) is True for k in ('source_reconciled','live_configuration_verified','final_noop','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('apply_attempted','aws_mutations','logging_enabled','data_event_test','formal_acceptance'))
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n',
        'Completed recovery journal or inventory differs')
    approved=utc(j['approved_at_utc']);stamp=utc(j['observed_at_utc'])
    require(utc(prior['observed_at_utc'])<=approved<=stamp<=now,'Recovery chronology differs')
    r.time_gate(approved);r.time_gate(stamp)
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(original,'version')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(cp.PROVIDER)=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default' and read('show')==show,'Saved no-op re-decode or tools differ')
    ident=read('identity');require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Recovery operator differs')
    for name in ('state-head-before','state-head-after'):p.verify_head(ctx['head'],read(name),ctx['key'])
    p.verify_state_same(ctx['state'],read('state-current'))
    return folder,manifest,j

def context(args,root,repo,now,*,activation_reconciled=False):
    require(len(args)==21,'Pass 19 original evidence directories, interrupted review and completed recovery')
    ctx=r.context(args[:-2],root,repo,now,activation_reconciled=activation_reconciled)
    interrupted=rec.archived_review(Path(args[-2]),root,ctx,now)
    recovered=completed_recovery(Path(args[-1]),root,ctx,interrupted,now)
    folder=interrupted[0]
    live={label:v.read_json(folder,label) if (folder/(label+'.stdout')).read_bytes().strip() else {} for label in rec.LIVE_LABELS}
    return {**ctx,'archives':(*ctx['archives'],(folder,interrupted[1]),(recovered[0],recovered[1])),
            'review':interrupted,'recovery':recovered,'live':live}

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-cloudtrail-enable-plan-*')),
        'Prior or uncertain activation plan attempt; preserve evidence')

def main():
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    time_gate(now(),start=True);no_attempt(root);ctx=context(sys.argv[1:],root,repo,now())
    candidate=candidate_source(ctx['cloudtrail_raw']);archives=ctx['archives'];account=ctx['account']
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
            and git('rev-parse','HEAD')==commit and not git('diff','--name-only',RECOVERY_COMMIT,'HEAD','--','automation/terraform')
            and (tf/cp.FILE).read_bytes()==ctx['cloudtrail_raw'],'Tracked disabled trail source differs')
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
    guard();require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Full disabled trail configuration and exact 90-noop recovery archives PASS.')
    print('Plan ONLY: existing Project 1 CloudTrail enable_logging false to true, 89 unchanged, no create/delete/replace.')
    print('Seven exact direct reads, two state pulls, pinned provider refresh/temporary lock; private candidate only.')
    print('Same INR 4000 proxy: 3850 + shared reserve 150; new plan-only deadline',DEADLINE,'UTC. Actual bill/headroom unverified; not a hard cap.')
    print('No apply, active logging, data-event test, deployment or Project 2. No additional recurring costs authorized.')
    require(input('Type '+APPROVAL+' to authorize this new plan-only window: ').strip()==APPROVAL,'Owner declined plan')
    approved=now();time_gate(approved,approved,start=True);guard();no_attempt(root)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-cloudtrail-enable-plan-',dir=root));print('Private CloudTrail activation plan evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    vf=out/'approved-workload.tfvars.json';vf.write_text(json.dumps(ctx['inputs'],indent=2)+'\n')
    (out/'candidate-cloudtrail.tf.json').write_bytes(candidate)
    saved=out/'cloudtrail-enablement.tfplan';reads=pulls=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':approved.isoformat(),
        'tracked_source_hashes':ctx['hashes'],'backend_sha256':p.digest(ctx['backend_raw']),
        'disabled_source_sha256':p.digest(ctx['cloudtrail_raw']),'candidate_sha256':p.digest(candidate),
        'recovery_evidence':ctx['recovery'][0].name,'recovery_manifest_sha256':p.digest((ctx['recovery'][0]/'checksums.txt').read_bytes()),
        'archives':{f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives},
        'plan_verified':False,'state_unchanged_verified':False,'apply_attempted':False,
        'logging_enabled':False,'aws_mutations':False,'data_event_test':False,'formal_acceptance':False}
    def call(label,args,timeout=120,code=0):
        time_gate(now(),approved);res=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(res.stdout);(out/(label+'.stderr')).write_bytes(res.stderr)
        require(res.returncode==code,label+' failed or unexpected changes; preserve evidence');return res.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('cloudtrail','get-trail'),('cloudtrail','get-trail-status'),('cloudtrail','get-event-selectors'),('cloudtrail','list-tags')},'Unexpected direct read')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def head(label):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-cloudtrail-enable-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in ctx['hashes']:(work/name).write_bytes(candidate if name==cp.FILE else (tf/name).read_bytes())
            (data/'terraform.tfstate').write_bytes(ctx['backend_raw'])
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            def candidate_guard():
                guard()
                require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}=={**ctx['hashes'],cp.FILE:p.digest(candidate)}
                    and (data/'terraform.tfstate').read_bytes()==ctx['backend_raw']
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Private candidate/backend differs')
            planargs=['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-parallelism=4',
                '-var-file='+str(vf),'-out='+str(saved)]
            def terraform(label,args,timeout=120,code=0):
                nonlocal pulls
                require(args in (['version','-json'],['workspace','show'],['validate','-json'],['state','pull'],
                    ['show','-json',str(out/'state-before.stdout')],['show','-json',str(saved)],planargs),'Unexpected Terraform operation')
                if args==['state','pull']:pulls+=1;require(pulls<=2,'Excess state pulls')
                return call(label,['terraform','-chdir='+str(work),*args],timeout,code)
            candidate_guard()
            version=json.loads(terraform('version',['version','-json']));old=v.read_json(ctx['applied'],'version')
            require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
                and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
            valid=json.loads(terraform('validate',['validate','-json']))
            require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Candidate validation differs')
            candidate_guard();time_gate(now(),approved,start=True)
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
            ident=aws('identity','sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
            p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
            before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],before)
            require(json.loads(terraform('state-show',['show','-json',str(out/'state-before.stdout')]))==ctx['canonical'],'Canonical state differs')
            arn=ctx['trailarn'];live=deepcopy(ctx['live'])
            for label,op,args in (('trail','get-trail',('--name',arn)),('trail-status','get-trail-status',('--name',arn)),
                ('trail-selectors','get-event-selectors',('--trail-name',arn)),('trail-tags','list-tags',('--resource-id-list',arn))):
                live[label]=aws(label,'cloudtrail',op,*args)
            r.verify_trail(ctx,live);candidate_guard();time_gate(now(),approved,start=True)
            terraform('plan',planargs,420,2)
            show=json.loads(terraform('show',['show','-json',str(saved)]));drift=verify_plan(show,ctx,live)
            p.verify_state_same(before,json.loads(terraform('state-after',['state','pull'])))
            p.verify_head(ctx['head'],head('state-head-after'),ctx['key'])
            candidate_guard();time_gate(now(),approved);require((reads,pulls)==(MAX_READS,2),'Unexpected read/pull count')
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before['lineage'],state_serial=before['serial'],create_count=0,update_count=1,delete_count=0,
                replacement_count=0,existing_noops=89,reviewed_metadata_drift=drift)
            print('STAGE 7 CLOUDTRAIL ACTIVATION PLAN PASS: exact one logging flag update, 89 no-ops, zero creates/deletes/replacements.')
            print('Nothing applied; logging remains DISABLED, protected state unchanged. Separate saved-plan apply approval required.')
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; preserve private evidence.',file=sys.stderr);sys.exit(1)
