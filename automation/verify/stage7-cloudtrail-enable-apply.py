"""Apply only the exact approved saved CloudTrail activation plan; never replan."""
from copy import deepcopy
from datetime import datetime,timezone,timedelta
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('cloudtrail_enable_plan',Path(__file__).with_name('stage7-cloudtrail-enable-plan.py'))
ep=importlib.util.module_from_spec(spec);spec.loader.exec_module(ep)
r,cp,ca,p,v,w,d,require=ep.r,ep.cp,ep.ca,ep.p,ep.v,ep.w,ep.d,ep.require
PLAN_NAME='stage7-cloudtrail-enable-plan-_30o7494'
PLAN_COMMIT='d4aea3f1fbd661df55457f8a6c4f5fce8e32216d'
APPROVAL='APPLY-PROJECT1-CLOUDTRAIL-ENABLE'
MARKER='stage7-cloudtrail-enable-apply-attempt.txt'
MAX_READS=12
DEADLINE=ep.DEADLINE
SCOPE={'scope':'one-exact-project1-cloudtrail-logging-activation-saved-plan-apply','plan_evidence':PLAN_NAME,
    'plan_source_commit':PLAN_COMMIT,'limit_inr':4000,'gross_proxy_inr':3850,'shared_reserve_inr':150,
    'actual_headroom_verified':False,'ongoing_data_event_charges_accepted':True,'review_deadline_utc':DEADLINE,
    'max_direct_reads':MAX_READS,'state_pulls':2,'updates':1,'existing_noops':89,'enable_logging':True,
    'new_plan':False,'create_delete_replace':False,'data_event_test':False,'deploy_application':False,'project2':False}
TRAIL_LABELS=('trail','trail-status','trail-selectors','trail-tags')
LABELS=('version','workspace','validate','identity','state-head-before','state-before','state-show',*TRAIL_LABELS,'plan','show','state-after','state-head-after')

def cost_gate(approved,now,*,start=False):
    end=ep.utc(DEADLINE)
    require(approved<=now<=end and 0<(end-approved).total_seconds()<=3600,'Separate exact activation approval expired or invalid')
    if start:require((end-now).total_seconds()>=600,'Less than ten minutes remain; no apply')

def freshness(folder,j,show,now,*,start=False):
    saved=folder/'cloudtrail-enablement.tfplan'
    r.a.a.fresh(saved,show,j['observed_at_utc'],now)
    if start:
        times=[ep.utc(j['observed_at_utc']),ep.utc(show['timestamp']),datetime.fromtimestamp(saved.stat().st_mtime,timezone.utc)]
        require((min(times)+timedelta(hours=1)-now).total_seconds()>=600,'Less than ten minutes of original plan freshness remain; no apply')

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-cloudtrail-enable-apply-*')),
        'Prior or uncertain activation apply attempt; preserve evidence, never retry')

def completed_plan(folder,root,ctx,now,*,check_age=True):
    folder=p.m.scope.checked_folder(folder,root,'stage7-cloudtrail-enable-plan-')
    require(folder.name==PLAN_NAME,'Exact reported successful activation plan required')
    mf=p.m.native.complete_manifest(folder)
    require(set(mf)=={'terraform-cli.tfrc','approved-workload.tfvars.json','candidate-cloudtrail.tf.json','cloudtrail-enablement.tfplan','results.json'}
        |{label+s for label in LABELS for s in ('.stdout','.stderr')},'Exact completed activation plan inventory differs')
    j=json.loads((folder/'results.json').read_text());marker=root/ep.MARKER;saved=folder/'cloudtrail-enablement.tfplan'
    candidate=ep.candidate_source(ctx['cloudtrail_raw'])
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==PLAN_COMMIT and j.get('scope')==ep.SCOPE and j.get('owner_approved') is True
        and j.get('tracked_source_hashes')==ctx['hashes'] and j.get('backend_sha256')==p.digest(ctx['backend_raw'])
        and j.get('disabled_source_sha256')==p.digest(ctx['cloudtrail_raw'])
        and j.get('candidate_sha256')==p.digest(candidate)==mf['candidate-cloudtrail.tf.json']
        and (folder/'candidate-cloudtrail.tf.json').read_bytes()==candidate
        and j.get('recovery_evidence')==ctx['recovery'][0].name
        and j.get('recovery_manifest_sha256')==p.digest((ctx['recovery'][0]/'checksums.txt').read_bytes())
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in ctx['archives']}
        and (j.get('aws_reads'),j.get('state_pulls'))==(ep.MAX_READS,2)
        and all(j.get(k) is True for k in ('plan_verified','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('apply_attempted','logging_enabled','aws_mutations','data_event_test','formal_acceptance'))
        and all(j.get(k)==n for k,n in {'update_count':1,'existing_noops':89,'create_count':0,'delete_count':0,'replacement_count':0}.items())
        and saved.stat().st_size>0 and mf[saved.name]==j.get('plan_sha256')
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==ctx['inputs']
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n',
        'Activation plan journal, candidate or saved binary differs')
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(ctx['applied'],'version');valid=read('validate');ident=read('identity')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(cp.PROVIDER)=='6.75.0' and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0
        and ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'] and read('state-show')==ctx['canonical'],
        'Archived tools, validation, operator or canonical state differs')
    before=read('state-before');p.verify_state_same(ctx['state'],before);p.verify_state_same(before,read('state-after'))
    require(j.get('state_lineage')==before['lineage'] and j.get('state_serial')==before['serial'],'Plan state lineage or serial differs')
    for suffix in ('before','after'):p.verify_head(ctx['head'],read('state-head-'+suffix),ctx['key'])
    live={**ctx['live'],**{label:read(label) for label in TRAIL_LABELS}};show=read('show')
    approved=ep.utc(j['approved_at_utc']);stamp=ep.utc(j['observed_at_utc']);plan_stamp=ep.utc(show['timestamp'])
    require(ep.utc(ctx['recovery'][2]['observed_at_utc'])<=approved<=plan_stamp<=stamp<=now,'Activation plan chronology differs')
    ep.time_gate(approved,approved,start=True);ep.time_gate(plan_stamp,approved,start=True);ep.time_gate(stamp,approved)
    require(j.get('reviewed_metadata_drift')==ep.verify_plan(show,ctx,live),'Archived exact activation plan differs')
    if check_age:freshness(folder,j,show,now,start=True)
    return folder,mf,j,show,candidate,live

def verify_enabled_trail(ctx,live):
    require(live['trail-status'].get('IsLogging') is True,'Live production CloudTrail logging not enabled')
    # Reuse all exact disabled configuration and tag checks except the explicitly changed status.
    r.verify_trail(ctx,{**live,'trail-status':{**live['trail-status'],'IsLogging':False}})

def verify_post(before,after,show,canonical_before,canonical_after):
    require(before['lineage']==after['lineage'] and after['serial']>before['serial'],'Applied state lineage or serial differs')
    old,new=w.state_rows(before),w.state_rows(after)
    original,actual=ca.canonical_values(canonical_before),ca.canonical_values(canonical_after);planned=w.managed(show)
    require(len(old)==len(new)==len(original)==len(actual)==len(planned)==90
        and set(old)==set(new)==set(original)==set(actual)==set(planned),'Exact 90-resource applied inventory differs')
    for addr,row in planned.items():
        require(all(new[addr].get(k)==old[addr][k] for k in ('id','arn') if k in old[addr]),'Existing identity changed: '+addr)
        observed=actual[addr];expected=row['after']
        if addr==ep.TRAIL:
            require(row['actions']==['update'] and row['before']==original[addr] and row['before']['enable_logging'] is False
                and expected=={**row['before'],'enable_logging':True} and observed==expected,'Applied trail differs from exact approved logging state')
        else:
            require(row['actions']==['no-op'],'Unexpected non-trail update')
            # Only already verified plan/prior metadata representations are accepted.
            if observed not in (expected,original[addr]):
                require(addr=='aws_sns_topic.stage7_alerts' and ep.rec.delta(observed,expected)=={'policy'},'Existing properties differ: '+addr)
                v.verify_policy(observed['policy'],expected['policy'])
    return actual

def main():
    require(len(sys.argv)==23,'Pass original 21 context evidence directories and completed activation plan')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    no_attempt(root);ep.time_gate(now(),start=True)
    ctx=ep.context(sys.argv[1:-1],root,repo,now());folder,mf,j,show,candidate,archived_live=completed_plan(Path(sys.argv[-1]),root,ctx,now())
    archives=(*ctx['archives'],(folder,mf));account=ctx['account']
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
            and git('rev-parse','HEAD')==commit and not git('diff','--name-only',PLAN_COMMIT,'HEAD','--','automation/terraform')
            and (tf/cp.FILE).read_bytes()==ctx['cloudtrail_raw'],'Tracked disabled source differs')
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
    print('Apply ONLY exact fresh saved plan: one existing Project 1 trail logging false to true, 89 unchanged; no creates/deletes/replacements.')
    print('Continued read/write S3 object events on the two exact Project 1 buckets may now incur CloudTrail, S3 and KMS usage charges.')
    print('Same INR 4000 proxy: 3850 + shared reserve 150. Actual account/project bill/headroom unverified; NOT a hard cap. May exceed estimate.')
    print('Separate terminal approval accepts ongoing scoped data-event costs; no added allowance. Deadline',DEADLINE,'UTC; original 60-minute plan freshness applies.')
    print('12 scoped direct reads, two state pulls, one exact saved-plan apply and temporary lock; no new plan, event test, deployment or Project 2.')
    print('Tracked source stays disabled until exact separate reconciliation. Do not run any other Terraform operation.')
    require(input('Type '+APPROVAL+' to authorize exact activation and ongoing event charges: ').strip()==APPROVAL,'Owner declined apply')
    approved=now();require(ep.utc(j['observed_at_utc'])<=approved,'Apply approval chronology differs')
    cost_gate(approved,now(),start=True);guard();no_attempt(root);freshness(folder,j,show,now(),start=True)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-cloudtrail-enable-apply-',dir=root));print('Private CloudTrail activation apply evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    (out/'approved-workload.tfvars.json').write_text(json.dumps(ctx['inputs'],indent=2)+'\n')
    (out/'candidate-cloudtrail.tf.json').write_bytes(candidate)
    original=folder/'cloudtrail-enablement.tfplan';saved=out/'approved-cloudtrail-enablement.tfplan';saved.write_bytes(original.read_bytes())
    require(p.digest(saved.read_bytes())==mf[original.name],'Saved plan copy differs')
    reads=pulls=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':approved.isoformat(),
        'plan_evidence':folder.name,'plan_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'plan_sha256':mf[original.name],'candidate_sha256':p.digest(candidate),
        'apply_attempted':False,'apply_returned_zero':False,'apply_succeeded':False,'state_verified':False,
        'logging_enabled_verified':False,'source_reconciled':False,'final_noop':False,'data_event_test':False,'formal_acceptance':False}
    def save():
        with (out/'results.json').open('w') as f:f.write(json.dumps(report,indent=2)+'\n');f.flush();os.fsync(f.fileno())
    def call(label,args,timeout=120):
        # Once attempted, finish read-only post-state evidence even if the time window elapses.
        if not report['apply_attempted']:cost_gate(approved,now())
        result=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(result.stdout);(out/(label+'.stderr')).write_bytes(result.stderr)
        require(result.returncode==0,label+' failed; preserve evidence, never retry apply');return result.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('cloudtrail','get-trail'),('cloudtrail','get-trail-status'),('cloudtrail','get-event-selectors'),('cloudtrail','list-tags')},'Unexpected scoped read')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def head(label,*args):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account,*args)
    def trail_reads(suffix):
        arn=ctx['trailarn']
        return {label:aws(label+'-'+suffix,'cloudtrail',op,*args) for label,op,args in (
            ('trail','get-trail',('--name',arn)),('trail-status','get-trail-status',('--name',arn)),
            ('trail-selectors','get-event-selectors',('--trail-name',arn)),('trail-tags','list-tags',('--resource-id-list',arn)))}
    save()
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-cloudtrail-enable-apply-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in ctx['hashes']:(work/name).write_bytes(candidate if name==cp.FILE else (tf/name).read_bytes())
            (data/'terraform.tfstate').write_bytes(ctx['backend_raw'])
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            def candidate_guard():
                guard()
                require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}=={**ctx['hashes'],cp.FILE:p.digest(candidate)}
                    and (data/'terraform.tfstate').read_bytes()==ctx['backend_raw']
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Private candidate/backend differs')
            apply_args=['apply','-input=false','-no-color','-lock-timeout=60s','-parallelism=4',str(saved)]
            def terraform(label,args,timeout=120):
                nonlocal pulls
                require(args in (['version','-json'],['workspace','show'],['state','pull'],
                    ['show','-json',str(folder/'state-before.stdout')],['show','-json',str(saved)],
                    ['show','-json',str(out/'state-after.stdout')],apply_args),'Unexpected Terraform operation')
                if args==['state','pull']:pulls+=1;require(pulls<=2,'Excess state pulls')
                return call(label,['terraform','-chdir='+str(work),*args],timeout)
            candidate_guard()
            version=json.loads(terraform('version',['version','-json']));old=v.read_json(folder,'version')
            require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
                and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
            require(json.loads(terraform('canonical-before',['show','-json',str(folder/'state-before.stdout')]))==ctx['canonical'],'Canonical baseline re-decode differs')
            decoded=json.loads(terraform('show-approved',['show','-json',str(saved)]));require(decoded==show,'Saved plan re-decode differs')
            ep.verify_plan(decoded,ctx,archived_live);cost_gate(approved,now(),start=True);freshness(folder,j,show,now(),start=True)
            ident=aws('identity','sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
            p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
            before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],before)
            live={**ctx['live'],**trail_reads('before')};ep.verify_plan(decoded,ctx,live)
            candidate_guard();cost_gate(approved,now(),start=True);freshness(folder,j,show,now(),start=True)
            require(p.digest(saved.read_bytes())==mf[original.name],'Saved plan hash differs')
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
            report['apply_attempted']=True;save()
            print('Exact saved plan, original freshness, live disabled trail/selectors, protected state and cost gates PASS.',flush=True)
            result=terraform('apply',apply_args,420);report['apply_returned_zero']=True;save()
            require(b'Apply complete! Resources: 0 added, 1 changed, 0 destroyed.' in result,'Apply summary differs, never retry')
            report['apply_succeeded']=True;save()
            after=json.loads(terraform('state-after',['state','pull']))
            canonical=json.loads(terraform('canonical-after',['show','-json',str(out/'state-after.stdout')]))
            verify_post(before,after,show,ctx['canonical'],canonical)
            newhead=head('state-head-after');p.verify_head(newhead,newhead,ctx['key'])
            require(newhead['VersionId']!=ctx['head']['VersionId'],'New protected state version missing')
            p.verify_head(ctx['head'],head('state-old-version','--version-id',ctx['head']['VersionId']),ctx['key'])
            report['state_verified']=True;save()
            verify_enabled_trail(ctx,trail_reads('after'))
            candidate_guard();require((reads,pulls)==(MAX_READS,2),'Unexpected read/pull count')
            report.update(logging_enabled_verified=True,managed=90,existing_noops=89,update_count=1)
            print('STAGE 7 CLOUDTRAIL ACTIVATION APPLY PASS: live logging ENABLED, 89 unchanged, 90 managed identities retained.')
            print('Source reconciliation, final no-op, bounded real delivery and formal acceptance remain pending. Do not run other Terraform operations.')
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());d.seal(out,report)
        if not report['logging_enabled_verified']:
            print('Journal: attempted',report['apply_attempted'],'| succeeded',report['apply_succeeded'],'| state verified',report['state_verified'])
            print('Preserve evidence; never retry an attempted apply.')

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; preserve evidence, never retry an attempted apply.',file=sys.stderr);sys.exit(1)
