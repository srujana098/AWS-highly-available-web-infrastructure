"""Apply ONLY the exact approved, fresh one-rule-state saved plan; never replan."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('enable_plan',Path(__file__).with_name('stage7-eventbridge-enable-plan.py'))
ep=importlib.util.module_from_spec(spec);spec.loader.exec_module(ep)
z,q,l,r,a,g,p,m,e,d,v,w,require=ep.z,ep.q,ep.l,ep.r,ep.a,ep.g,ep.p,ep.m,ep.e,ep.d,ep.v,ep.w,ep.require
PLAN_NAME='stage7-eventbridge-enable-plan-ct3dm9m2'
PLAN_COMMIT='8ac491b5595bfd307296448191e71359c8b3d880'
PLAN_OBSERVED='2027-01-01T14:56:34.993558+00:00'
APPROVAL='APPLY-PROJECT1-EVENTBRIDGE-ENABLE'
MARKER='stage7-eventbridge-enable-apply-attempt.txt'
MAX_READS=8
AUTHORIZATION={
    'owner_approved':True,'scope':'exact-one-project1-eventbridge-rule-enable-only','activate_rule':True,
    'plan_evidence':PLAN_NAME,'plan_source_commit':PLAN_COMMIT,'plan_review':ep.AUTHORIZATION,'limit_inr':4000,
    'updates':1,'noops':79,'max_direct_reads':MAX_READS,
    'approved_at_utc':'2027-01-01T15:06:37+00:00',
    'review_deadline_utc':ep.AUTHORIZATION['review_deadline_utc'],
    'create_delete_replace':False,'new_plan':False,'publish_event':False,'deploy_application':False,'project2':False,
}

def cost_gate(gate,now,*,start=False):
    require(AUTHORIZATION is not None and gate==AUTHORIZATION and gate['owner_approved'] is True
        and gate['scope']=='exact-one-project1-eventbridge-rule-enable-only'
        and gate['plan_evidence']==PLAN_NAME and gate['plan_source_commit']==PLAN_COMMIT
        and gate['plan_review']==ep.AUTHORIZATION and gate['limit_inr']==4000
        and (gate['updates'],gate['noops'],gate['max_direct_reads'])==(1,79,MAX_READS)
        and gate['activate_rule'] is True
        and all(gate[k] is False for k in ('create_delete_replace','new_plan','publish_event','deploy_application','project2')),
        'Exact independent saved-plan activation approval required')
    reviewed=a.a.utc(gate['approved_at_utc']);deadline=a.a.utc(gate['review_deadline_utc'])
    require(a.a.utc(PLAN_OBSERVED)<=reviewed<=now<=deadline
        and deadline==a.a.utc(ep.AUTHORIZATION['review_deadline_utc']),'Activation apply review expired or invalid')
    if start:require((deadline-now).total_seconds()>=600,'Less than ten minutes remain; no apply')
    return 3850,150

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink()
        and not list(root.glob('stage7-eventbridge-enable-apply-*')),
        'Prior or uncertain apply attempt; preserve evidence, never retry')

def completed_plan(folder,root,ctx,now,*,check_age=True):
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-enable-plan-')
    require(folder.name==PLAN_NAME,'Exact reported successful activation plan required')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','validate','identity','state-head-before','state-before','state-show',
        'rule','targets','plan','show','state-after','state-head-after')
    common={'approved-workload.tfvars.json','terraform-cli.tfrc','candidate-deployment-events.tf.json','eventbridge-enablement.tfplan','results.json'}
    require(set(manifest)==common|{name+s for name in labels for s in ('.stdout','.stderr')},'Complete successful enablement plan archive inventory differs')
    j=json.loads((folder/'results.json').read_text());saved=folder/'eventbridge-enablement.tfplan';marker=root/ep.MARKER
    candidate=ep.candidate_source(ctx['raw'])
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==PLAN_COMMIT and j.get('observed_at_utc')==PLAN_OBSERVED
        and j.get('authorization')==ep.AUTHORIZATION and j.get('tracked_source_hashes')==ctx['hashes']
        and j.get('backend_sha256')==p.digest(ctx['backend_raw']) and j.get('disabled_source_sha256')==p.digest(ctx['raw'])
        and j.get('candidate_sha256')==p.digest(candidate)==manifest['candidate-deployment-events.tf.json']
        and (folder/'candidate-deployment-events.tf.json').read_bytes()==candidate
        and j.get('delivery_evidence')==ctx['delivery'].name
        and j.get('delivery_manifest_sha256')==p.digest((ctx['delivery']/'checksums.txt').read_bytes())
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in ctx['archives']}
        and j.get('aws_reads')==ep.MAX_READS
        and all(j.get(k) is True for k in ('plan_verified','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('apply_attempted','rule_enabled','event_published','aws_mutations','formal_acceptance'))
        and all(j.get(k)==n for k,n in {'update_count':1,'existing_noops':79,'create_count':0,'delete_count':0,'replacement_count':0}.items())
        and saved.stat().st_size>0 and j.get('plan_sha256')==manifest[saved.name]
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==ctx['inputs']
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n',
        'Exact completed plan journal, source, prior evidence or saved binary differs')
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(ctx['folder'],'version')
    valid=read('validate');ident=read('identity')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0
        and ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn']
        and read('state-show')==ctx['canonical'],'Archived tools, source validation, operator or canonical state differs')
    before=read('state-before');p.verify_state_same(ctx['state'],before);p.verify_state_same(before,read('state-after'))
    require(j['state_lineage']==before['lineage'] and j['state_serial']==before['serial'],'Archived state lineage or serial differs')
    for suffix in ('before','after'):p.verify_head(ctx['head'],read('state-head-'+suffix),ctx['key'])
    a.verify_rule(read('rule'),ctx['source'],ctx['account']);l.verify_target(read('targets'),ctx['source'],ctx['account'])
    show=read('show');stamp=a.a.utc(j['observed_at_utc']);plan_stamp=a.a.utc(show['timestamp'])
    require(plan_stamp<=stamp<=now,'Saved plan chronology differs')
    ep.cost_gate(ep.AUTHORIZATION,stamp);ep.cost_gate(ep.AUTHORIZATION,plan_stamp)
    if check_age:a.a.fresh(saved,show,j['observed_at_utc'],now)
    require(j.get('reviewed_metadata_drift')==ep.verify_plan(show,ctx['canonical'],ctx['inputs'],ctx['sub'],ctx['subscription_attributes']),
        'Exact one-state-change archived plan differs')
    return folder,manifest,j,show,candidate

def verify_enabled_rule(response,source,account):
    require(response.get('State')=='ENABLED','Production rule state is not enabled')
    a.verify_rule({**response,'State':'DISABLED'},source,account)

def verify_post(before,after,show,canonical_before,canonical_after):
    require(before['lineage']==after['lineage'] and after['serial']>before['serial'],'Applied state lineage/serial differs')
    old,new=w.state_rows(before),w.state_rows(after)
    oldcanon=l.state_values(canonical_before);actual=l.state_values(canonical_after);planned=w.managed(show)
    require(len(old)==len(new)==len(oldcanon)==len(planned)==len(actual)==80 and
        set(old)==set(new)==set(oldcanon)==set(planned)==set(actual),'Applied 80-resource inventory differs')
    for addr,row in planned.items():
        require(all(new[addr].get(k)==old[addr][k] for k in ('id','arn') if k in old[addr]),'Existing identity changed: '+addr)
        observed=actual[addr];expected=row['after']
        if addr==ep.RULE_ADDRESS:
            require(row['actions']==['update'] and row['before']==oldcanon[addr]
                and row['before']['state']=='DISABLED' and expected=={**row['before'],'state':'ENABLED'}
                and observed==expected,'Applied production rule differs from exact approved state')
        else:
            require(row['actions']==['no-op'],'Unexpected non-rule update')
            # Previously checked no-op metadata representations only. No new drift waiver.
            if observed not in (expected,oldcanon[addr]):
                require(addr==e.TOPIC_ADDRESS and e.changed(observed,expected)=={'policy'},'Existing state properties differ: '+addr)
                v.verify_policy(observed['policy'],expected['policy'])
    return actual

def main():
    require(len(sys.argv)==15,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY INTERRUPTED RETRY DELIVERY ENABLE_PLAN')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security'
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload'
    def check(start=False):return cost_gate(AUTHORIZATION,now(),start=start)
    gross,reserve=check(True);no_attempt(root)
    ctx=ep.context(sys.argv[1:-1],root,repo,now())
    folder,manifest,j,show,candidate=completed_plan(Path(sys.argv[-1]),root,ctx,now())
    archives=ctx['archives'];account=ctx['account'];source=ctx['source']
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
            and (tf/g.FILE).read_bytes()==ctx['raw'],'Tracked disabled source differs')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual==set(ctx['hashes']) and all((tf/x).is_file() and not (tf/x).is_symlink()
            and p.digest((tf/x).read_bytes())==ctx['hashes'][x] for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default'),
            'Source/provider/backend or private overrides differ')
    guard();require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Apply ONLY exact saved plan: one existing rule DISABLED to ENABLED; 79 unchanged. No create/delete/replace.')
    print('Normal matching ECS failure events may now log; no event publication, induced failure, new plan, deployment or Project 2.')
    print('Eight scoped reads, state checks, one exact saved-plan apply and temporary lock. Same INR 4000 estimate:',
        gross,'plus reserve',reserve,'; expires',AUTHORIZATION['review_deadline_utc'],'UTC. Not a hard cap.')
    print('Tracked source remains disabled until separate exact reconciliation. Do not run other Terraform operations.')
    require(input('Type '+APPROVAL+' to authorize exact saved-plan activation: ').strip()==APPROVAL,'Owner declined apply')
    check(True);guard();no_attempt(root);a.a.fresh(folder/'eventbridge-enablement.tfplan',show,j['observed_at_utc'],now())
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-eventbridge-enable-apply-',dir=root));print('Private activation apply evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    (out/'approved-workload.tfvars.json').write_text(json.dumps(ctx['inputs'],indent=2)+'\n')
    (out/'candidate-deployment-events.tf.json').write_bytes(candidate)
    original=folder/'eventbridge-enablement.tfplan';saved=out/'approved-eventbridge-enablement.tfplan';saved.write_bytes(original.read_bytes())
    require(p.digest(saved.read_bytes())==manifest[original.name],'Copied saved plan differs')
    reads=0
    report={'source_commit':commit,'plan_evidence':folder.name,'plan_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'plan_sha256':manifest[original.name],'candidate_sha256':p.digest(candidate),'authorization':AUTHORIZATION,
        'apply_attempted':False,'apply_returned_zero':False,'apply_succeeded':False,'state_verified':False,
        'rule_enabled_verified':False,'source_reconciled':False,'final_noop':False,'formal_acceptance':False,'event_published':False}
    def save():
        with (out/'results.json').open('w') as f:
            f.write(json.dumps(report,indent=2)+'\n');f.flush();os.fsync(f.fileno())
    def call(label,args,timeout=120):
        # Once apply is attempted, finish read-only post-state evidence even if
        # time expires. No further apply or mutation is permitted.
        if not report['apply_attempted']:check()
        result=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(result.stdout);(out/(label+'.stderr')).write_bytes(result.stderr)
        require(result.returncode==0,label+' failed; preserve private evidence, never retry apply');return result.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('events','describe-rule'),('events','list-targets-by-rule')},'Unexpected scoped read')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def head(label,*args):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account,*args)
    def rule(label):return aws(label,'events','describe-rule','--name',g.RULE,'--event-bus-name','default')
    def targets(label):return aws(label,'events','list-targets-by-rule','--rule',g.RULE,'--event-bus-name','default')
    save()
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-eventbridge-enable-apply-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in ctx['hashes']:(work/name).write_bytes(candidate if name==g.FILE else (tf/name).read_bytes())
            (data/'terraform.tfstate').write_bytes(ctx['backend_raw'])
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            def candidate_guard():
                guard()
                require({x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}
                    =={**ctx['hashes'],g.FILE:p.digest(candidate)}
                    and (data/'terraform.tfstate').read_bytes()==ctx['backend_raw']
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Private candidate/source changed')
            apply_args=['apply','-input=false','-no-color','-lock-timeout=60s','-parallelism=4',str(saved)]
            def terraform(label,args,timeout=120):
                require(args in (['version','-json'],['workspace','show'],['state','pull'],
                    ['show','-json',str(folder/'state-before.stdout')],['show','-json',str(saved)],
                    ['show','-json',str(out/'state-after.stdout')],apply_args),'Unexpected Terraform operation')
                return call(label,['terraform','-chdir='+str(work),*args],timeout)
            candidate_guard()
            version=json.loads(terraform('version',['version','-json']));old=v.read_json(folder,'version')
            require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
                and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
            require(json.loads(terraform('canonical-before',['show','-json',str(folder/'state-before.stdout')]))==ctx['canonical'],
                'Archived canonical state redecode differs')
            decoded=json.loads(terraform('show-approved',['show','-json',str(saved)]));require(decoded==show,'Original saved plan redecode differs')
            ep.verify_plan(decoded,ctx['canonical'],ctx['inputs'],ctx['sub'],ctx['subscription_attributes'])
            check(True);a.a.fresh(original,show,j['observed_at_utc'],now())
            ident=aws('identity','sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
            p.verify_head(ctx['head'],head('state-head-before'),ctx['key'])
            before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],before)
            a.verify_rule(rule('rule-before'),source,account);l.verify_target(targets('targets-before'),source,account)
            candidate_guard();check(True);a.a.fresh(original,show,j['observed_at_utc'],now())
            require(p.m.native.complete_manifest(folder)==manifest and all(p.m.native.complete_manifest(f)==mf for f,mf in archives)
                and p.digest(saved.read_bytes())==manifest[original.name],'Exact plan or prior evidence changed')
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
            report['apply_attempted']=True;save()
            print('Exact saved plan, original freshness, live disabled rule/target, protected state and cost gates PASS.',flush=True)
            result=terraform('apply',apply_args,420);report['apply_returned_zero']=True;save()
            require(b'Apply complete! Resources: 0 added, 1 changed, 0 destroyed.' in result,'Apply summary differs; never retry')
            report['apply_succeeded']=True;save()
            after=json.loads(terraform('state-after',['state','pull']))
            canonical=json.loads(terraform('canonical-after',['show','-json',str(out/'state-after.stdout')]))
            verify_post(before,after,show,ctx['canonical'],canonical)
            newhead=head('state-head-after');p.verify_head(newhead,newhead,ctx['key'])
            require(newhead['VersionId']!=ctx['head']['VersionId'],'New protected state version missing')
            p.verify_head(ctx['head'],head('state-old-version','--version-id',ctx['head']['VersionId']),ctx['key'])
            report['state_verified']=True;save()
            verify_enabled_rule(rule('rule-after'),source,account);l.verify_target(targets('targets-after'),source,account)
            candidate_guard();require(reads==MAX_READS and p.m.native.complete_manifest(folder)==manifest
                and all(p.m.native.complete_manifest(f)==mf for f,mf in archives),'Read count or historical evidence changed')
            report.update(rule_enabled_verified=True,managed=80,existing_noops=79,update_count=1)
            print('STAGE 7 EVENTBRIDGE ACTIVATION APPLY PASS: exact rule ENABLED, 79 unchanged, 80 managed identities retained.')
            print('Source reconciliation and final no-op remain pending. Do not run other Terraform operations.')
    finally:
        report.update(aws_reads=reads,observed_at_utc=now().isoformat());d.seal(out,report)
        if not report['rule_enabled_verified']:
            print('Journal: attempted',report['apply_attempted'],'| succeeded',report['apply_succeeded'],'| state verified',report['state_verified'])
            print('Preserve evidence; never retry an attempted apply.')

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; preserve private evidence, never retry an attempted apply.',file=sys.stderr);sys.exit(1)
