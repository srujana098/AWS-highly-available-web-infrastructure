"""Read-only recovery of the known successful activation apply. Never retry apply."""
from copy import deepcopy
from datetime import datetime,timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('enable_apply',Path(__file__).with_name('stage7-eventbridge-enable-apply.py'))
ea=importlib.util.module_from_spec(spec);spec.loader.exec_module(ea)
ep,a,g,p,l,d,v,w,require=ea.ep,ea.a,ea.g,ea.p,ea.l,ea.d,ea.v,ea.w,ea.require
APPLY_NAME='stage7-eventbridge-enable-apply-7t3xcog2'
APPLY_COMMIT='c460c6487eed080cdf6f25ad0f32fae395a2f7a7'
APPROVAL='RECOVER-PROJECT1-EVENTBRIDGE-ENABLE'
MARKER='stage7-eventbridge-enable-recovery-attempt.txt'
MAX_READS=6
# The owner's terminal confirmation is required for this distinct read-only
# operation, within the existing shared cost window. No fresh apply approval.
SCOPE={'scope':'one-project1-eventbridge-activation-read-only-recovery',
       'limit_inr':4000,'gross_proxy_inr':3850,'shared_reserve_inr':150,
       'max_direct_reads':MAX_READS,'state_pulls':1,
       'review_deadline_utc':ea.AUTHORIZATION['review_deadline_utc'],
       'apply':False,'plan':False,'publish_event':False,'deploy_application':False,'project2':False}
LABELS=('version','workspace','canonical-before','show-approved','identity','state-head-before',
    'state-before','rule-before','targets-before','apply','state-after','canonical-after')
PROVIDER='registry.terraform.io/hashicorp/aws'

def time_gate(now,*,start=False):
    require(a.a.utc(ea.AUTHORIZATION['approved_at_utc'])<=now<=a.a.utc(SCOPE['review_deadline_utc']),
        'Recovery cost window expired; obtain separate review')
    if start:
        require((a.a.utc(SCOPE['review_deadline_utc'])-now).total_seconds()>=120,
            'Less than two minutes remain; no live recovery reads')

def no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink()
        and not list(root.glob('stage7-eventbridge-enable-recovery-*')),
        'Prior or uncertain recovery attempt; preserve evidence')

def verify_legacy_post(before,after,show,canonical_before,canonical_after):
    # AWS provider v6.75.0 internal/service/events/rule.go explicitly derives
    # deprecated is_enabled from the returned API State. Only the exact False
    # -> True mirror is accepted, with the primary state already ENABLED.
    addr=ep.RULE_ADDRESS;planned=w.managed(show)[addr]
    old=planned['before'];expected=planned['after']
    observed=l.state_values(canonical_after)[addr]
    require(old.get('is_enabled') is False and expected.get('is_enabled') is False
        and observed.get('is_enabled') is True
        and old.get('state')=='DISABLED' and expected.get('state')==observed.get('state')=='ENABLED'
        and ea.e.changed(expected,observed)=={'is_enabled'},
        'Not the exact deprecated field mirror; preserve evidence')
    oldraw=w.state_rows(before)[addr];newraw=w.state_rows(after)[addr]
    require(oldraw.get('is_enabled') is False and newraw.get('is_enabled') is True
        and oldraw.get('state')=='DISABLED' and newraw.get('state')=='ENABLED',
        'Raw state does not confirm exact deprecated field mirror')
    # Apply the original strict verifier to an in-memory copy only. Never
    # alter the saved plan, historical evidence, or actual Terraform state.
    normalized=deepcopy(canonical_after)
    l.state_values(normalized)[addr]['is_enabled']=False
    ea.verify_post(before,after,show,canonical_before,normalized)
    return observed

def attempted_archive(folder,root,ctx,plan,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-enable-apply-')
    require(folder.name==APPLY_NAME,'Exact reported activation apply attempt required')
    manifest=p.m.native.complete_manifest(folder)
    common={'approved-workload.tfvars.json','terraform-cli.tfrc','candidate-deployment-events.tf.json',
            'approved-eventbridge-enablement.tfplan','results.json'}
    require(set(manifest)==common|{label+suffix for label in LABELS for suffix in ('.stdout','.stderr')},
        'Exact interrupted post-apply archive inventory differs')
    plan_folder,pm,pj,show,candidate=plan
    j=json.loads((folder/'results.json').read_text())
    marker=root/ea.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==APPLY_COMMIT and j.get('authorization')==ea.AUTHORIZATION
        and j.get('plan_evidence')==plan_folder.name
        and j.get('plan_manifest_sha256')==p.digest((plan_folder/'checksums.txt').read_bytes())
        and j.get('plan_sha256')==pm['eventbridge-enablement.tfplan']==manifest['approved-eventbridge-enablement.tfplan']
        and j.get('candidate_sha256')==p.digest(candidate)==manifest['candidate-deployment-events.tf.json']
        and (folder/'candidate-deployment-events.tf.json').read_bytes()==candidate
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==ctx['inputs']
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and j.get('aws_reads')==4
        and all(j.get(k) is True for k in ('apply_attempted','apply_returned_zero','apply_succeeded'))
        and all(j.get(k) is False for k in ('state_verified','rule_enabled_verified','source_reconciled',
            'final_noop','formal_acceptance','event_published'))
        and b'Apply complete! Resources: 0 added, 1 changed, 0 destroyed.' in (folder/'apply.stdout').read_bytes(),
        'Exact successful apply / interrupted post-verification journal differs')
    stamp=a.a.utc(j['observed_at_utc'])
    require(a.a.utc(ea.AUTHORIZATION['approved_at_utc'])<=stamp<=now,'Apply observation chronology differs')
    ea.cost_gate(ea.AUTHORIZATION,stamp)
    a.a.fresh(plan_folder/'eventbridge-enablement.tfplan',show,pj['observed_at_utc'],stamp)
    read=lambda name:v.read_json(folder,name)
    version=read('version');old=v.read_json(plan_folder,'version')
    require(version['terraform_version']==old['terraform_version']
        and version['provider_selections']==old['provider_selections']
        and version['provider_selections'].get(PROVIDER)=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and read('canonical-before')==ctx['canonical'] and read('show-approved')==show,
        'Archived pinned provider, workspace or decoded evidence differs')
    ident=read('identity');require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Archived operator differs')
    p.verify_head(ctx['head'],read('state-head-before'),ctx['key'])
    before=read('state-before');p.verify_state_same(ctx['state'],before)
    a.verify_rule(read('rule-before'),ctx['source'],ctx['account'])
    l.verify_target(read('targets-before'),ctx['source'],ctx['account'])
    after=read('state-after');canonical=read('canonical-after')
    verify_legacy_post(before,after,show,ctx['canonical'],canonical)
    return folder,manifest,j,after,canonical

def main():
    require(len(sys.argv)==16,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY INTERRUPTED RETRY DELIVERY ENABLE_PLAN ENABLE_APPLY')
    now=lambda:datetime.now(timezone.utc)
    root=Path.home()/'.local/share/project1-security';repo=Path(__file__).resolve().parents[2]
    tf=repo/'automation/terraform/workload'
    time_gate(now(),start=True);no_attempt(root)
    ctx=ep.context(sys.argv[1:-2],root,repo,now())
    plan=ea.completed_plan(Path(sys.argv[-2]),root,ctx,now(),check_age=False)
    folder,mf,j,after,canonical=attempted_archive(Path(sys.argv[-1]),root,ctx,plan,now())
    archives=(*ctx['archives'],(plan[0],plan[1]),(folder,mf))
    account=ctx['account']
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
            and git('rev-parse','HEAD')==commit and not git('diff','--name-only',APPLY_COMMIT,'HEAD','--','automation/terraform')
            and (tf/g.FILE).read_bytes()==ctx['raw'],'Tracked disabled source differs')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual==set(ctx['hashes']) and all((tf/x).is_file() and not (tf/x).is_symlink()
            and p.digest((tf/x).read_bytes())==ctx['hashes'][x] for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default')
            and all(p.m.native.complete_manifest(f)==m for f,m in archives),
            'Source/provider/backend, overrides or historical evidence differ')
    guard();require(sys.stdin.isatty(),'Use your interactive terminal')
    print('Archived exact update succeeded. Only deprecated is_enabled false -> true mirrors ENABLED; 79 no-ops and 80 identities verified offline.')
    print('Read ONLY: six exact direct reads, one protected state pull, local decoding. No plan, apply, event publish, deployment or Project 2.')
    print('Same INR 4000 proxy: 3850 plus shared reserve 150; expires',SCOPE['review_deadline_utc'],'UTC; not a hard cap.')
    require(input('Type '+APPROVAL+' to authorize read-only recovery: ').strip()==APPROVAL,'Owner declined recovery')
    time_gate(now(),start=True);guard();no_attempt(root)
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-eventbridge-enable-recovery-',dir=root))
    print('Private activation recovery evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    reads=0;pulls=0
    report={'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':now().isoformat(),
        'apply_evidence':folder.name,'apply_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'plan_evidence':plan[0].name,'plan_manifest_sha256':p.digest((plan[0]/'checksums.txt').read_bytes()),
        'candidate_sha256':j['candidate_sha256'],'legacy_mirror_verified':True,'state_verified':False,
        'rule_enabled_verified':False,'source_reconciled':False,'final_noop':False,
        'formal_acceptance':False,'aws_mutations':False,'apply_attempted':False,'event_published':False}
    def call(label,args,timeout=120):
        time_gate(now())
        result=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(result.stdout);(out/(label+'.stderr')).write_bytes(result.stderr)
        require(result.returncode==0,label+' failed; preserve evidence');return result.stdout
    def aws(label,service,op,*args):
        nonlocal reads
        reads+=1;require(reads<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('events','describe-rule'),('events','list-targets-by-rule')},'Unexpected scoped read')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def head(label,*args):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account,*args)
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-eventbridge-enable-recovery-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in ctx['hashes']:(work/name).write_bytes(plan[4] if name==g.FILE else (tf/name).read_bytes())
            (data/'terraform.tfstate').write_bytes(ctx['backend_raw'])
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            def tfcall(label,args):
                nonlocal pulls
                require(args in (['version','-json'],['workspace','show'],['state','pull'],
                    ['show','-json',str(folder/'state-after.stdout')],['show','-json',str(folder/'approved-eventbridge-enablement.tfplan')],
                    ['show','-json',str(out/'state-current.stdout')]),'Unexpected Terraform operation')
                if args==['state','pull']:
                    pulls+=1;require(pulls==1,'Excess state pulls')
                return call(label,['terraform','-chdir='+str(work),*args])
            version=json.loads(tfcall('version',['version','-json']));old=v.read_json(folder,'version')
            require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
                and tfcall('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
            require(json.loads(tfcall('show-approved',['show','-json',str(folder/'approved-eventbridge-enablement.tfplan')]))==plan[3]
                and json.loads(tfcall('canonical-archived',['show','-json',str(folder/'state-after.stdout')]))==canonical,
                'Archived saved plan or applied state re-decode differs')
            guard();time_gate(now(),start=True)
            fd=os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
            ident=aws('identity','sts','get-caller-identity');require(ident['Account']==account and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
            latest=head('state-head-before');p.verify_head(latest,latest,ctx['key'])
            require(latest['VersionId']!=ctx['head']['VersionId'],'New protected state version missing')
            p.verify_head(ctx['head'],head('state-old-version','--version-id',ctx['head']['VersionId']),ctx['key'])
            current=json.loads(tfcall('state-current',['state','pull']));p.verify_state_same(after,current)
            observed=json.loads(tfcall('canonical-current',['show','-json',str(out/'state-current.stdout')]))
            require(observed==canonical,'Current canonical state differs from archived applied state')
            ea.verify_enabled_rule(aws('rule','events','describe-rule','--name',g.RULE,'--event-bus-name','default'),ctx['source'],account)
            l.verify_target(aws('targets','events','list-targets-by-rule','--rule',g.RULE,'--event-bus-name','default'),ctx['source'],account)
            p.verify_head(latest,head('state-head-after'),ctx['key'])
            guard();require(reads==MAX_READS and pulls==1,'Unexpected read/pull count')
            report.update(state_verified=True,rule_enabled_verified=True,managed=80,existing_noops=79,update_count=1)
            print('STAGE 7 EVENTBRIDGE ACTIVATION RECOVERY PASS: live rule ENABLED, exact target, 80 managed identities; protected state unchanged during recovery.')
            print('No repeat apply. Source reconciliation and final refresh/no-op remain pending.')
    finally:
        report.update(aws_reads=reads,state_pulls=pulls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; preserve private evidence, never retry apply.',file=sys.stderr);sys.exit(1)
