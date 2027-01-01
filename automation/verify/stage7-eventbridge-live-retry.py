"""One bounded read-only retry of the exact archived S3 versioning refresh timeout."""
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('event_live',Path(__file__).with_name('stage7-eventbridge-live-review.py'))
l=importlib.util.module_from_spec(spec);spec.loader.exec_module(l)
r,a,g,p,m,e,d,v,w,require=l.r,l.a,l.g,l.p,l.m,l.e,l.d,l.v,l.w,l.require
INTERRUPTED='stage7-eventbridge-live-review-cutf43d7'
INTERRUPTED_COMMIT='3cefffccc0d2a73882c576ceba2d0ca2d6b09413'
MARKER='stage7-eventbridge-live-retry-attempt.txt'
APPROVAL='RETRY-PROJECT1-EVENTBRIDGE-NOOP'
MAX_READS=3
PARALLELISM=4
RETRY_AUTHORIZATION={
    'owner_approved':True,'scope':'one-project1-eventbridge-read-only-noop-timeout-retry',
    'interrupted_evidence':INTERRUPTED,'interrupted_commit':INTERRUPTED_COMMIT,
    'original_review':l.REVIEW_AUTHORIZATION,'limit_inr':4000,
    'max_direct_reads':MAX_READS,'managed_noops':80,'parallelism':PARALLELISM,
    'approved_at_utc':'2027-01-01T13:07:49+00:00',
    'review_deadline_utc':'2027-01-01T14:07:49+00:00',
    'apply_authorized':False,'activate_rule':False,'publish_event':False,
    'deploy_application':False,'project2':False,
}

def cost_gate(gate,now,*,start=False):
    require(RETRY_AUTHORIZATION is not None and gate==RETRY_AUTHORIZATION,'Exact renewed read-only retry approval required')
    require(gate['owner_approved'] is True and gate['scope']=='one-project1-eventbridge-read-only-noop-timeout-retry'
        and gate['interrupted_evidence']==INTERRUPTED and gate['interrupted_commit']==INTERRUPTED_COMMIT
        and gate['original_review']==l.REVIEW_AUTHORIZATION and gate['limit_inr']==4000
        and (gate['max_direct_reads'],gate['managed_noops'],gate['parallelism'])==(MAX_READS,80,PARALLELISM)
        and all(gate[k] is False for k in ('apply_authorized','activate_rule','publish_event','deploy_application','project2')),
        'Retry scope differs')
    reviewed=a.a.utc(gate['approved_at_utc']);deadline=a.a.utc(gate['review_deadline_utc'])
    require(a.a.utc(l.REVIEW_AUTHORIZATION['approved_at_utc'])<=reviewed<=now<=deadline
        and 0<(deadline-reviewed).total_seconds()<=3600,'Renewed read-only retry review expired or invalid')
    if start:require((deadline-now).total_seconds()>=600,'Less than ten minutes remain; no retry')
    return 3850,150

def verify_timeout(stderr,stdout,canonical):
    items=l.state_values(canonical)
    bucket=items['aws_s3_bucket.access_logs']['bucket']
    config=items['aws_s3_bucket_versioning.access_logs']
    versioning=config['versioning_configuration']
    require(isinstance(bucket,str) and bucket.startswith('project1-web-logs-')
        and config['bucket']==bucket and isinstance(versioning,list) and len(versioning)==1
        and versioning[0]['status']=='Enabled','Archived exact access-log versioning not enabled')
    errors=re.findall(r'(?m)^\s*Error:\s*([^\n]+)',stderr)
    expected=("reading S3 Bucket Versioning ("+bucket+"): timeout while waiting for state to become "
        "'Enabled, Suspended, Disabled' (last state: 'Enabled', timeout: 2m0s): operation error S3: GetBucketVersioning, "
        "https response error StatusCode: 0, RequestID: , HostID: , canceled, context deadline exceeded")
    require(errors==[expected] and not re.search(r'Plan: \d+ to add, \d+ to change, \d+ to destroy',stdout),
        'Not the exact isolated archived S3 GetBucketVersioning timeout')

def interrupted_archive(folder,root,ctx,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-live-review-')
    require(folder.name==INTERRUPTED,'Exact interrupted review archive required')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','validate','canonical-after','identity','state-head-before','state-before',
        'rule','targets','key-alias','key-rotation','key-policy','log-group','log-policy','plan')
    common={'terraform-cli.tfrc','approved-workload.tfvars.json','eventbridge-noop.tfplan','results.json'}
    require(set(manifest)==common|{label+suffix for label in labels for suffix in ('.stdout','.stderr')},
        'Exact interrupted archive inventory differs')
    marker=root/l.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name,'Original review marker differs')
    j=json.loads((folder/'results.json').read_text())
    require(j.get('source_commit')==INTERRUPTED_COMMIT and j.get('authorization')==l.REVIEW_AUTHORIZATION
        and j.get('source_candidate_sha256')==p.digest(ctx['raw']) and j.get('apply_evidence')==ctx['folder'].name
        and j.get('apply_manifest_sha256')==p.digest((ctx['folder']/'checksums.txt').read_bytes())
        and j.get('aws_reads')==9 and j.get('source_reconciled') is True and j.get('live_configuration_verified') is True
        and all(j.get(k) is False for k in ('state_unchanged_verified','final_noop','rule_enabled','event_published',
            'aws_mutations','formal_acceptance','delivery_verified'))
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==ctx['inputs']
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n',
        'Interrupted live configuration journal differs')
    stamp=a.a.utc(j['observed_at_utc']);require(stamp<=now,'Interrupted review observed in future')
    l.cost_gate(l.REVIEW_AUTHORIZATION,stamp)
    read=lambda label:v.read_json(folder,label)
    version=read('version');old=v.read_json(ctx['folder'],'version')
    require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
        and (folder/'workspace.stdout').read_bytes().strip()==b'default','Interrupted tool/workspace differs')
    valid=read('validate');require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,
        'Interrupted source validation differs')
    require(read('canonical-after')==ctx['canonical'],'Interrupted canonical state differs')
    ident=read('identity');require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Interrupted operator differs')
    p.verify_head(ctx['head'],read('state-head-before'),ctx['key']);p.verify_state_same(ctx['state'],read('state-before'))
    a.verify_rule(read('rule'),ctx['source'],ctx['account']);l.verify_target(read('targets'),ctx['source'],ctx['account'])
    l.verify_key(read('key-alias'),read('key-rotation'),read('key-policy'),ctx['canonical'],ctx['source'],ctx['account'],ctx['kid'])
    l.verify_logs(read('log-group'),read('log-policy'),ctx['canonical'],ctx['source'],ctx['account'])
    # The errored binary is checksummed only. Never decode/copy/reuse/apply it.
    verify_timeout((folder/'plan.stderr').read_text(),(folder/'plan.stdout').read_text(),ctx['canonical'])
    return folder,manifest

def main():
    require(len(sys.argv)==12,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY INTERRUPTED')
    now=lambda:datetime.now(timezone.utc);root=Path.home()/'.local/share/project1-security';repo=Path(__file__).resolve().parents[2]
    tf=repo/'automation/terraform/workload'
    def check(*,start=False):return cost_gate(RETRY_AUTHORIZATION,now(),start=start)
    gross,reserve=check(start=True)
    _,ctx=r.reconcile(sys.argv[1:-1],root,repo,now(),with_context=True)
    interrupted,im=interrupted_archive(Path(sys.argv[-1]),root,ctx,now())
    archives=(*ctx['archives'],(interrupted,im))
    env={k:z for k,z in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        z=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(z.returncode==0,'Git source check failed');return z.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and not git('diff','--name-only',INTERRUPTED_COMMIT,'HEAD','--','automation/terraform')
            and (tf/g.FILE).read_bytes()==ctx['raw'],'Source changed after exact interrupted review')
        tracked={Path(z).name for z in git('ls-files','--',rel+'/').splitlines() if str(Path(z).parent)==rel and z.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={z.name for z in tf.iterdir() if z.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        backend=tf/'.terraform/terraform.tfstate'
        require(tracked==actual==set(ctx['hashes']) and all((tf/z).is_file() and not (tf/z).is_symlink()
            and p.digest((tf/z).read_bytes())==ctx['hashes'][z] for z in actual)
            and not any(z.name in ('terraform.tfvars','terraform.tfvars.json') or z.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for z in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==ctx['backend_raw']
            and (tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default'),
            'Source/provider/backend or private override differs')
    guard();marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink(),'Retry already attempted; preserve private evidence')
    require(sys.stdin.isatty(),'Use your interactive terminal')
    print('One read-only retry: archived nine metadata checks verified; three new scoped direct reads, state pulls and provider no-op refresh.')
    print('Reduced Terraform parallelism to 4 to reduce concurrent request pressure; no configuration or provider changes.')
    print('INR 4000 review:',gross,'plus shared reserve',reserve,'; expires',RETRY_AUTHORIZATION['review_deadline_utc'],'UTC. Not a hard cap.')
    print('No apply, activation, publishing, deployment or Project 2.')
    require(input('Type '+APPROVAL+' to approve read-only retry: ').strip()==APPROVAL,'Owner declined retry')
    check(start=True);guard();os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='stage7-eventbridge-live-retry-',dir=root));print('Private retry evidence directory:',out,flush=True)
    with marker.open('x') as lock:lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(ctx['inputs'],indent=2)+'\n')
    saved=out/'eventbridge-noop.tfplan';calls=0
    report={'source_commit':git('rev-parse','HEAD'),'source_candidate_sha256':p.digest(ctx['raw']),
        'interrupted_evidence':interrupted.name,'interrupted_manifest_sha256':p.digest((interrupted/'checksums.txt').read_bytes()),
        'archives':{f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives},
        'apply_evidence':ctx['folder'].name,'authorization':RETRY_AUTHORIZATION,
        'archived_live_configuration_verified':True,'archived_direct_reads':9,'source_reconciled':True,
        'final_noop':False,'state_unchanged_verified':False,'rule_enabled':False,'delivery_verified':False,
        'event_published':False,'aws_mutations':False,'formal_acceptance':False}
    def call(label,args,timeout=120):
        check();z=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(z.stdout);(out/(label+'.stderr')).write_bytes(z.stderr)
        require(z.returncode==0,label+' failed or changes detected; no apply; preserve evidence')
        return z.stdout
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1;require(calls<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object')},
            'Unexpected AWS operation')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    def h(label):return aws(label,'s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',ctx['account'])
    planargs=['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode','-parallelism=4',
        '-var-file='+str(varfile),'-out='+str(saved)]
    def terraform(label,args,timeout=120):
        require(args in (['version','-json'],['workspace','show'],['validate','-json'],['state','pull'],
            ['show','-json',str(ctx['folder']/'state-after.stdout')],['show','-json',str(saved)],planargs),'Unexpected Terraform operation')
        return call(label,['terraform','-chdir='+str(tf),*args],timeout)
    try:
        version=json.loads(terraform('version',['version','-json']));old=v.read_json(interrupted,'version')
        require(version['terraform_version']==old['terraform_version'] and version['provider_selections']==old['provider_selections']
            and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools/workspace differ')
        valid=json.loads(terraform('validate',['validate','-json']))
        require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Pinned source validation differs')
        require(json.loads(terraform('canonical-after',['show','-json',str(ctx['folder']/'state-after.stdout')]))==ctx['canonical'],
            'Archived state redecode differs')
        ident=aws('identity','sts','get-caller-identity')
        require(ident['Account']==ctx['account'] and ident['Arn']==ctx['owner']['Arn'],'Operator differs')
        p.verify_head(ctx['head'],h('state-head-before'),ctx['key'])
        current=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(ctx['state'],current)
        guard();check(start=True)
        terraform('plan',planargs,420)
        final=json.loads(terraform('show',['show','-json',str(saved)]))
        report['reviewed_metadata_drift']=l.verify_noop(final,ctx['canonical'],ctx['inputs'],ctx['sub'],ctx['subscription_attributes'])
        p.verify_state_same(current,json.loads(terraform('state-after',['state','pull'])))
        p.verify_head(ctx['head'],h('state-head-after'),ctx['key'])
        guard();require(calls==MAX_READS and all(p.m.native.complete_manifest(f)==mf for f,mf in archives),'Read count or archive changed')
        check();report.update(final_noop=True,state_unchanged_verified=True,managed_noops=80)
        print('STAGE 7 EVENTBRIDGE NO-OP RETRY PASS: archived six-resource live checks, 80 current managed no-ops; protected state unchanged.')
        print('Delivery, activation and formal acceptance remain pending. No apply or event publication.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; no apply; preserve private evidence.',file=sys.stderr);sys.exit(1)
