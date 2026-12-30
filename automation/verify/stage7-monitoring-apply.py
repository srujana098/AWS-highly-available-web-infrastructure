"""Guarded monitoring-only saved-plan apply. Cost authorization intentionally closed until reviewed."""
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('monitor_plan',Path(__file__).with_name('stage7-monitoring-plan.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
p,w,require=m.p,m.w,m.require
APPROVAL='APPLY-PROJECT1-MONITORING'
MAX_READS=8
MAX_AGE=3600
# Owner explicitly renewed the six-hour bounded scenario on 2026-12-31 IST.
# Original plan freshness remains independently required; this is not a hard billing cap.
COST_AUTHORIZATION={
    'owner_approved':True,'limit_inr':2000,
    'conservative_gross_inr':'1850','bounded_test_reserve_inr':'150',
    'evidence_reference':'2026-12-31 IST owner matched December MTD total 32.71 USD and RDS 17.19 USD; non-RDS planning proxy and uncertainty reserve',
    'approved_plan_evidence':'stage7-monitoring-plan-lebp34ta',
    'reviewed_at_utc':'2026-12-30T19:38:54+00:00',
    'apply_authorized_until_utc':'2026-12-30T20:38:54+00:00',
    'test_window_hours':6,'test_review_deadline_utc':'2026-12-31T01:38:54+00:00'
}


def utc(value):
    require(isinstance(value,str),'Missing timestamp')
    t=datetime.fromisoformat(value.replace('Z','+00:00'))
    require(t.tzinfo is not None,'Timestamp has no timezone')
    return t


def verify_cost_authorization(gate,now):
    require(isinstance(gate,dict),'Cost gate closed: current gross estimate, reserve and explicit owner approval required')
    require(gate.get('owner_approved') is True and gate.get('limit_inr')==2000
        and isinstance(gate.get('evidence_reference'),str) and bool(gate['evidence_reference'].strip())
        and isinstance(gate.get('approved_plan_evidence'),str)
        and re.fullmatch(r'stage7-monitoring-plan-[A-Za-z0-9_-]+',gate['approved_plan_evidence']) is not None,
        'Exact owner cost authorization or evidence missing')
    try:
        gross=Decimal(str(gate['conservative_gross_inr']))
        reserve=Decimal(str(gate['bounded_test_reserve_inr']))
    except (InvalidOperation,TypeError,ValueError,KeyError):
        raise ValueError('Approved cost estimate is unavailable')
    require(gross.is_finite() and reserve.is_finite() and gross>=0 and reserve>0 and gross+reserve<=Decimal('2000'),
        'Conservative gross cost plus planned testing reserve exceeds approved lifetime limit')
    reviewed,valid_until=utc(gate['reviewed_at_utc']),utc(gate['apply_authorized_until_utc'])
    require(reviewed<=now<=valid_until and 0<(valid_until-reviewed).total_seconds()<=MAX_AGE,
        'Cost authorization expired or not currently valid')
    review_deadline=utc(gate.get('test_review_deadline_utc'))
    require(gate.get('test_window_hours')==6 and valid_until<=review_deadline
        and 0<(review_deadline-reviewed).total_seconds()<=21600,'Bounded testing review deadline differs')
    return gross,reserve



def no_prior_attempt(root):
    # An uncertain apply can leave a new KMS key even when named resources
    # are absent and state has not been updated. Never use absence to retry it.
    for archive in root.glob('stage7-monitoring-apply-*'):
        require(archive.is_dir() and not archive.is_symlink(),'Invalid prior monitoring apply archive')
        j=archive/'results.json'
        require(j.is_file() and not j.is_symlink(),'Incomplete prior monitoring apply archive; review manually')
        require(json.loads(j.read_text()).get('apply_attempted') is False,
            'Prior monitoring apply attempt exists; review evidence, never retry')

def fresh(original,show,observed,now):
    # Never measure freshness from the replayed copy's modification time.
    times=[utc(observed),datetime.fromtimestamp(original.stat().st_mtime,timezone.utc)]
    if isinstance(show.get('timestamp'),str): times.append(utc(show['timestamp']))
    require(all(t<=now for t in times) and (now-min(times)).total_seconds()<=MAX_AGE,
        'Original monitoring plan older than 60 minutes; prepare a fresh plan')


def completed_plan(archive,root,budget,baseline,base_inputs,state,head,backend,key,account,owner,src,source_raw,now):
    archive=p.m.scope.checked_folder(archive,root,'stage7-monitoring-plan-')
    manifest=p.m.native.complete_manifest(archive)
    j=json.loads((archive/'results.json').read_text())
    saved=archive/'monitoring.tfplan'
    common={'approved-workload.tfvars.json','terraform-cli.tfrc','monitoring.tfplan','results.json'}
    labels=['identity','version','workspace','show','state-after','state-head-after']
    replay=j.get('replayed_archive')
    if replay:
        require(isinstance(replay,str) and re.fullmatch(r'stage7-monitoring-plan-[A-Za-z0-9_-]+',replay) is not None
            and j.get('aws_reads')==2 and j.get('archived_aws_reads')==6,'Unexpected completed replay identity')
        original,original_manifest,approved,expected,old_show,before,stamp=m.read_interrupted(
            root/replay,root,budget,baseline,base_inputs,state,head,key,account,owner,src)
        require(j.get('replayed_archive_manifest_sha256')==p.digest((original/'checksums.txt').read_bytes())
            and j.get('original_plan_time_utc')==stamp.isoformat()
            and original_manifest['monitoring.tfplan']==manifest['monitoring.tfplan'],'Replayed original plan evidence differs')
        original_saved=original/'monitoring.tfplan'
        observed=stamp.isoformat()
    else:
        require(j.get('aws_reads')==7,'Expected complete seven-read original monitoring plan')
        labels+=['state-head-before','alarm-absence','dashboard-absence','topic-absence','alias-absence','state-before','validate','plan']
        original_saved=saved
        observed=j['observed_at_utc']
        before=json.loads((archive/'state-before.stdout').read_text())
        p.verify_head(head,json.loads((archive/'state-head-before.stdout').read_text()),key)
    require(set(manifest)==common|{label+suffix for label in labels for suffix in ('.stdout','.stderr')},
        'Completed monitoring plan archive inventory differs')
    require(j.get('plan_verified') is True and all(j.get(k) is False for k in ('apply_attempted','aws_mutations','formal_acceptance'))
        and j.get('budget_final_evidence')==budget.name
        and j.get('budget_final_manifest_sha256')==p.digest((budget/'checksums.txt').read_bytes())
        and j.get('plan_sha256')==manifest['monitoring.tfplan'] and j.get('source_sha256')==p.digest(source_raw)
        and j.get('backend_sha256')==p.digest(backend) and j.get('create_count')==9 and j.get('existing_noops')==65
        and re.fullmatch(r'[0-9a-f]{40}',j.get('source_commit','')) is not None,'Completed plan journal differs')
    inputs=json.loads((archive/'approved-workload.tfvars.json').read_text())
    require(p.valid_email(inputs.get(m.EMAIL)) and inputs=={**base_inputs,m.EMAIL:inputs[m.EMAIL]},
        'Approved private inputs differ')
    expected=m.rendered_source(src,baseline,account,inputs[m.EMAIL])
    show=json.loads((archive/'show.stdout').read_text())
    if replay: require(show==old_show and inputs==approved,'Replayed plan or inputs differ')
    m.verify_plan(show,baseline,inputs,expected,account)
    p.verify_state_same(state,before)
    p.verify_state_same(before,json.loads((archive/'state-after.stdout').read_text()))
    require(j.get('state_lineage')==before['lineage'] and j.get('state_serial')==before['serial'],'Plan lineage or serial differs')
    p.verify_head(head,json.loads((archive/'state-head-after.stdout').read_text()),key)
    identity=json.loads((archive/'identity.stdout').read_text())
    require(identity['Account']==account and identity['Arn']==owner['Arn'],'Archived operator differs')
    fresh(original_saved,show,observed,now)
    return archive,manifest,j,saved,original_saved,observed,inputs,expected,before,show


def verify_post_state(before,after,baseline,expected,account,state_key):
    require(before['lineage']==after['lineage'] and after['serial']>before['serial'],'Post-apply state lineage/serial differs')
    old,new=w.state_rows(before),w.state_rows(after)
    require(len(old)==65 and set(old)==set(w.managed(baseline)) and set(new)==set(old)|m.NEW,
        'Post-apply inventory differs from exactly 65 existing plus nine monitoring resources')
    for addr,v in old.items():
        require(all(new[addr].get(k)==v[k] for k in ('id','arn') if k in v),'Existing state identity differs')
    kms=new['aws_kms_key.stage7_alerts'];kid=kms.get('key_id')
    require(isinstance(kid,str) and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',kid) is not None
        and kms.get('arn')==f'arn:aws:kms:{p.REGION}:{account}:key/{kid}' and kms['arn']!=state_key,
        'New monitoring key identity differs or equals state encryption key')
    topic=f'arn:aws:sns:{p.REGION}:{account}:{m.TOPIC}'
    require(new['aws_sns_topic.stage7_alerts'].get('arn')==topic,'Monitoring topic identity differs')
    substitutions={'${aws_kms_key.stage7_alerts.key_id}':kid,'${aws_kms_key.stage7_alerts.arn}':kms['arn'],
        '${aws_sns_topic.stage7_alerts.arn}':topic}
    def resolve(v):
        if isinstance(v,str): return substitutions.get(v,v)
        if isinstance(v,list): return [resolve(x) for x in v]
        return v
    for addr,fields in expected.items():
        actual=new[addr]
        for k,v in fields.items():
            if k in ('depends_on','lifecycle'):continue
            if k in ('policy','dashboard_body'):
                require(isinstance(actual.get(k),str) and json.loads(actual[k])==json.loads(v),
                    'New state policy/dashboard differs: '+addr)
            elif addr.startswith('aws_cloudwatch_metric_alarm.') and k in ('ok_actions','insufficient_data_actions') and v==[]:
                require(k in actual and (actual[k] is None or actual[k]==[]),'Nonempty alarm recovery action: '+addr)
            else:
                require(actual.get(k)==resolve(v),'New state monitoring attribute differs: '+addr+' '+k)
        if 'tags' in fields:require(actual.get('tags_all')==m.TAGS,'New state effective project tags differ')
        if addr.startswith('aws_cloudwatch_metric_alarm.'):
            require(actual.get('actions_enabled') is False and not actual.get('metric_query'),'Alarm actions or query differ')


def main():
    require(len(sys.argv)==4,'Usage: stage7-monitoring-apply.py STAGE6_FINAL_AUDIT BUDGET_FINAL_REVIEW VERIFIED_MONITORING_PLAN')
    now=lambda:datetime.now(timezone.utc)
    gross,reserve=verify_cost_authorization(COST_AUTHORIZATION,now())
    root=Path.home()/'.local/share/project1-security'
    no_prior_attempt(root)
    budget,budget_manifest,baseline,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(
        Path(sys.argv[1]),Path(sys.argv[2]),root)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    source_raw=(repo/m.SOURCE).read_bytes();src=json.loads(source_raw)
    folder,manifest,j,saved,original_saved,observed,inputs,expected,before,show=completed_plan(
        Path(sys.argv[3]),root,budget,baseline,base_inputs,state,head,backend_raw,key,account,owner,src,source_raw,now())
    require(folder.name==COST_AUTHORIZATION['approved_plan_evidence'],'Cost authorization does not cover this exact plan evidence')
    env={k:v for k,v in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        r=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(r.returncode==0,'Git source check failed');return r.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and set(git('diff','--name-only',p.BASE,'HEAD','--',rel).splitlines())=={p.SOURCE,m.SOURCE}
            and not git('diff','--name-only',j['source_commit'],'HEAD','--',rel)
            and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA
            and p.m.blob_sha((repo/m.SOURCE).read_bytes())==m.SOURCE_SHA,'Exact workload source changed')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and all((tf/x).is_file() and not (tf/x).is_symlink() for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,'Source, input override or backend differs')
    guard()
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    print('Cost review: conservative gross INR',gross,'plus bounded test reserve INR',reserve,'within INR 2000; estimate, not hard cap.')
    print('Review costs by',COST_AUTHORIZATION['test_review_deadline_utc'],'UTC; resources continue billing unless separately paused.')
    print('One saved monitoring-only apply: 9 creates, 65 unchanged. No updates/deletes/replacements, new deployment, Project 2 or state migration.')
    print('Creates an encrypted topic and email subscription; AWS sends a confirmation to the privately approved address. Alarm actions remain disabled.')
    print('Up to 8 direct scoped metadata reads plus Terraform apply/state/locks; new monitoring and running workload may incur charges. Actual delivery and final drift verification remain pending.')
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-apply-',dir=root))
    print('Private evidence directory:',out,flush=True)
    (out/'approved-workload.tfvars.json').write_text(json.dumps(inputs,indent=2)+'\n')
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    copy=out/'approved-monitoring.tfplan';copy.write_bytes(saved.read_bytes())
    require(p.digest(copy.read_bytes())==manifest['monitoring.tfplan'],'Saved plan copy differs')
    report={'plan_evidence':folder.name,'plan_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'plan_sha256':manifest['monitoring.tfplan'],'budget_final_evidence':budget.name,'cost_authorization':COST_AUTHORIZATION,
        'apply_attempted':False,'apply_returned_zero':False,'apply_succeeded':False,'state_verified':False,'live_monitoring_verified':False,
        'subscription_confirmed':False,'email_delivery_verified':False,'final_noop':False,'formal_acceptance':False}
    calls=0
    def save(): (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    def call(label,args,timeout=120):
        r=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr);return r
    def terraform(label,args,timeout=120):
        require(args in (['version','-json'],['workspace','show'],['state','pull'],['show','-json',str(copy)],
            ['apply','-input=false','-no-color','-lock-timeout=60s',str(copy)]),'Unexpected Terraform operation')
        r=call(label,['terraform','-chdir='+str(tf),*args],timeout)
        require(r.returncode==0,label+' failed; preserve private evidence');return r.stdout
    def aws(label,service,op,*args,absent=None):
        nonlocal calls
        calls+=1
        require(calls<=MAX_READS and (service,op) in {('sts','get-caller-identity'),('s3api','head-object'),
            ('cloudwatch','describe-alarms'),('cloudwatch','get-dashboard'),('sns','get-topic-attributes'),('kms','describe-key')},'Unexpected AWS operation')
        r=call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60)
        if absent:
            require(m.missing(r,*absent),label+' exists or absence not established; do not overwrite');return None
        require(r.returncode==0,label+' failed; keep evidence private');return json.loads(r.stdout)
    def h(label,*args):
        return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account,*args)
    save()
    try:
        version=json.loads(terraform('version',['version','-json']))
        require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
            and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0','Pinned Terraform/provider differs')
        require(terraform('workspace',['workspace','show']).strip()==b'default','Workspace differs')
        redecode=json.loads(terraform('show-approved',['show','-json',str(copy)]))
        require(redecode==show,'Exact saved-plan redecode differs')
        m.verify_plan(redecode,baseline,inputs,expected,account)
        require(input('Type '+APPROVAL+' to authorize the nine saved-plan creates: ').strip()==APPROVAL,'Owner declined apply')
        verify_cost_authorization(COST_AUTHORIZATION,now());fresh(original_saved,show,observed,now())
        ident=aws('identity','sts','get-caller-identity')
        require(ident['Account']==account and ident['Arn']==owner['Arn'],'Current operator differs')
        p.verify_head(head,h('state-head-before'),key)
        alarm=aws('alarm-absence','cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,'--alarm-types','MetricAlarm','CompositeAlarm')
        require(not alarm.get('NextToken') and alarm.get('MetricAlarms')==[] and alarm.get('CompositeAlarms')==[],'Candidate alarm exists or incomplete response')
        aws('dashboard-absence','cloudwatch','get-dashboard','--dashboard-name',m.DASH,absent=({'ResourceNotFound','ResourceNotFoundException'},'GetDashboard'))
        aws('topic-absence','sns','get-topic-attributes','--topic-arn',f'arn:aws:sns:{p.REGION}:{account}:{m.TOPIC}',
            absent=({'NotFound','NotFoundException'},'GetTopicAttributes'))
        aws('alias-absence','kms','describe-key','--key-id',m.ALIAS,absent=({'NotFoundException'},'DescribeKey'))
        current=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(before,current)
        guard();verify_cost_authorization(COST_AUTHORIZATION,now());fresh(original_saved,show,observed,now())
        require(p.m.native.complete_manifest(folder)==manifest and p.m.native.complete_manifest(budget)==budget_manifest
            and p.digest(original_saved.read_bytes())==manifest['monitoring.tfplan']
            and p.digest(copy.read_bytes())==manifest['monitoring.tfplan'],'Exact original saved plan or evidence changed')
        if j.get('replayed_archive'):
            require(p.m.native.complete_manifest(original_saved.parent)['monitoring.tfplan']==manifest['monitoring.tfplan']
                and p.digest((original_saved.parent/'checksums.txt').read_bytes())==j['replayed_archive_manifest_sha256'],
                'Original replay archive changed')
        no_prior_attempt(root)
        print('Fresh identity, exact name absence, source, state, cost and saved plan gates: PASS.',flush=True)
        # This journal flag is saved before launching Terraform; any uncertain apply must never be retried.
        report['apply_attempted']=True;save()
        result=terraform('apply',['apply','-input=false','-no-color','-lock-timeout=60s',str(copy)],timeout=420)
        report['apply_returned_zero']=True;save()
        require(b'Apply complete! Resources: 9 added, 0 changed, 0 destroyed.' in result,'Apply summary differs; inspect journal/state')
        report['apply_succeeded']=True;save()
        post=json.loads(terraform('state-after',['state','pull']))
        verify_post_state(current,post,baseline,expected,account,key)
        latest=h('state-head-after');p.verify_head(latest,latest,key)
        require(latest['VersionId']!=head['VersionId'],'New exact KMS state version not observed')
        p.verify_head(head,h('state-old-version','--version-id',head['VersionId']),key)
        guard();report['state_verified']=True;save()
        print('MONITORING SAVED-PLAN APPLY AND STATE CHECK PASS: nine new resources; 65 existing identities retained.')
        print('Confirm the SNS email only if it matches the expected Project 1 topic. Live configuration, confirmation, delivery, alarm enablement and final no-op review are still pending.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());save()
        (out/'checksums.txt').write_text(''.join(p.digest(f.read_bytes())+'  '+f.name+'\n' for f in sorted(out.iterdir()) if f.is_file() and f.name!='checksums.txt'))
        if not report['state_verified']:
            print('Journal: apply attempted',report['apply_attempted'],'| apply succeeded',report['apply_succeeded'],'| state verified',report['state_verified'],flush=True)


if __name__=='__main__':
    try:main()
    except (ValueError,InvalidOperation,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print('STOP:',str(e) if type(e) is ValueError else type(e).__name__,'; preserve evidence; never reapply, import or delete uncertain resources.',file=sys.stderr)
        sys.exit(1)
