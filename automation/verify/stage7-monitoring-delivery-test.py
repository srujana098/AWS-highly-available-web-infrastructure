"""Exactly one owner-approved direct SNS email test; no CloudWatch state/action changes.
A successful publish is not proof of receipt. Confirm using the emailed code locally.
"""
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import getpass
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('monitor_live',Path(__file__).with_name('stage7-monitoring-live-review.py'))
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
a,m,p,w,require=v.a,v.m,v.p,v.w,v.require
APPROVAL='TEST-PROJECT1-MONITORING-EMAIL'
SUBJECT='Project 1 monitoring delivery test'
MARKER='stage7-monitoring-delivery-attempt.lock'
MAX_READS=9
OPERATIONS={('sts','get-caller-identity'),('s3api','head-object'),('cloudwatch','describe-alarms'),
    ('sns','get-topic-attributes'),('sns','list-subscriptions-by-topic'),('sns','get-subscription-attributes'),
    ('kms','describe-key'),('kms','get-key-policy')}
UUID=r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
PUBLISH_LABELS=('identity','state-head-before','state','alarms','topic','subscriptions','subscription',
    'key-alias','key-policy','publish','state-head-after')

# Delivery-only renewal after the owner reviewed December 2026 Cost Explorer
# Project-tag totals (credits excluded) and explicitly raised the allowance.
# Do NOT modify the archived apply authorization or extend any apply rights.
DELIVERY_COST_AUTHORIZATION={
    'owner_approved':True,'scope':'one-direct-project1-sns-delivery-test',
    'limit_inr':2200,'conservative_gross_inr':'2040','bounded_test_reserve_inr':'150',
    'project1_tagged_usd':'13.94','all_untagged_usd':'3.33',
    'planning_inr_per_usd':'100','currency_tax_uncertainty_multiplier':'1.18',
    'evidence_reference':'Owner-supplied December 2026 Project tag report; credits excluded; all untagged charges conservatively assigned to Project 1; explicit INR 2200 approval',
    'approved_apply_evidence':'stage7-monitoring-apply-032k0vu9',
    'approved_live_evidence':'stage7-monitoring-live-review-897qu_c8',
    'reviewed_at_utc':'2026-12-31T16:33:08+00:00','test_review_deadline_utc':'2026-12-31T17:33:08+00:00'
}


def verify_delivery_authorization(gate,now,apply_name,live_name,historical_cost,*,publish=False):
    require(isinstance(gate,dict) and gate.get('owner_approved') is True
        and gate.get('scope')=='one-direct-project1-sns-delivery-test' and gate.get('limit_inr')==2200
        and gate.get('approved_apply_evidence')==apply_name and gate.get('approved_live_evidence')==live_name
        and apply_name=='stage7-monitoring-apply-032k0vu9' and live_name=='stage7-monitoring-live-review-897qu_c8'
        and isinstance(gate.get('evidence_reference'),str) and bool(gate['evidence_reference'].strip())
        and historical_cost==a.COST_AUTHORIZATION,'Delivery-only owner approval or exact archive identity differs')
    try:
        tagged,untagged,fx,mult,gross,reserve=(Decimal(str(gate[k])) for k in (
            'project1_tagged_usd','all_untagged_usd','planning_inr_per_usd','currency_tax_uncertainty_multiplier',
            'conservative_gross_inr','bounded_test_reserve_inr'))
    except (InvalidOperation,TypeError,ValueError,KeyError):
        raise ValueError('Delivery cost review unavailable')
    require(all(x.is_finite() for x in (tagged,untagged,fx,mult,gross,reserve))
        and tagged==Decimal('13.94') and untagged==Decimal('3.33')
        and fx>=100 and mult>=Decimal('1.18') and gross>=(tagged+untagged)*fx*mult
        and reserve>=150 and gross+reserve<=Decimal('2200'),'Delivery cost estimate exceeds approval or omits conservative reserve')
    reviewed,expires=a.utc(gate['reviewed_at_utc']),a.utc(gate['test_review_deadline_utc'])
    require(reviewed<=now<=expires and 0<(expires-reviewed).total_seconds()<=3600,
        'Renewed delivery cost window expired or invalid; obtain renewed cost review before AWS reads')
    if publish:
        require((expires-now).total_seconds()>=180,'Less than three minutes remain for publish and final state check; no publish')
    return gross,reserve


def seal(folder,report):
    (folder/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    (folder/'checksums.txt').write_text(''.join(p.digest(f.read_bytes())+'  '+f.name+'\n'
        for f in sorted(folder.iterdir()) if f.is_file() and f.name!='checksums.txt'))


def verify_live_archive(folder,root,apply_folder,post,latest,account,owner,key,email):
    folder=p.m.scope.checked_folder(folder,root,'stage7-monitoring-live-review-')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','identity','state-head-before','state','alarms','dashboard','topic','subscriptions',
        'subscription','topic-tags','key-alias','key-policy','key-rotation','key-tags','alarm-tags-0','alarm-tags-1','alarm-tags-2','state-head-after')
    require(set(manifest)=={'terraform-cli.tfrc','results.json'}|{k+s for k in labels for s in ('.stdout','.stderr')},
        'Completed confirmed live review archive inventory differs')
    j=json.loads((folder/'results.json').read_text())
    require(j.get('apply_evidence')==apply_folder.name
        and j.get('apply_manifest_sha256')==p.digest((apply_folder/'checksums.txt').read_bytes())
        and j.get('aws_reads')==16
        and all(j.get(k) is True for k in ('live_monitoring_verified','subscription_confirmed','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('email_delivery_verified','alarm_actions_enabled','final_noop','formal_acceptance','aws_mutations')),
        'Successful confirmed read-only monitoring review required')
    read=lambda label:v.read_json(folder,label)
    ident=read('identity')
    require(ident['Account']==account and ident['Arn']==owner['Arn'],'Archived review identity differs')
    p.verify_head(latest,read('state-head-before'),key);p.verify_head(latest,read('state-head-after'),key)
    p.verify_state_same(post,read('state'))
    rows=w.state_rows(post);topic=rows['aws_sns_topic.stage7_alerts']['arn']
    require(v.verify_alarms(read('alarms'),rows,account,topic)==j['alarm_states'],'Archived alarm states differ')
    v.verify_dashboard(read('dashboard'),rows,account)
    t=read('topic');v.verify_topic(t,rows,account,topic)
    sub=v.verify_subscription(read('subscriptions'),topic,email,account,t['Attributes'])
    require(bool(sub),'Archive subscription not confirmed')
    v.verify_subscription_attributes(read('subscription'),sub,topic,email,account)
    v.tags(read('topic-tags'))
    v.verify_key(read('key-alias'),rows,account)
    v.verify_policy(read('key-policy')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
    require(read('key-rotation')['KeyRotationEnabled'] is True,'Archived KMS rotation differs')
    v.tags(read('key-tags'),'TagKey','TagValue')
    for i in range(3):v.tags(read('alarm-tags-'+str(i)))
    return folder,manifest,sub


def require_no_attempt(root):
    marker=root/MARKER
    require(not marker.exists() and not marker.is_symlink(),'Prior publish attempt marker exists: never resend; review private evidence')
    for d in root.glob('stage7-monitoring-delivery-test-*'):
        require(d.is_dir() and not d.is_symlink(),'Ambiguous delivery evidence')
        f=d/'results.json'
        require(f.is_file() and not f.is_symlink() and json.loads(f.read_text()).get('publish_attempted') is False,
            'Prior publish attempt or incomplete evidence: never resend')


def mark_attempt(root,out):
    # Atomic persistent marker prevents parallel sends and survives ambiguous CLI failures.
    with os.fdopen(os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as f:
        f.write(out.name+'\n');f.flush();os.fsync(f.fileno())


def verify_message_id(response):
    value=response.get('MessageId')
    require(isinstance(value,str) and re.fullmatch(UUID,value,re.I) is not None and not response.get('SequenceNumber'),
        'Unexpected SNS publish response; do not resend')
    return value


def match_code(entered,digest):
    return bool(re.fullmatch(r'[0-9a-fA-F]{16}',entered)) and secrets.compare_digest(p.digest(entered.lower().encode()),digest)


def receipt(folder,root):
    folder=p.m.scope.checked_folder(folder,root,'stage7-monitoring-delivery-test-')
    manifest=p.m.native.complete_manifest(folder)
    labels=PUBLISH_LABELS
    require(set(manifest)=={'terraform-cli.tfrc','results.json'}|{k+s for k in labels for s in ('.stdout','.stderr')},
        'Successful complete publish evidence required')
    j=json.loads((folder/'results.json').read_text())
    marker=root/MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('aws_reads')==MAX_READS and j.get('publish_calls')==1
        and all(j.get(k) is True for k in ('publish_attempted','publish_accepted','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('email_delivery_verified','cloudwatch_delivery_verified','alarm_actions_enabled','formal_acceptance'))
        and j.get('subject')==SUBJECT and re.fullmatch(r'[0-9a-f]{64}',j.get('receipt_code_sha256',''))
        and verify_message_id(v.read_json(folder,'publish'))==j['message_id'],'Successful exact one-message publish evidence required')
    # Receipt mode is local only; never publish again even if the code is not received.
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    print('Check the approved monitoring inbox or spam folder for subject:',SUBJECT)
    print('Paste only the 16-character delivery code from that email, not an SNS token or link. Enter to defer.')
    code=getpass.getpass('Delivery code (hidden): ').strip()
    if not code:
        print('Receipt pending. No resend. To verify later, run this script with --receipt and the private delivery evidence path.')
        return
    require(match_code(code,j['receipt_code_sha256']),'Code did not match; no receipt verified and no resend')
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-delivery-receipt-',dir=root))
    seal(out,{'delivery_evidence':folder.name,'delivery_manifest_sha256':p.digest((folder/'checksums.txt').read_bytes()),
        'message_id':j['message_id'],'receipt_code_sha256':j['receipt_code_sha256'],'private_owner_code_match':True,
        'email_delivery_verified':True,'cloudwatch_delivery_verified':False,'alarm_actions_enabled':False,'formal_acceptance':False,
        'aws_reads':0,'publish_calls':0,'observed_at_utc':datetime.now(timezone.utc).isoformat()})
    print('Private receipt evidence directory:',out)
    print('STAGE 7 SNS EMAIL DELIVERY PASS: exact test code supplied by owner. No CloudWatch alarm delivery or enablement tested.')


def main():
    root=Path.home()/'.local/share/project1-security'
    if len(sys.argv)==3 and sys.argv[1]=='--receipt':
        receipt(Path(sys.argv[2]),root);return
    require(len(sys.argv)==5,'Usage: stage7-monitoring-delivery-test.py STAGE6_FINAL_AUDIT BUDGET_FINAL_REVIEW MONITORING_APPLY LIVE_REVIEW')
    now=lambda:datetime.now(timezone.utc)
    require_no_attempt(root)
    budget,bm,baseline,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(Path(sys.argv[1]),Path(sys.argv[2]),root)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    source_raw=(repo/m.SOURCE).read_bytes()
    applied,am,pj,inputs,expected,post,latest,cost=v.archived_apply(Path(sys.argv[3]),root,budget,baseline,base_inputs,state,head,
        backend_raw,key,account,owner,source_raw)
    rows=w.state_rows(post);topic=rows['aws_sns_topic.stage7_alerts']['arn'];kid=rows['aws_kms_key.stage7_alerts']['key_id'];email=inputs[m.EMAIL]
    live,lm,archived_sub=verify_live_archive(Path(sys.argv[4]),root,applied,post,latest,account,owner,key,email)
    # The original approved apply remains historical evidence only. New authorization
    # is bound to this exact completed apply/live review, not a new apply or plan.
    gate=DELIVERY_COST_AUTHORIZATION
    def deadline(*,publish=False):
        return verify_delivery_authorization(gate,now(),applied.name,live.name,cost,publish=publish)
    gross,reserve=deadline()
    env={k:x for k,x in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        r=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(r.returncode==0,'Git source check failed');return r.stdout.decode().strip()
    def guard():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and set(git('diff','--name-only',p.BASE,'HEAD','--',rel).splitlines())=={p.SOURCE,m.SOURCE}
            and not git('diff','--name-only',pj['source_commit'],'HEAD','--',rel)
            and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA
            and p.m.blob_sha((repo/m.SOURCE).read_bytes())==m.SOURCE_SHA,'Exact workload source changed')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and all((tf/x).is_file() and not (tf/x).is_symlink() for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,'Source, input override or backend differs')
    guard()
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    print('One direct SNS test email to the sole privately approved confirmed Project 1 subscriber.')
    print('Up to 9 exact metadata reads, one SNS publish plus possible KMS usage, and one Terraform state pull. No alarm enablement, alarm state change, plan, apply or Project 2.')
    print('Renewed delivery-only cost review: conservative gross INR',gross,'plus reserve INR',reserve,'within INR 2200; includes all untagged charges.')
    print('Requests may be metered; review costs by',gate['test_review_deadline_utc'],'UTC. INR 2200 is an estimate/allowance, not a hard cap.')
    print('Original apply approval remains historical and unchanged; no new infrastructure or AWS Budget change.')
    require(input('Type '+APPROVAL+' to authorize one test email: ').strip()==APPROVAL,'Owner declined single publish')
    deadline();require_no_attempt(root)
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-delivery-test-',dir=root))
    print('Private delivery evidence directory:',out,flush=True)
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    report={'live_evidence':live.name,'live_manifest_sha256':p.digest((live/'checksums.txt').read_bytes()),
        'apply_evidence':applied.name,'apply_manifest_sha256':p.digest((applied/'checksums.txt').read_bytes()),
        'delivery_cost_authorization':gate,'historical_apply_cost_authorization':cost,
        'subject':SUBJECT,'publish_attempted':False,'publish_accepted':False,'state_unchanged_verified':False,
        'email_delivery_verified':False,'cloudwatch_delivery_verified':False,'alarm_actions_enabled':False,'formal_acceptance':False,
        'publish_calls':0}
    (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    calls=0
    def call(label,args,timeout=60):
        r=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
        require(r.returncode==0,label+' failed; keep evidence private, never resend after publish attempt')
        return r.stdout
    flags=['--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate','--color','off','--cli-connect-timeout','10','--cli-read-timeout','20']
    def aws(label,service,op,*args):
        nonlocal calls
        deadline();calls+=1
        require(calls<=MAX_READS and (service,op) in OPERATIONS,'Unexpected AWS operation')
        return json.loads(call(label,['aws',service,op,*args,*flags]))
    def h(label):
        return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    try:
        identity=aws('identity','sts','get-caller-identity')
        require(identity['Account']==account and identity['Arn']==owner['Arn'],'Current operator differs')
        p.verify_head(latest,h('state-head-before'),key)
        deadline()
        p.verify_state_same(post,json.loads(call('state',['terraform','-chdir='+str(tf),'state','pull'],120)))
        v.verify_alarms(aws('alarms','cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,
            '--alarm-types','MetricAlarm','CompositeAlarm'),rows,account,topic)
        v.verify_key(aws('key-alias','kms','describe-key','--key-id',m.ALIAS),rows,account)
        v.verify_policy(aws('key-policy','kms','get-key-policy','--key-id',kid,'--policy-name','default')['Policy'],
            rows['aws_kms_key.stage7_alerts']['policy'])
        response=aws('topic','sns','get-topic-attributes','--topic-arn',topic);v.verify_topic(response,rows,account,topic)
        sub=v.verify_subscription(aws('subscriptions','sns','list-subscriptions-by-topic','--topic-arn',topic),topic,email,account,response['Attributes'])
        require(sub==archived_sub,'Confirmed subscription identity changed')
        v.verify_subscription_attributes(aws('subscription','sns','get-subscription-attributes','--subscription-arn',sub),sub,topic,email,account)
        guard()
        require(p.m.native.complete_manifest(applied)==am and p.m.native.complete_manifest(live)==lm
            and p.m.native.complete_manifest(budget)==bm,'Archived evidence changed')
        deadline(publish=True)
        # Publish exactly once. Only the code hash is archived; the private temporary message file is removed on normal exit.
        code=secrets.token_hex(8)
        report['receipt_code_sha256']=p.digest(code.encode())
        mark_attempt(root,out)
        report.update(publish_attempted=True,publish_calls=1)
        (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
        message='Project 1 approved SNS delivery test. This is not an incident. Delivery code: '+code+'\nCopy this code into your private verification terminal only.'
        # Use a private temporary file; delete after even an uncertain attempt. No automatic retry.
        with tempfile.NamedTemporaryFile(mode='w',prefix='stage7-delivery-message-',dir=root,delete=True) as f:
            f.write(message);f.flush()
            response=json.loads(call('publish',['aws','sns','publish','--topic-arn',topic,'--subject',SUBJECT,'--message','file://'+f.name,*flags]))
        report.update(publish_accepted=True,message_id=verify_message_id(response))
        p.verify_head(latest,h('state-head-after'),key)
        guard();report['state_unchanged_verified']=True
        print('SNS PUBLISH ACCEPTED: one message; exact Terraform state unchanged. Actual email receipt still needs the code.',flush=True)
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());seal(out,report)
    receipt(out,root)


if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print('STOP:',str(e) if type(e) is ValueError else type(e).__name__,'; preserve private evidence; never resend an attempted publish.',file=sys.stderr)
        sys.exit(1)
