"""Owner-approved Project 1 alarm-action enablement plan ONLY.

The tracked workload remains unchanged. A private candidate contains exactly three
false-to-true edits; Terraform refreshes and saves a plan without applying it.
"""
from copy import deepcopy
from datetime import datetime, timezone
from decimal import Decimal
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('delivery',Path(__file__).with_name('stage7-monitoring-delivery-test.py'))
d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)
v,a,m,p,w,require=d.v,d.a,d.m,d.p,d.w,d.require
ALARMS={x for x in m.NEW if x.startswith('aws_cloudwatch_metric_alarm.')}
APPROVAL='PLAN-PROJECT1-MONITORING-ENABLE'
REPLAY_APPROVAL='VERIFY-PROJECT1-MONITORING-ENABLE-PLAN'
INTERRUPTED_SOURCE='823a5833143cf7f3c950e6af20e28b5cdd4008dd'
INTERRUPTED_NAME='stage7-monitoring-enable-plan-blvx047_'
TOPIC_ADDRESS='aws_sns_topic.stage7_alerts'
POLICY_ADDRESS='aws_sns_topic_policy.stage7_alerts'
EMPTY_ACTIONS={'ok_actions','insufficient_data_actions'}
MAX_READS=9
PLAN_AUTHORIZATION={
    'owner_approved':True,'scope':'three-project1-alarm-actions-plan-only','limit_inr':2200,
    'delivery_evidence':'stage7-monitoring-delivery-test-5d1agk08',
    'receipt_evidence':'stage7-monitoring-delivery-receipt-iywq_xez',
    'shared_cost_review':d.DELIVERY_COST_AUTHORIZATION,
    'review_deadline_utc':'2026-12-31T17:33:08+00:00',
    'apply_authorized':False,'alarm_activation_authorized':False,'project2_authorized':False,
}


def deadline(gate,now,applied,live,cost,*,plan=False):
    require(gate==PLAN_AUTHORIZATION and gate['scope']=='three-project1-alarm-actions-plan-only'
        and gate['limit_inr']==2200 and all(gate[k] is False for k in
        ('apply_authorized','alarm_activation_authorized','project2_authorized'))
        and gate['review_deadline_utc']==gate['shared_cost_review']['test_review_deadline_utc'],
        'Plan-only cost approval differs')
    gross,reserve=d.verify_delivery_authorization(gate['shared_cost_review'],now,applied,live,cost)
    if plan:
        require((a.utc(gate['review_deadline_utc'])-now).total_seconds()>=600,
            'Less than ten minutes remain in shared cost review window; no plan')
    return gross,reserve


# New owner-approved January plan-only review. Historical delivery and interrupted
# plan authorizations above remain immutable; this does not renew them.
RENEWED_PLAN_AUTHORIZATION={
    'owner_approved':True,'scope':'fresh-three-project1-alarm-actions-plan-only',
    'limit_inr':2800,'project1_tagged_december_usd':'15.99','all_untagged_december_usd':'3.50',
    'planning_inr_per_usd':'100','currency_tax_uncertainty_multiplier':'1.18',
    'conservative_december_inr':2300,'billing_uncertainty_inr':350,'combined_test_reserve_inr':150,
    'january_bill_status':'NO_DATA_NOT_ZERO_USAGE',
    'approved_apply_evidence':'stage7-monitoring-apply-032k0vu9',
    'approved_live_evidence':'stage7-monitoring-live-review-897qu_c8',
    'delivery_evidence':'stage7-monitoring-delivery-test-5d1agk08',
    'receipt_evidence':'stage7-monitoring-delivery-receipt-iywq_xez',
    'reviewed_at_utc':'2027-01-01T06:06:02+00:00',
    'review_deadline_utc':'2027-01-01T07:06:02+00:00',
    'apply_authorized':False,'alarm_activation_authorized':False,'project2_authorized':False,
    'publish_authorized':False,'replay_authorized':False,
}


def renewed_deadline(gate,now,applied,live,cost,*,plan=False):
    require(gate==RENEWED_PLAN_AUTHORIZATION
        and applied==gate['approved_apply_evidence'] and live==gate['approved_live_evidence']
        and cost==a.COST_AUTHORIZATION
        and all(gate[k] is False for k in ('apply_authorized','alarm_activation_authorized',
            'project2_authorized','publish_authorized','replay_authorized')),
        'Fresh plan-only authorization or exact prior evidence differs')
    decimal=Decimal
    gross=decimal(gate['conservative_december_inr'])+decimal(gate['billing_uncertainty_inr'])
    reserve=decimal(gate['combined_test_reserve_inr'])
    require(decimal(gate['conservative_december_inr'])>=
        (decimal(gate['project1_tagged_december_usd'])+decimal(gate['all_untagged_december_usd']))*
        decimal(gate['planning_inr_per_usd'])*decimal(gate['currency_tax_uncertainty_multiplier'])
        and gross+reserve<=decimal(gate['limit_inr']) and reserve>=150
        and gate['january_bill_status']=='NO_DATA_NOT_ZERO_USAGE',
        'Renewed plan-only cost estimate or reserve differs')
    reviewed,expires=a.utc(gate['reviewed_at_utc']),a.utc(gate['review_deadline_utc'])
    require(reviewed<=now<=expires and 0<(expires-reviewed).total_seconds()<=3600,
        'Fresh plan-only cost window expired or invalid; obtain renewed cost review before AWS reads')
    if plan:
        require((expires-now).total_seconds()>=600,'Less than ten minutes remain; no fresh plan')
    return gross,reserve


def candidate_source(raw):
    src=json.loads(raw);expected=deepcopy(src)
    require(len(ALARMS)==3 and set(src['resource']['aws_cloudwatch_metric_alarm'])==
        {x.split('.')[1] for x in ALARMS},'Unexpected candidate alarm inventory')
    for address in ALARMS:
        alarm=expected['resource']['aws_cloudwatch_metric_alarm'][address.split('.')[1]]
        require(alarm['actions_enabled'] is False,'Source alarm is not disabled')
        alarm['actions_enabled']=True
    old=b'"actions_enabled": false'
    require(raw.count(old)==3,'Unexpected source action-setting representation')
    result=raw.replace(old,b'"actions_enabled": true')
    require(json.loads(result)==expected,'Candidate contains changes beyond three action flags')
    return result


def archive_delivery(folder,receipt,root,applied,live,post,latest,key,account,owner,inputs,archived_sub,cost):
    gate=PLAN_AUTHORIZATION
    folder=p.m.scope.checked_folder(folder,root,'stage7-monitoring-delivery-test-')
    receipt=p.m.scope.checked_folder(receipt,root,'stage7-monitoring-delivery-receipt-')
    require(folder.name==gate['delivery_evidence'] and receipt.name==gate['receipt_evidence'],
        'Exact owner-approved delivery and receipt archives required')
    manifest=p.m.native.complete_manifest(folder);rm=p.m.native.complete_manifest(receipt)
    require(set(manifest)=={'terraform-cli.tfrc','results.json'}|
        {k+s for k in d.PUBLISH_LABELS for s in ('.stdout','.stderr')}
        and set(rm)=={'results.json'},'Delivery/receipt inventory differs')
    j=json.loads((folder/'results.json').read_text());r=json.loads((receipt/'results.json').read_text())
    marker=root/d.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('apply_evidence')==applied.name and j.get('live_evidence')==live.name
        and j.get('apply_manifest_sha256')==p.digest((applied/'checksums.txt').read_bytes())
        and j.get('live_manifest_sha256')==p.digest((live/'checksums.txt').read_bytes())
        and j.get('delivery_cost_authorization')==d.DELIVERY_COST_AUTHORIZATION
        and j.get('historical_apply_cost_authorization')==cost
        and j.get('aws_reads')==9 and j.get('publish_calls')==1
        and all(j.get(k) is True for k in ('publish_attempted','publish_accepted','state_unchanged_verified'))
        and all(j.get(k) is False for k in ('email_delivery_verified','cloudwatch_delivery_verified','alarm_actions_enabled','formal_acceptance'))
        and j.get('subject')==d.SUBJECT and re.fullmatch(r'[0-9a-f]{64}',j.get('receipt_code_sha256',''))
        and d.verify_message_id(v.read_json(folder,'publish'))==j['message_id'],'Completed single-delivery archive differs')
    stamp=a.utc(j['observed_at_utc'])
    d.verify_delivery_authorization(d.DELIVERY_COST_AUTHORIZATION,stamp,applied.name,live.name,cost)
    require(r.get('delivery_evidence')==folder.name
        and r.get('delivery_manifest_sha256')==p.digest((folder/'checksums.txt').read_bytes())
        and r.get('message_id')==j['message_id'] and r.get('receipt_code_sha256')==j['receipt_code_sha256']
        and r.get('private_owner_code_match') is True and r.get('email_delivery_verified') is True
        and all(r.get(k) is False for k in ('cloudwatch_delivery_verified','alarm_actions_enabled','formal_acceptance'))
        and r.get('aws_reads')==r.get('publish_calls')==0 and stamp<=a.utc(r['observed_at_utc'])<=datetime.now(timezone.utc),
        'Verified owner receipt archive differs')
    read=lambda label:v.read_json(folder,label)
    ident=read('identity')
    require(ident['Account']==account and ident['Arn']==owner['Arn'],'Archived delivery identity differs')
    p.verify_head(latest,read('state-head-before'),key);p.verify_head(latest,read('state-head-after'),key)
    p.verify_state_same(post,read('state'))
    rows=w.state_rows(post);topic=rows['aws_sns_topic.stage7_alerts']['arn']
    v.verify_alarms(read('alarms'),rows,account,topic)
    response=read('topic');v.verify_topic(response,rows,account,topic)
    email=inputs[m.EMAIL]
    require(v.verify_subscription(read('subscriptions'),topic,email,account,response['Attributes'])==archived_sub,
        'Archived delivery subscription differs')
    v.verify_subscription_attributes(read('subscription'),archived_sub,topic,email,account)
    v.verify_key(read('key-alias'),rows,account)
    v.verify_policy(read('key-policy')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
    return folder,manifest,receipt,rm


def state_values(show):
    root=show['values']['root_module']
    require(not root.get('child_modules'),'Unexpected nested state')
    items=[x for x in root['resources'] if x['mode']=='managed']
    values={x['address']:x['values'] for x in items}
    require(len(values)==len(items)==74,'Canonical state inventory differs')
    return values


def changed(before,after):
    return {k for k in before.keys()|after.keys() if (k in before)!=(k in after) or before.get(k)!=after.get(k)}


def any_unknown(value):
    if isinstance(value,dict):return any(any_unknown(x) for x in value.values())
    if isinstance(value,list):return any(any_unknown(x) for x in value)
    return value is True


def verify_plan(plan,canonical,baseline,inputs,confirmed_sub,subscription_attributes):
    require(plan.get('applyable') is True and plan.get('complete') is True and plan.get('errored') is False
        and not plan.get('deferred_changes') and not plan.get('action_invocations')
        and plan.get('variables')=={k:{'value':v} for k,v in inputs.items()},'Incomplete or unexpected private-input plan')
    original=state_values(canonical)
    require(set(original)==set(w.managed(baseline))|m.NEW,'State inventory differs from reviewed baseline')
    # Only reviewed metadata representations, exact separately managed topic
    # policy and subscription confirmation are accepted. No physical drift is waived.
    refreshed=deepcopy(original);seen=set()
    for row in plan.get('resource_drift',[]):
        address=row['address'];c=row['change'];before=c['before'];after=c['after']
        require(address not in seen and address in original and row.get('mode')=='managed'
            and c['actions']==['update'] and before==original[address] and isinstance(after,dict)
            and not c.get('replace_paths') and not c.get('importing') and not any_unknown(c.get('after_unknown')),
            'Unexpected refresh drift: '+address)
        delta=changed(before,after)
        if address==p.ADD:
            require(bool(delta) and delta<={'metrics','tags'}
                and all(before.get(k) is None and after.get(k)==({'metrics':[],'tags':{}}[k]) for k in delta),
                'Budget drift exceeds reviewed NULL/empty representation')
        elif address in ALARMS:
            require(bool(delta) and delta<=EMPTY_ACTIONS
                and all(k in before and k in after and before[k] is None and after[k]==[] for k in delta)
                and before.get('actions_enabled') is False and after.get('actions_enabled') is False,
                'Alarm refresh exceeds reviewed NULL/empty recovery-action representation: '+address)
        elif address==TOPIC_ADDRESS:
            # AWS topic creation and separately managed policy attachment can
            # leave the topic state with its old policy string. The direct
            # topic read must already match the independently approved policy
            # resource. Accept the refresh only if it reconciles to that exact
            # policy, and never accept a planned SNS update.
            require(delta=={'policy'},'Topic refresh changed more than policy metadata')
            v.verify_policy(after['policy'],original[POLICY_ADDRESS]['policy'])
        elif address=='aws_sns_topic_subscription.stage7_email':
            require(bool(delta) and delta<={'pending_confirmation','confirmation_was_authenticated'}
                and before.get('arn')==after.get('arn')==confirmed_sub
                and after.get('pending_confirmation') is False
                and subscription_attributes.get('PendingConfirmation','false')=='false'
                and ('pending_confirmation' not in delta or before.get('pending_confirmation') is True)
                and ('confirmation_was_authenticated' not in delta or
                    type(after.get('confirmation_was_authenticated')) is bool
                    and subscription_attributes.get('ConfirmationWasAuthenticated')==str(after['confirmation_was_authenticated']).lower()),
                'Subscription drift exceeds exact confirmed metadata')
        else:raise ValueError('Unexpected refresh drift: '+address)
        seen.add(address);refreshed[address]=after
    rows=w.managed(plan)
    require(len(rows)==74 and set(rows)==set(original),'Unexpected managed plan inventory')
    for addr,c in rows.items():
        require(not c.get('replace_paths') and not c.get('importing') and not any_unknown(c.get('after_unknown'))
            and c['before']==refreshed[addr] and isinstance(c['after'],dict),'Unverified plan attributes: '+addr)
        if addr in ALARMS:
            delta=changed(c['before'],c['after'])
            # Optional empty recovery-action sets can serialize as NULL or
            # empty list in a provider plan. Neither contains an action.
            require(c['actions']==['update'] and c['before']['actions_enabled'] is False
                and c['after']['actions_enabled'] is True and 'actions_enabled' in delta
                and delta<={'actions_enabled'}|EMPTY_ACTIONS
                and all(k in c['before'] and k in c['after']
                    and (c['before'][k] is None or c['before'][k]==[])
                    and (c['after'][k] is None or c['after'][k]==[]) for k in delta-{'actions_enabled'}),
                'Only alarm actions_enabled false-to-true and known empty recovery-action representation are permitted: '+addr)
        else:
            require(c['actions']==['no-op'] and c['before']==c['after'],'Existing resource would change: '+addr)
    require(all(x['change']['actions'] in (['no-op'],['read']) for x in plan['resource_changes'] if x['mode']!='managed')
        and not any(x.get('previous_address') or x.get('deposed') for x in plan['resource_changes'])
        and all(x['actions']==['no-op'] for x in plan.get('output_changes',{}).values()),'Unexpected data/output/resource move')
    return sorted(seen)


def read_interrupted(folder,root,archives,source_hashes,candidate,backend_raw,baseline,inputs,post,latest,key,
        account,owner,archived_sub,applied,live,cost):
    """Review the exact stopped saved plan from the owner's supplied evidence."""
    folder=p.m.scope.checked_folder(folder,root,'stage7-monitoring-enable-plan-')
    require(folder.name==INTERRUPTED_NAME,'Unexpected interrupted enablement plan archive')
    manifest=p.m.native.complete_manifest(folder)
    labels=('version','workspace','validate','identity','state-head-before','state-before','state-show','alarms',
        'key-alias','key-policy','topic','subscriptions','subscription','plan','show')
    common={'approved-workload.tfvars.json','terraform-cli.tfrc','candidate-monitoring.tf.json','alarm-enablement.tfplan','results.json'}
    require(set(manifest)==common|{label+suffix for label in labels for suffix in ('.stdout','.stderr')},
        'Interrupted enablement plan inventory differs')
    j=json.loads((folder/'results.json').read_text())
    require(j.get('source_commit')==INTERRUPTED_SOURCE and j.get('tracked_source_hashes')==source_hashes
        and j.get('candidate_sha256')==p.digest(candidate)==manifest['candidate-monitoring.tf.json']
        and (folder/'candidate-monitoring.tf.json').read_bytes()==candidate
        and j.get('backend_sha256')==p.digest(backend_raw)
        and j.get('archives')=={f.name:p.digest((f/'checksums.txt').read_bytes()) for f,_ in archives}
        and j.get('plan_cost_authorization')==PLAN_AUTHORIZATION
        and j.get('aws_reads')==8 and j.get('publish_calls')==0
        and all(j.get(k) is False for k in ('plan_verified','apply_attempted','alarm_actions_enabled',
            'cloudwatch_delivery_verified','formal_acceptance','aws_mutations','state_unchanged_verified'))
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n',
        'Interrupted enablement journal/source/input differs')
    read=lambda label:v.read_json(folder,label)
    version=read('version')
    require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
        and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0'
        and (folder/'workspace.stdout').read_bytes().strip()==b'default','Archived tools/workspace differ')
    valid=read('validate')
    require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Archived candidate validation differs')
    ident=read('identity')
    require(ident['Account']==account and ident['Arn']==owner['Arn'],'Archived operator differs')
    p.verify_head(latest,read('state-head-before'),key)
    before=read('state-before');p.verify_state_same(post,before)
    canonical=read('state-show')
    rows=w.state_rows(post);topic=rows[TOPIC_ADDRESS]['arn']
    require(set(state_values(canonical))==set(rows),'Archived canonical state inventory differs')
    v.verify_alarms(read('alarms'),rows,account,topic)
    v.verify_key(read('key-alias'),rows,account)
    v.verify_policy(read('key-policy')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
    response=read('topic')
    v.verify_topic(response,rows,account,topic)
    # Also bind the exact live policy to the canonical separately managed policy
    # used by the plan verifier, not just the raw state.
    v.verify_policy(response['Attributes']['Policy'],state_values(canonical)[POLICY_ADDRESS]['policy'])
    email=inputs[m.EMAIL]
    sub=v.verify_subscription(read('subscriptions'),topic,email,account,response['Attributes'])
    require(sub==archived_sub,'Archived confirmed subscriber differs')
    attrs=read('subscription')
    v.verify_subscription_attributes(attrs,sub,topic,email,account)
    show=read('show');saved=folder/'alarm-enablement.tfplan'
    require(saved.stat().st_size>0,'Empty interrupted plan')
    stamp=a.utc(j['observed_at_utc'])
    deadline(PLAN_AUTHORIZATION,stamp,applied.name,live.name,cost)
    plan_stamp=a.utc(show['timestamp'])
    require(plan_stamp<=stamp,'Saved plan chronology differs')
    deadline(PLAN_AUTHORIZATION,plan_stamp,applied.name,live.name,cost)
    a.fresh(saved,show,stamp.isoformat(),datetime.now(timezone.utc))
    drift=verify_plan(show,canonical,baseline,inputs,sub,attrs['Attributes'])
    # Bind to the shapes reported by the owner; no unspecified drift exception.
    require(set(drift)==ALARMS|{TOPIC_ADDRESS,'aws_sns_topic_subscription.stage7_email'}
        and all(changed(r['change']['before'],r['change']['after'])==
            (EMPTY_ACTIONS if r['address'] in ALARMS else
            {'policy'} if r['address']==TOPIC_ADDRESS else {'pending_confirmation'})
            for r in show.get('resource_drift',[])),
        'Interrupted archive does not match the five reported metadata differences')
    return folder,manifest,before,canonical,show,sub,attrs['Attributes'],drift,plan_stamp



def main():
    require(len(sys.argv) in (7,8),'Usage: stage7-monitoring-enable-plan.py STAGE6 BUDGET APPLY LIVE DELIVERY RECEIPT [INTERRUPTED_PLAN]')
    replay=len(sys.argv)==8
    now=lambda:datetime.now(timezone.utc)
    root=Path.home()/'.local/share/project1-security'
    budget,bm,baseline,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(Path(sys.argv[1]),Path(sys.argv[2]),root)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    source_raw=(repo/m.SOURCE).read_bytes()
    applied,am,pj,inputs,expected,post,latest,cost=v.archived_apply(Path(sys.argv[3]),root,budget,baseline,base_inputs,state,head,
        backend_raw,key,account,owner,source_raw)
    live,lm,archived_sub=d.verify_live_archive(Path(sys.argv[4]),root,applied,post,latest,account,owner,key,inputs[m.EMAIL])
    delivery,dm,receipt,rm=archive_delivery(Path(sys.argv[5]),Path(sys.argv[6]),root,applied,live,post,latest,key,account,owner,inputs,archived_sub,cost)
    # Do not revive an expired saved-plan replay or alter the historical approval.
    gate=PLAN_AUTHORIZATION if replay else RENEWED_PLAN_AUTHORIZATION
    cost_check=deadline if replay else renewed_deadline
    def check(*,plan=False):return cost_check(gate,now(),applied.name,live.name,cost,plan=plan)
    gross,reserve=check(plan=not replay)
    rows=w.state_rows(post);topic=rows['aws_sns_topic.stage7_alerts']['arn'];kid=rows['aws_kms_key.stage7_alerts']['key_id']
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
            and p.m.blob_sha((repo/m.SOURCE).read_bytes())==m.SOURCE_SHA,'Exact tracked workload source changed')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines() if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        actual={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==actual and all((tf/x).is_file() and not (tf/x).is_symlink() for x in actual)
            and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
            and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,'Source, input override or backend differs')
        require((tf/'.terraform/providers').is_dir() and not (tf/'.terraform/providers').is_symlink()
            and not (tf/'.terraform/modules').exists()
            and (not (tf/'.terraform/environment').exists() or (tf/'.terraform/environment').read_text().strip()=='default'),
            'Expected initialized flat default-workspace provider installation')
        return {x:p.digest((tf/x).read_bytes()) for x in actual}
    source_hashes=guard();candidate=candidate_source(source_raw)
    archives=((budget,bm),(applied,am),(live,lm),(delivery,dm),(receipt,rm))
    require(sys.stdin.isatty(),'Use your own interactive terminal')
    if replay:
        original,om,archived_before,archived_canonical,archived_show,sub,attrs,archived_drift,plan_stamp=read_interrupted(
            Path(sys.argv[7]),root,archives,source_hashes,candidate,backend_raw,baseline,inputs,post,latest,key,
            account,owner,archived_sub,applied,live,cost)
        print('Archived plan contents PASS: 3 flag updates, 71 no-ops; five exact metadata refreshes.')
        print('SNS refreshed policy matches previously verified live policy and independently managed policy resource.')
        print('Reuse saved plan: local binary redecode, caller identity, state pull and exact state HEAD only. No new plan, refresh or apply.')
        approval=REPLAY_APPROVAL
    else:
        print('Plan ONLY: exactly three existing Project 1 alarm action flags false -> true; 71 unchanged.')
        print('Private candidate, tracked workload stays disabled. No apply, activation, notification, deployment or Project 2.')
        print('Up to nine exact metadata reads; Terraform refresh, two state pulls and temporary backend lock. No infrastructure writes.')
        approval=APPROVAL
    print('Plan-only INR',gate['limit_inr'],'review: conservative gross plus uncertainty',gross,'plus combined reserve',reserve,'. Requests and running workload may be metered.')
    print('Review expires',gate['review_deadline_utc'],'UTC. Estimate, not a hard cap.')
    require(input('Type '+approval+' to approve plan-only verification: ').strip()==approval,'Owner declined plan-only verification')
    check(plan=not replay);guard()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-enable-plan-',dir=root))
    print('Private plan evidence directory:',out,flush=True)
    varfile=out/'approved-workload.tfvars.json';varfile.write_text(json.dumps(inputs,indent=2)+'\n')
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    (out/'candidate-monitoring.tf.json').write_bytes(candidate)
    saved=out/'alarm-enablement.tfplan';calls=0
    report={'source_commit':git('rev-parse','HEAD'),'tracked_source_hashes':source_hashes,
        'candidate_sha256':p.digest(candidate),'backend_sha256':p.digest(backend_raw),'plan_cost_authorization':gate,
        'archives':{folder.name:p.digest((folder/'checksums.txt').read_bytes()) for folder,_ in archives},
        'plan_verified':False,'apply_attempted':False,'alarm_actions_enabled':False,'cloudwatch_delivery_verified':False,
        'formal_acceptance':False,'aws_mutations':False,'state_unchanged_verified':False,'publish_calls':0}
    if replay:
        saved.write_bytes((original/saved.name).read_bytes())
        require(p.digest(saved.read_bytes())==om[saved.name],'Copied saved plan differs')
        report.update(replayed_archive=original.name,replayed_archive_manifest_sha256=p.digest((original/'checksums.txt').read_bytes()),
            archived_aws_reads=8,original_plan_time_utc=plan_stamp.isoformat())
    def call(label,args,timeout=60,code=0):
        check()
        r=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
        require(r.returncode==code,label+' failed; preserve private evidence; no apply')
        return r.stdout
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1
        require(calls<=(2 if replay else MAX_READS) and (service,op) in d.OPERATIONS
            and (not replay or (service,op) in {('sts','get-caller-identity'),('s3api','head-object')}),'Unexpected AWS operation')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20']))
    def h(label):return aws(label,'s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    try:
        with tempfile.TemporaryDirectory(prefix='stage7-enable-candidate-',dir=root) as tmp:
            work=Path(tmp);data=work/'.terraform';data.mkdir()
            for name in source_hashes:(work/name).write_bytes(candidate if name==Path(m.SOURCE).name else (tf/name).read_bytes())
            (data/'terraform.tfstate').write_bytes(backend_raw)
            (data/'providers').symlink_to((tf/'.terraform/providers').resolve(),target_is_directory=True)
            candidate_hashes={**source_hashes,Path(m.SOURCE).name:p.digest(candidate)}
            def candidate_guard():
                require(guard()==source_hashes and
                    {x.name:p.digest(x.read_bytes()) for x in work.iterdir() if x.is_file()}==candidate_hashes
                    and (data/'terraform.tfstate').read_bytes()==backend_raw
                    and (data/'providers').resolve()==(tf/'.terraform/providers').resolve(),'Candidate or source changed')
            def terraform(label,args,timeout=120,code=0):
                require(args[0] in (('version','workspace','state','show') if replay else ('version','workspace','validate','state','plan','show'))
                    and (args[0]!='state' or args==['state','pull'])
                    and (args[0]!='workspace' or args==['workspace','show']),'Unexpected Terraform operation')
                return call(label,['terraform','-chdir='+str(work),*args],timeout,code)
            candidate_guard()
            version=json.loads(terraform('version',['version','-json']))
            require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
                and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0'
                and terraform('workspace',['workspace','show']).strip()==b'default','Pinned tools or workspace differ')
            if replay:
                archived_version=v.read_json(original,'version')
                require(version['terraform_version']==archived_version['terraform_version']
                    and version['provider_selections']==archived_version['provider_selections'],'Replay tool versions differ')
                canonical=json.loads(terraform('state-show',['show','-json',str(original/'state-before.stdout')]))
                require(canonical==archived_canonical,'Archived canonical state redecode differs')
                show=json.loads(terraform('show',['show','-json',str(saved)]))
                require(show==archived_show,'Saved plan binary redecode differs')
                drift=verify_plan(show,canonical,baseline,inputs,sub,attrs)
                require(drift==archived_drift,'Replayed plan review differs')
                a.fresh(original/saved.name,show,plan_stamp.isoformat(),now())
                ident=aws('identity','sts','get-caller-identity')
                require(ident['Account']==account and ident['Arn']==owner['Arn'],'Operator differs')
                before=archived_before
            else:
                valid=json.loads(terraform('validate',['validate','-json']))
                require(valid.get('valid') is True and valid.get('error_count')==valid.get('warning_count')==0,'Candidate validation failed or warned')
                ident=aws('identity','sts','get-caller-identity')
                require(ident['Account']==account and ident['Arn']==owner['Arn'],'Operator differs')
                p.verify_head(latest,h('state-head-before'),key)
                before=json.loads(terraform('state-before',['state','pull']));p.verify_state_same(post,before)
                canonical=json.loads(terraform('state-show',['show','-json',str(out/'state-before.stdout')]))
                require(set(state_values(canonical))==set(rows),'Canonical state resources differ')
                v.verify_alarms(aws('alarms','cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,
                    '--alarm-types','MetricAlarm','CompositeAlarm'),rows,account,topic)
                v.verify_key(aws('key-alias','kms','describe-key','--key-id',m.ALIAS),rows,account)
                v.verify_policy(aws('key-policy','kms','get-key-policy','--key-id',kid,'--policy-name','default')['Policy'],rows['aws_kms_key.stage7_alerts']['policy'])
                response=aws('topic','sns','get-topic-attributes','--topic-arn',topic);v.verify_topic(response,rows,account,topic)
                v.verify_policy(response['Attributes']['Policy'],state_values(canonical)[POLICY_ADDRESS]['policy'])
                email=inputs[m.EMAIL];sub=v.verify_subscription(aws('subscriptions','sns','list-subscriptions-by-topic','--topic-arn',topic),topic,email,account,response['Attributes'])
                require(sub==archived_sub,'Confirmed subscription identity changed')
                attrs=aws('subscription','sns','get-subscription-attributes','--subscription-arn',sub)
                v.verify_subscription_attributes(attrs,sub,topic,email,account)
                candidate_guard();check(plan=True)
                terraform('plan',['plan','-input=false','-no-color','-refresh=true','-lock-timeout=60s','-detailed-exitcode',
                    '-var-file='+str(varfile),'-out='+str(saved)],360,2)
                show=json.loads(terraform('show',['show','-json',str(saved)]))
                drift=verify_plan(show,canonical,baseline,inputs,sub,attrs['Attributes'])
            p.verify_state_same(before,json.loads(terraform('state-after',['state','pull'])))
            p.verify_head(latest,h('state-head-after'),key)
            candidate_guard()
            require(all(p.m.native.complete_manifest(folder)==manifest for folder,manifest in archives),'Archived evidence changed')
            if replay:require(p.m.native.complete_manifest(original)==om,'Interrupted archive changed')
            check()
            report.update(plan_verified=True,state_unchanged_verified=True,plan_sha256=p.digest(saved.read_bytes()),
                state_lineage=before['lineage'],state_serial=before['serial'],update_count=3,existing_noops=71,
                create_count=0,delete_count=0,replacement_count=0,reviewed_metadata_drift=drift)
            print('STAGE 7 ALARM ENABLEMENT PLAN PASS: three action-flag updates, 71 no-ops; zero creates/deletes/replacements.')
            print('Nothing applied. All three alarm actions remain disabled. Separate cost/owner approval required for any activation.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)


if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print('STOP:',str(e) if type(e) is ValueError else type(e).__name__,'; no apply; keep evidence private.',file=sys.stderr)
        sys.exit(1)
