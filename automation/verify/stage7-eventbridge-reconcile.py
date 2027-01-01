"""Offline reconciliation: verify the exact applied candidate against Git, no AWS/Terraform."""
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

spec=importlib.util.spec_from_file_location('eventapply',Path(__file__).with_name('stage7-eventbridge-apply.py'))
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
g,p,m,e,d,v,x,w,require=a.g,a.p,a.m,a.e,a.d,a.v,a.x,a.w,a.require
APPLY_NAME='stage7-eventbridge-apply-oawh9xer'
APPLY_COMMIT='1aab6826706246c0e36e885f1ddc570ea1af01da'
FRESH=a.FRESH_PLAN_NAME
REL='automation/terraform/workload/'+g.FILE

def exact_source(raw,tracked,journal,checks):
    require(tracked==raw and journal.get('candidate_sha256')==p.digest(raw)==checks['candidate-deployment-events.tf.json'],
        'Source is not byte-for-byte the successfully applied candidate')

def applied_archive(folder,root,plan,pm,pj,show,before,canonical,raw,source,inputs,latest,key,account,owner,rows,topic,sub,now):
    folder=p.m.scope.checked_folder(folder,root,'stage7-eventbridge-apply-')
    require(folder.name==APPLY_NAME,'Exact reported successful apply required')
    checks=p.m.native.complete_manifest(folder)
    labels=('version','workspace','canonical-before','show-approved','identity','state-head-before','state-before',
        'rule-absence','group-absence','alias-absence','alarms','topic','subscriptions','subscription',
        'apply','state-after','canonical-after','state-head-after','state-old-version','rule-after')
    common={'approved-workload.tfvars.json','terraform-cli.tfrc','candidate-deployment-events.tf.json',
        'approved-eventbridge.tfplan','results.json'}
    require(set(checks)==common|{name+suffix for name in labels for suffix in ('.stdout','.stderr')},
        'Complete successful EventBridge apply archive inventory differs')
    j=json.loads((folder/'results.json').read_text());marker=root/a.MARKER
    require(marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==folder.name
        and j.get('source_commit')==APPLY_COMMIT and j.get('plan_evidence')==plan.name
        and j.get('plan_manifest_sha256')==p.digest((plan/'checksums.txt').read_bytes())
        and j.get('plan_sha256')==pm['eventbridge.tfplan']==checks['approved-eventbridge.tfplan']
        and j.get('authorization')==a.FRESH_APPLY_AUTHORIZATION and j.get('aws_reads')==a.MAX_READS
        and all(j.get(k) is True for k in ('apply_attempted','apply_returned_zero','apply_succeeded','state_verified','rule_disabled_verified'))
        and all(j.get(k) is False for k in ('delivery_verified','source_reconciled','formal_acceptance','event_published'))
        and json.loads((folder/'approved-workload.tfvars.json').read_text())==inputs
        and (folder/'terraform-cli.tfrc').read_text()=='disable_checkpoint = true\n'
        and b'Apply complete! Resources: 6 added, 0 changed, 0 destroyed.' in (folder/'apply.stdout').read_bytes(),
        'Exact successful apply journal differs')
    exact_source(raw,(folder/'candidate-deployment-events.tf.json').read_bytes(),j,checks)
    stamp=a.a.utc(j['observed_at_utc']);require(a.a.utc(pj['observed_at_utc'])<=stamp<=now,'Apply chronology differs')
    a.fresh_apply_cost_gate(a.FRESH_APPLY_AUTHORIZATION,stamp)
    a.a.fresh(plan/'eventbridge.tfplan',show,pj['observed_at_utc'],stamp)
    read=lambda label:v.read_json(folder,label)
    version=read('version');previous=v.read_json(plan,'version')
    require(version['terraform_version']==previous['terraform_version'] and version['provider_selections']==previous['provider_selections']
        and (folder/'workspace.stdout').read_bytes().strip()==b'default'
        and read('canonical-before')==canonical and read('show-approved')==show,'Applied plan/tools or canonical baseline differs')
    ident=read('identity');require(ident['Account']==account and ident['Arn']==owner['Arn'],'Archived operator differs')
    p.verify_head(latest,read('state-head-before'),key);p.verify_state_same(before,read('state-before'))
    a.archived_absence(folder,'rule-absence',('ResourceNotFoundException',),'DescribeRule')
    a.absent_group(read('group-absence'));a.archived_absence(folder,'alias-absence',('NotFoundException',),'DescribeKey')
    x.live_alarms(read('alarms'),rows,account,topic,True,require_ok=True)
    notification=read('topic');v.verify_topic(notification,rows,account,topic)
    require(v.verify_subscription(read('subscriptions'),topic,inputs[m.EMAIL],account,notification['Attributes'])==sub,
        'Archived subscriber differs')
    attrs=read('subscription');v.verify_subscription_attributes(attrs,sub,topic,inputs[m.EMAIL],account)
    g.verify_plan(show,canonical,inputs,source,account,sub,attrs['Attributes'])
    post=read('state-after');postcanon=read('canonical-after')
    kid=a.verify_post(before,post,show,canonical,postcanon,source,account,key)
    newhead=read('state-head-after');p.verify_head(newhead,newhead,key)
    require(newhead['VersionId']!=latest['VersionId'],'New protected state version missing')
    p.verify_head(latest,read('state-old-version'),key)
    a.verify_rule(read('rule-after'),source,account)
    return folder,checks,j,post,postcanon,newhead,kid

def verify_tracked_source(raw,tracked,*,activation_reconciled=False):
    if activation_reconciled:
        require(raw.count(b'"state": "DISABLED"')==1
            and tracked==raw.replace(b'"state": "DISABLED"',b'"state": "ENABLED"'),
            'Tracked activation source differs from exact one-state update')
    else:
        require(tracked==raw,'Reconciled source differs from exact generated candidate')

def reconcile(args,root,repo,now,*,with_context=False,activation_reconciled=False,cloudtrail_source=None):
    require(len(args)==10,'Usage: STAGE6 BUDGET FINAL TEST RECEIPT RESTORATION NATIVE S3_CONTENT PLAN APPLY')
    stage6,budget,final,test,receipt,restored,pattern,content,plan,applied=map(Path,args)
    budget,bm,base,base_inputs,state,head,backend_raw,bucket,key,account,owner=m.read_final(stage6,budget,root)
    archives,proposal,rows,topic=g.review_archives(stage6,budget,final,test,receipt,restored,pattern,content,root,bm,account,owner)
    post=v.read_json(final,'state-after');canonical=v.read_json(final,'canonical-after')
    latest=v.read_json(final,'state-head-after');p.verify_head(latest,latest,key)
    inputs=json.loads((final/'approved-workload.tfvars.json').read_text())
    require(p.valid_email(inputs.get(m.EMAIL)) and inputs=={**base_inputs,m.EMAIL:inputs[m.EMAIL]} and len(rows)==74
        and set(e.state_values(canonical))==set(rows),'Final approved inputs/state differ')
    response=v.read_json(final,'topic');v.verify_topic(response,rows,account,topic)
    sub=v.verify_subscription(v.read_json(final,'subscriptions'),topic,inputs[m.EMAIL],account,response['Attributes'])
    v.verify_subscription_attributes(v.read_json(final,'subscription'),sub,topic,inputs[m.EMAIL],account)
    source=g.candidate(proposal,account);raw=(json.dumps(source,indent=2)+'\n').encode()
    tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    env={k:z for k,z in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    def git(*args):
        z=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(z.returncode==0,'Git source check failed');return z.stdout.decode().strip()
    # Only the separately verified CloudTrail reconciliation may reconstruct
    # the historical EventBridge context with one additional source file.
    extra='project1-cloudtrail-object-audit.tf.json'
    diff={'A\t'+REL}
    if cloudtrail_source is not None:
        require(activation_reconciled and isinstance(cloudtrail_source,bytes)
            and (tf/extra).is_file() and not (tf/extra).is_symlink() and (tf/extra).read_bytes()==cloudtrail_source,
            'Exact additional CloudTrail source required for historical reconstruction')
        diff.add('A\tautomation/terraform/workload/'+extra)
    require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
        and set(git('diff','--name-status',APPLY_COMMIT,'HEAD','--','automation/terraform').splitlines())==diff
        and g.q.f.historical_source((repo/m.SOURCE).read_bytes()),'Only exact new EventBridge source and explicitly verified later CloudTrail file permitted')
    rel=tf.relative_to(repo).as_posix()
    tracked={Path(z).name for z in git('ls-files','--',rel+'/').splitlines() if str(Path(z).parent)==rel and z.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
    actual={z.name for z in tf.iterdir() if z.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
    require(tracked==actual and g.FILE in actual and all((tf/z).is_file() and not (tf/z).is_symlink() for z in actual)
        and not any(z.name in ('terraform.tfvars','terraform.tfvars.json') or z.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for z in tf.iterdir())
        and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,
        'Tracked source or private backend differs')
    verify_tracked_source(raw,(tf/g.FILE).read_bytes(),activation_reconciled=activation_reconciled)
    hashes={z:p.digest((tf/z).read_bytes()) for z in actual-{g.FILE}-({extra} if cloudtrail_source is not None else set())}
    previous,prev_manifest=g.failed_archive(root/g.FAILED,root,source,inputs,post,canonical,latest,key,account,owner,backend_raw,archives,hashes)
    archives=(*archives,(previous,prev_manifest))
    # Historical validation only: apply has happened, so do not use the old
    # pre-apply helper's no-attempt guard. Validate at the recorded plan time.
    old=root/g.EXPIRED_PLAN
    old=p.m.scope.checked_folder(old,root,'stage7-eventbridge-plan-')
    p.m.native.complete_manifest(old)
    old_stamp=a.a.utc(json.loads((old/'results.json').read_text())['observed_at_utc'])
    require(old_stamp<a.a.utc(a.FRESH_PLAN_OBSERVED),'Historical plan chronology differs')
    old,om,*_=a.completed_plan(old,root,archives,hashes,source,raw,inputs,post,canonical,latest,key,
        account,owner,backend_raw,rows,topic,sub,old_stamp)
    archives=(*archives,(old,om))
    applied=p.m.scope.checked_folder(applied,root,'stage7-eventbridge-apply-')
    p.m.native.complete_manifest(applied)
    apply_stamp=a.a.utc(json.loads((applied/'results.json').read_text())['observed_at_utc'])
    require(apply_stamp<=now,'Apply observation in future')
    plan,pm,pj,show,before,attrs=a.completed_plan(plan,root,archives,hashes,source,raw,inputs,post,canonical,latest,key,
        account,owner,backend_raw,rows,topic,sub,apply_stamp,fresh_mode=True)
    folder,checks,j,after,aftercanon,newhead,kid=applied_archive(applied,root,plan,pm,pj,show,before,canonical,raw,source,
        inputs,latest,key,account,owner,rows,topic,sub,now)
    verify_tracked_source(raw,(tf/g.FILE).read_bytes(),activation_reconciled=activation_reconciled)
    exact_source(raw,(folder/'candidate-deployment-events.tf.json').read_bytes(),j,checks)
    require(all(p.m.native.complete_manifest(f)==mf for f,mf in (*archives,(plan,pm),(folder,checks))),
        'Archived evidence changed during reconciliation')
    report={'apply_evidence':folder.name,'source_candidate_sha256':p.digest(raw),
        'managed_resources':len(w.state_rows(after)),'source_reconciled':True,
        'historical_apply_verified':True,'live_configuration_verified':False,
        'delivery_verified':False,'rule_enabled':False,'formal_acceptance':False,
        'aws_reads':0,'aws_mutations':False}
    if with_context:
        # Private in-memory context for the separately gated read-only verifier.
        # Never serialize or print these raw state/identity/variable values.
        return report,{'archives':(*archives,(plan,pm),(folder,checks)), 'folder':folder,
            'checks':checks,'state':after,'canonical':aftercanon,'head':newhead,
            'source':source,'raw':raw,'hashes':{**hashes,g.FILE:p.digest(raw)},
            'inputs':inputs,'backend_raw':backend_raw,'bucket':bucket,'key':key,'account':account,
            'owner':owner,'kid':kid,'topic':topic,'sub':sub,
            'subscription_attributes':v.read_json(folder,'subscription')['Attributes']}
    return report

if __name__=='__main__':
    try:
        result=reconcile(sys.argv[1:],Path.home()/'.local/share/project1-security',Path(__file__).resolve().parents[2],datetime.now(timezone.utc))
        print('STAGE 7 EVENTBRIDGE SOURCE RECONCILIATION PASS:',result['managed_resources'],'managed; exact applied candidate matches Git.')
        print('Zero AWS/Terraform calls. Live config, final no-op, delivery, activation and formal acceptance remain pending.')
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; preserve private evidence; no AWS changes.',file=sys.stderr);sys.exit(1)
