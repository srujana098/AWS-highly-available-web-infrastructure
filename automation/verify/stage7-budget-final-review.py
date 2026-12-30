"""Review the existing final no-change budget plan; never plan/apply again."""
import copy
from datetime import datetime, timezone
from decimal import InvalidOperation
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('budget_recover',Path(__file__).with_name('stage7-budget-recover.py'))
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
a,p,w,require=r.a,r.p,r.w,r.require
APPROVAL='VERIFY-PROJECT1-BUDGET-FINAL'


def metric_label(value):
    if value is None:return 'NULL'
    if value==[]:return 'EMPTY'
    if value==['UnblendedCost']:return 'UNBLENDED_COST'
    raise ValueError('Unexpected metrics representation; do not accept this drift')


def tag_label(value):
    if value is None:return 'NULL'
    require(isinstance(value,dict) and all(a.EXPECTED_TAGS.get(k)==v and k in a.EXPECTED_TAGS for k,v in value.items()),
            'Unexpected budget tag representation')
    return 'EXPECTED_TAG_COUNT_'+str(len(value))


def verify_reviewed_final(plan,baseline,inputs,account,email,alb,sink,live_budget,live_tags):
    # The original exact DescribeBudget and resource tag API reads passed.
    # Do not treat a changed cost method or effective tag as harmless metadata.
    a.verify_live_budget(live_budget)
    a.verify_tags(live_tags)
    drift=plan.get('resource_drift')
    require(isinstance(drift,list) and len(drift)==1 and drift[0]['address']==p.ADD,
            'Drift is not limited to the exact new budget')
    c=drift[0]['change'];old,new=c['before'],c['after']
    require(c['actions']==['update'] and isinstance(old,dict) and isinstance(new,dict)
            and {k for k in old.keys()|new.keys() if old.get(k)!=new.get(k)}=={'metrics','tags'}
            and {k:v for k,v in old.items() if k not in ('metrics','tags')}=={k:v for k,v in new.items() if k not in ('metrics','tags')},
            'Budget drift differs beyond the exact metrics/tags metadata fields')
    representations={'metrics_before':metric_label(old.get('metrics')),'metrics_after':metric_label(new.get('metrics')),
                     'tags_before':tag_label(old.get('tags')),'tags_after':tag_label(new.get('tags'))}
    # The original provider state may represent the legacy unblended selection
    # as empty/null or explicit UnblendedCost. The independently verified legacy
    # CostTypes and exact tag-filter remain authoritative. No alternate metric,
    # filter expression, cost type, notification, effective tags or amount allowed.
    p.verify_budget({**old,'metrics':[]},account,email)
    p.verify_budget({**new,'metrics':[]},account,email)
    row=w.managed(plan)[p.ADD]
    require(row['actions']==['no-op'] and row['before']==row['after']==new,
            'New budget has a planned change or refreshed representation differs')
    # Only for this archived review, remove the proven metadata difference in an
    # in-memory copy. Never write a modified plan or modify remote/local state.
    reviewed=copy.deepcopy(plan);reviewed['resource_drift']=[]
    for item in reviewed['resource_changes']:
        if item['mode']=='managed' and item['address']==p.ADD:
            item['change']['before']['metrics']=[]
            item['change']['after']['metrics']=[]
    a.verify_final(reviewed,baseline,inputs,account,email,alb,sink)
    return representations


def recovery_archive(path,root,work,folder,applied,inputs,post,latest,key,owner,email):
    path=p.m.scope.checked_folder(path,root,'stage7-budget-recovery-')
    files=p.m.native.complete_manifest(path)
    need={'approved-workload.tfvars.json','terraform-cli.tfrc','final.tfplan','results.json'}
    need|={label+suffix for label in ('identity','state-head-before','version','workspace','state-before',
            'live-notifications','live-subscriber-1','live-subscriber-2','live-subscriber-3','live-subscriber-4',
            'live-actions','final-plan','final-show') for suffix in ('.stdout','.stderr')}
    require(set(files)==need,'Exact interrupted final-review archive required')
    j=json.loads((path/'results.json').read_text())
    require(j.get('stage6_workload_evidence')==work.name and j.get('plan_evidence')==folder.name
            and j.get('applied_evidence')==applied.name
            and j.get('apply_manifest_sha256')==p.digest((applied/'checksums.txt').read_bytes())
            and j.get('aws_reads')==8 and j.get('live_threshold_type_explicit_count')==0
            and all(j.get(k) is True for k in ('previous_apply_verified','subscribers_verified','actions_absent'))
            and all(j.get(k) is False for k in ('new_apply_attempted','aws_mutations','notification_config_verified',
                    'final_noop','email_delivery_verified','formal_acceptance')),
            'Interrupted recovery journal differs')
    require(json.loads((path/'approved-workload.tfvars.json').read_text())==inputs,'Approved private recovery inputs differ')
    caller=json.loads((path/'identity.stdout').read_text())
    require(caller.get('Account')==owner['Account'] and caller.get('Arn')==owner['Arn'],'Recovery identity differs')
    p.verify_head(latest,json.loads((path/'state-head-before.stdout').read_text()),key)
    p.verify_state_same(post,json.loads((path/'state-before.stdout').read_text()))
    _,missing=r.optional_notification_type(json.loads((path/'live-notifications.stdout').read_text()))
    require(missing==4,'Recovery optional field evidence differs')
    for i in range(1,5):
        a.verify_subscribers(json.loads((path/('live-subscriber-'+str(i)+'.stdout')).read_text()),email)
    a.verify_actions(json.loads((path/'live-actions.stdout').read_text()))
    final=json.loads((path/'final-show.stdout').read_text())
    return path,files,final


def main():
    require(len(sys.argv)==6,'Usage: stage7-budget-final-review.py STAGE6_FINAL_AUDIT WORKLOAD_REMEDIATION BUDGET_PLAN BUDGET_APPLY BUDGET_RECOVERY')
    root=Path.home()/'.local/share/project1-security'
    work,baseline,account,alb,sink,backend_raw,bucket,key,head,owner,state,variables,count,_=p.load_baseline(Path(sys.argv[1]),Path(sys.argv[2]),root)
    folder,manifest,j,saved,inputs,email,before,_=a.load_plan(Path(sys.argv[3]),root,work,baseline,account,variables,alb,sink,
                                                           backend_raw,head,key,state,check_age=False)
    applied,apply_hashes,post,latest=r.applied_archive(Path(sys.argv[4]),root,work,folder,manifest,inputs,account,email,baseline,head,key,before)
    recovery,recovery_hashes,final=recovery_archive(Path(sys.argv[5]),root,work,folder,applied,inputs,post,latest,key,owner,email)
    live_budget=json.loads((applied/'live-budget.stdout').read_text())
    live_tags=json.loads((applied/'live-tags.stdout').read_text())
    details=verify_reviewed_final(final,baseline,inputs,account,email,alb,sink,live_budget,live_tags)
    print('Archived apply, four subscriber responses and zero actions verified; no new apply.')
    print('Exact budget-only metadata refresh:',details)
    print('Archived final plan: 65 existing no-ops, zero create/update/delete/replacement actions.',flush=True)
    repo=Path(__file__).resolve().parents[2];tf=repo/'automation/terraform/workload';backend=tf/'.terraform/terraform.tfstate'
    env={k:v for k,v in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
               AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json',TF_IN_AUTOMATION='1',CHECKPOINT_DISABLE='1')
    def git(*args):
        result=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(result.returncode==0,'Git source check failed')
        return result.stdout.decode().strip()
    def source():
        rel=tf.relative_to(repo).as_posix()
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
                and git('diff','--name-only',p.BASE,'HEAD','--',rel)==p.SOURCE
                and not git('diff','--name-only',j['source_commit'],'HEAD','--',rel)
                and p.m.blob_sha((repo/p.SOURCE).read_bytes())==p.SOURCE_SHA,'Current workload source differs')
        tracked={Path(x).name for x in git('ls-files','--',rel+'/').splitlines()
                 if str(Path(x).parent)==rel and x.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        files={x.name for x in tf.iterdir() if x.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))}
        require(tracked==files and all((tf/x).is_file() and not (tf/x).is_symlink() for x in files)
                and not any(x.name in ('terraform.tfvars','terraform.tfvars.json') or x.name.endswith(('.auto.tfvars','.auto.tfvars.json')) for x in tf.iterdir())
                and backend.is_file() and not backend.is_symlink() and backend.read_bytes()==backend_raw,
                'Current guarded backend or source/input overrides differ')
    source()
    print('Only two direct reads: caller identity and exact current KMS state HEAD; Terraform state pull and local saved-plan decode.')
    print('No new plan, refresh, apply, state write, budget edit, notifications or Project 2 lookup. Requests may be metered.')
    require(input('Type VERIFY-PROJECT1-BUDGET-FINAL to approve: ').strip()==APPROVAL,'Owner declined final read-only proof')
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-budget-final-review-',dir=root))
    print('Private evidence directory:',out,flush=True)
    (out/'approved-workload.tfvars.json').write_text(json.dumps(inputs,indent=2)+'\n')
    cli=out/'terraform-cli.tfrc';cli.write_text('disable_checkpoint = true\n');env['TF_CLI_CONFIG_FILE']=str(cli)
    report={'stage6_workload_evidence':work.name,'plan_evidence':folder.name,'applied_evidence':applied.name,
            'recovery_evidence':recovery.name,'recovery_manifest_sha256':p.digest((recovery/'checksums.txt').read_bytes()),
            'previous_apply_verified':True,'archived_final_noop':True,'reviewed_budget_metadata':details,
            'subscribers_verified':True,'actions_absent':True,'live_threshold_type_explicit_count':0,
            'state_unchanged_verified':False,'notification_config_verified':False,'final_noop':False,
            'new_apply_attempted':False,'aws_mutations':False,'email_delivery_verified':False,'formal_acceptance':False}
    calls=0
    def call(label,args,timeout=120):
        q=subprocess.run(args,cwd=repo,env=env,capture_output=True,timeout=timeout)
        (out/(label+'.stdout')).write_bytes(q.stdout);(out/(label+'.stderr')).write_bytes(q.stderr)
        require(q.returncode==0,label+' failed; no apply')
        return q.stdout
    def terraform(label,args):
        require(args in (['version','-json'],['workspace','show'],['state','pull'],['show','-json',str(recovery/'final.tfplan')]),
                'No Terraform plan/apply allowed in final review')
        return call(label,['terraform','-chdir='+str(tf),*args])
    def aws(label,service,op,*args):
        nonlocal calls
        calls+=1
        require(calls<=2 and (service,op) in (('sts','get-caller-identity'),('s3api','head-object')),'Unexpected AWS read')
        return json.loads(call(label,['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager',
                    '--no-paginate','--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],60))
    try:
        version=json.loads(terraform('version',['version','-json']))
        require(re.fullmatch(r'1\.17\.(?:[2-9]|[1-9][0-9]+)',version['terraform_version'])
                and version['provider_selections']['registry.terraform.io/hashicorp/aws']=='6.75.0'
                and terraform('workspace',['workspace','show']).strip()==b'default','Terraform/provider/workspace differs')
        # Decode the exact existing saved plan; never apply it.
        decoded=json.loads(terraform('final-show',['show','-json',str(recovery/'final.tfplan')]))
        require(verify_reviewed_final(decoded,baseline,inputs,account,email,alb,sink,live_budget,live_tags)==details,
                'Saved final plan review differs')
        identity=aws('identity','sts','get-caller-identity')
        require(identity.get('Account')==account and identity.get('Arn')==owner['Arn'],'Current operator differs')
        p.verify_state_same(post,json.loads(terraform('state-final',['state','pull'])))
        p.verify_head(latest,aws('state-head-final','s3api','head-object','--bucket',bucket,'--key',p.STATE_PATH,
                                 '--expected-bucket-owner',account),key)
        source()
        require(p.m.native.complete_manifest(folder)==manifest and p.m.native.complete_manifest(applied)==apply_hashes
                and p.m.native.complete_manifest(recovery)==recovery_hashes,'Prior private evidence changed')
        report.update(state_unchanged_verified=True,notification_config_verified=True,final_noop=True)
        print('STAGE 7 BUDGET VERIFICATION PASS: one budget created previously; final 65 no-ops; current exact KMS state unchanged.')
        print('Budget metric/tag refresh representation recorded; no infrastructure action required by saved plan.')
        print('Four private alert configurations verified; percentage field inferred only from approved/refreshed Terraform configuration, omitted by direct AWS API.')
        print('No new apply; actual email delivery, exact total cost attribution and formal Stage 7 acceptance remain pending.')
        print('Keep this evidence and the private approved-workload.tfvars.json for later workload steps.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=datetime.now(timezone.utc).isoformat())
        (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
        (out/'checksums.txt').write_text(''.join(p.digest(f.read_bytes())+'  '+f.name+'\n' for f in sorted(out.iterdir()) if f.is_file() and f.name!='checksums.txt'))


if __name__=='__main__':
    try:main()
    except (ValueError,InvalidOperation,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print('STOP:',str(e) if type(e) is ValueError else type(e).__name__,'; preserve evidence; do not apply again.',file=sys.stderr)
        sys.exit(1)
