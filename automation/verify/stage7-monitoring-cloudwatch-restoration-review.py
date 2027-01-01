"""Read-only follow-up to the one completed Project 1 CloudWatch email test."""
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location('cloudwatch_test',Path(__file__).with_name('stage7-monitoring-cloudwatch-delivery-test.py'))
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
p,m,e,a,d,v,x,w,require=q.p,q.m,q.e,q.a,q.d,q.v,q.x,q.w,q.require
TEST_NAME='stage7-monitoring-cloudwatch-delivery-test-oovo_dta'
RECEIPT_NAME='stage7-monitoring-cloudwatch-delivery-receipt-vtingwd5'
TEST_COMMIT='1389462222984b1e655c2268a1a40f9193f11227'
APPROVAL='VERIFY-PROJECT1-CLOUDWATCH-RESTORED'
REVIEW_AUTHORIZATION={
    'scope':'one-read-only-project1-cloudwatch-restoration-review','limit_inr':2800,
    'test_evidence':TEST_NAME,'receipt_evidence':RECEIPT_NAME,
    'cost_review':e.RENEWED_PLAN_AUTHORIZATION,'review_deadline_utc':q.AUTHORIZATION['review_deadline_utc'],
    'set_alarm_state_authorized':False,'publish_authorized':False,'apply_authorized':False,'project2_authorized':False,
}
OPS={('sts','get-caller-identity'),('cloudwatch','describe-alarms'),('cloudwatch','describe-alarm-history')}


def cost_gate(gate,now):
    require(gate==REVIEW_AUTHORIZATION,'Read-only restoration authorization differs')
    c=gate['cost_review']
    return e.renewed_deadline(c,now,c['approved_apply_evidence'],c['approved_live_evidence'],a.COST_AUTHORIZATION)


def test_reason(response,digest,start,end):
    require(isinstance(digest,str) and re.fullmatch(r'[0-9a-f]{64}',digest),'Receipt digest invalid')
    reasons=[]
    for r in response['AlarmHistoryItems']:
        z=json.loads(r['HistoryData']);reason=z.get('newState',{}).get('stateReason','')
        if isinstance(reason,str) and reason.startswith(q.REASON_PREFIX) and d.match_code(reason[len(q.REASON_PREFIX):],digest):
            reasons.append(reason)
    require(len(reasons)==1 and q.history_verified(response,reasons[0],start,end),'Exact prior test history not verified')
    return reasons[0]


def archive(final,test,receipt,root):
    final=p.m.scope.checked_folder(final,root,'stage7-monitoring-enable-final-review-')
    test=p.m.scope.checked_folder(test,root,'stage7-monitoring-cloudwatch-delivery-test-')
    receipt=p.m.scope.checked_folder(receipt,root,'stage7-monitoring-cloudwatch-delivery-receipt-')
    require((final.name,test.name,receipt.name)==(q.FINAL_NAME,TEST_NAME,RECEIPT_NAME),'Exact prior evidence required')
    fm,tm,rm=(p.m.native.complete_manifest(folder) for folder in (final,test,receipt))
    j=json.loads((test/'results.json').read_text());r=json.loads((receipt/'results.json').read_text())
    f=json.loads((final/'results.json').read_text());marker=root/q.MARKER
    require(set(tm)=={'terraform-cli.tfrc','results.json'}|{k+s for k in q.LABELS for s in ('.stdout','.stderr')}
        and set(rm)=={'results.json'} and marker.is_file() and not marker.is_symlink() and marker.read_text().strip()==test.name,
        'Exact test archive or durable attempt marker differs')
    require(f.get('source_commit')==q.FINAL_COMMIT and f.get('managed_noops')==74
        and all(f.get(k) is True for k in ('source_reconciled','final_noop','state_unchanged_verified','live_alarms_enabled'))
        and j.get('source_commit')==TEST_COMMIT and j.get('final_review_evidence')==final.name
        and j.get('final_review_manifest_sha256')==p.digest((final/'checksums.txt').read_bytes())
        and j.get('alarm_name')==q.ALARM and j.get('cost_authorization')==q.AUTHORIZATION
        and j.get('aws_reads')==q.MAX_READS and j.get('set_alarm_state_calls')==1 and j.get('direct_publish_calls')==0
        and all(j.get(k) is True for k in ('test_attempted','test_accepted','state_unchanged_verified',
            'default_bus_disjointness_verified','no_composite_parents_verified','history_verified'))
        and all(j.get(k) is False for k in ('cloudwatch_delivery_verified','formal_acceptance','forced_reset_attempted','returned_to_ok'))
        and r.get('test_evidence')==test.name and r.get('test_manifest_sha256')==p.digest((test/'checksums.txt').read_bytes())
        and r.get('receipt_code_sha256')==j.get('receipt_code_sha256')
        and all(r.get(k) is True for k in ('private_owner_code_match','cloudwatch_delivery_verified','history_verified'))
        and all(r.get(k) is False for k in ('formal_acceptance','returned_to_ok'))
        and r.get('aws_reads')==r.get('set_alarm_state_calls')==0,'Exact owner delivery receipt or test journal differs')
    start=a.utc(j['test_start_utc']);end=a.utc(j['observed_at_utc']);received=a.utc(r['observed_at_utc'])
    require(a.utc(f['observed_at_utc'])<=start<=end<=received<=datetime.now(timezone.utc),'Test/receipt chronology differs')
    cost_gate(REVIEW_AUTHORIZATION,start);cost_gate(REVIEW_AUTHORIZATION,end)
    before=v.read_json(final,'state-after');p.verify_state_same(before,v.read_json(test,'state-before'))
    p.verify_state_same(before,v.read_json(test,'state-after'))
    ident=v.read_json(final,'identity');require(v.read_json(test,'identity')['Account']==ident['Account']
        and v.read_json(test,'identity')['Arn']==ident['Arn'],'Archived identity differs')
    rows=w.state_rows(before);require(len(rows)==74,'Expected 74 managed state identities')
    topic=rows[e.TOPIC_ADDRESS]['arn'];account=ident['Account']
    x.live_alarms(v.read_json(test,'alarms-before'),rows,account,topic,True,require_ok=True)
    states=x.live_alarms(v.read_json(test,'alarms-after'),rows,account,topic,True)
    require(states==j['alarm_states_after'] and states[q.ALARM]!='OK','Archived test state differs')
    q.verify_no_parents(v.read_json(test,'alarm-parents'))
    require(q.verify_rules(v.read_json(test,'default-bus-rules'),f'arn:aws:cloudwatch:{p.REGION}:{account}:alarm:{q.ALARM}')==j['enabled_default_bus_rules_reviewed'],
        'Archived rule preflight differs')
    require((test/'set-alarm-state.stdout').read_bytes().strip() in (b'',b'{}'),'Test API output differs')
    reason=test_reason(v.read_json(test,'state-history'),j['receipt_code_sha256'],start,end)
    return (fm,tm,rm),rows,ident,topic,start,reason


def restoration(history,reason,start,end):
    require(q.history_verified(history,reason,start,end),'Original test transition missing from follow-up history')
    rows=[]
    for row in history['AlarmHistoryItems']:
        z=json.loads(row['HistoryData'])
        rows.append((a.utc(row['Timestamp']),z.get('oldState',{}),z.get('newState',{})))
    transition=next(t for t,old,new in rows if new.get('stateReason')==reason)
    matching=[(t,new) for t,old,new in rows if t>transition and old.get('stateValue')=='ALARM'
        and old.get('stateReason')==reason]
    require(len(matching)<=1,'Ambiguous recovery history')
    if not matching:return False
    _,new=matching[0]
    return new.get('stateValue')=='OK' and isinstance(new.get('stateReason'),str) and new['stateReason'].startswith('Threshold Crossed:')


def main():
    require(len(sys.argv)==4,'Usage: restoration-review.py FINAL_REVIEW CLOUDWATCH_TEST CLOUDWATCH_RECEIPT')
    root=Path.home()/'.local/share/project1-security';folders=tuple(Path(z) for z in sys.argv[1:])
    manifests,rows,owner,topic,start,reason=archive(*folders,root)
    repo=Path(__file__).resolve().parents[2];now=lambda:datetime.now(timezone.utc)
    gross,reserve=cost_gate(REVIEW_AUTHORIZATION,now())
    env={k:z for k,z in os.environ.items() if not k.startswith(('TF_','TERRAFORM_','CHECKPOINT_','AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json')
    def git(*args):
        r=subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(r.returncode==0,'Git check failed');return r.stdout.decode().strip()
    def guard():
        require(git('branch','--show-current')=='feature/terraform-docker-automation' and not git('status','--porcelain')
            and not git('diff','--name-only',TEST_COMMIT,'HEAD','--','automation/terraform/workload',
                'automation/verify/stage7-monitoring-cloudwatch-delivery-test.py')
            and q.f.historical_source((repo/m.SOURCE).read_bytes()),'Tracked monitoring source differs')
    guard();require(sys.stdin.isatty(),'Use your interactive terminal')
    print('CloudWatch email delivery and original test history PASS from private archives.')
    print('Read-only: exactly three metadata calls (identity, three named alarms, one named alarm history). No repeat email, reset, apply or Project 2.')
    print('Same INR 2800 allowance; expires',REVIEW_AUTHORIZATION['review_deadline_utc'],'UTC. Requests may be metered; not a hard cap.')
    require(input('Type '+APPROVAL+' to approve read-only checks: ').strip()==APPROVAL,'Owner declined review')
    cost_gate(REVIEW_AUTHORIZATION,now());guard()
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix='stage7-monitoring-cloudwatch-restoration-review-',dir=root))
    print('Private restoration evidence directory:',out,flush=True)
    report={'source_commit':git('rev-parse','HEAD'),'review_authorization':REVIEW_AUTHORIZATION,
        'archives':{f.name:p.digest((f/'checksums.txt').read_bytes()) for f in folders},
        'cloudwatch_delivery_verified':True,'test_history_verified':True,'natural_recovery_verified':False,
        'all_alarms_ok':False,'aws_mutations':False,'set_alarm_state_calls':0,'publish_calls':0,'formal_acceptance':False}
    calls=0
    def aws(label,service,op,*args):
        nonlocal calls
        cost_gate(REVIEW_AUTHORIZATION,now());calls+=1
        require(calls<=3 and (service,op) in OPS,'Unexpected operation')
        r=subprocess.run(['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
            '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],cwd=repo,env=env,capture_output=True,timeout=60)
        (out/(label+'.stdout')).write_bytes(r.stdout);(out/(label+'.stderr')).write_bytes(r.stderr)
        require(r.returncode==0,label+' failed; no mutation');return json.loads(r.stdout)
    try:
        ident=aws('identity','sts','get-caller-identity')
        require(ident['Account']==owner['Account'] and ident['Arn']==owner['Arn'],'Operator differs')
        alarms=aws('alarms','cloudwatch','describe-alarms','--alarm-names',*m.m.alerts.ALARM_NAMES,'--alarm-types','MetricAlarm','CompositeAlarm')
        states=x.live_alarms(alarms,rows,owner['Account'],topic,True)
        report['alarm_states']=states
        end=now()
        history=aws('history','cloudwatch','describe-alarm-history','--alarm-name',q.ALARM,'--alarm-types','MetricAlarm',
            '--history-item-type','StateUpdate','--start-date',start.isoformat(),'--end-date',end.isoformat())
        report['natural_recovery_verified']=restoration(history,reason,start,end)
        report['all_alarms_ok']=all(s=='OK' for s in states.values())
        guard();require(tuple(p.m.native.complete_manifest(f) for f in folders)==manifests,'Prior evidence changed')
        print('Alarm states:',', '.join(k+'='+s for k,s in states.items()))
        require(report['natural_recovery_verified'] and report['all_alarms_ok'],'Restoration or current health not yet proved; never reset or re-trigger')
        print('STAGE 7 CLOUDWATCH RESTORATION PASS: original test history, CloudWatch email receipt, metric recovery and all three alarms OK.')
        print('No notification, infrastructure change or new formal stage acceptance. Remaining controls/security findings still open.')
    finally:
        report.update(aws_reads=calls,observed_at_utc=now().isoformat());d.seal(out,report)


if __name__=='__main__':
    try:main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError) as exc:
        print('STOP:',exc,'; preserve evidence; no re-trigger or forced reset.',file=sys.stderr);sys.exit(1)
