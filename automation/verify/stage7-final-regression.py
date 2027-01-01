"""Verify Stage 7 delivery archives and today's bounded workload regression.

No Terraform commands, state downloads, deployment, test events or AWS write API.
The two normal website requests can produce ordinary access logs.
"""
from datetime import datetime, timezone
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

delivery = module('delivery', 'stage7-cloudtrail-delivery-review.py')
audit = module('audit', 'stage6-final-audit.py')
monitor = module('monitor', 'stage7-monitoring-enable-apply.py')
f, ep, p, d, require = delivery.f, delivery.ep, delivery.p, delivery.d, delivery.require
ca = f.ca
COMMIT = '85dcdd8efb0a82cd36ba185cfc93db937bb71d4f'
DELIVERY_NAME = 'stage7-cloudtrail-delivery-review-1j2irrgj'
DEADLINE = '2027-01-01T19:45:00+00:00'
APPROVAL = 'VERIFY-PROJECT1-STAGE7-REGRESSION'
MARKER = 'stage7-final-regression-attempt.txt'
HOST = 'cloudproject.projectstackhub.com'
OPS = {('sts', 'get-caller-identity'), ('s3api', 'head-object'),
       ('ecs', 'describe-services'), ('ecs', 'list-tasks'), ('ecs', 'describe-tasks'),
       ('elbv2', 'describe-target-health'), ('application-autoscaling', 'describe-scalable-targets'),
       ('application-autoscaling', 'describe-scaling-policies'), ('cloudwatch', 'describe-alarms'),
       ('wafv2', 'get-web-acl-for-resource'), ('ec2', 'describe-flow-logs')}
MAX_READS = 12
SCOPE = {'limit_inr': 4000, 'gross_proxy_inr': 3850, 'shared_reserve_inr': 150,
         'deadline_utc': DEADLINE, 'max_direct_reads': MAX_READS, 'max_website_requests': 2,
         'state_download': False, 'terraform': False, 'aws_mutations': False,
         'deployment': False, 'test_events': False, 'project2': False}

def time_gate(now, approved=None):
    require(now <= ep.utc(DEADLINE), 'Stage 7 regression read-only window expired; obtain renewed approval')
    if approved is not None:
        require(approved <= now and (now - approved).total_seconds() <= 3600, 'Regression approval expired')

def sha(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None

def check_delivery(j, final_j, now):
    approved, stamp = ep.utc(j['approved_at_utc']), ep.utc(j['observed_at_utc'])
    require(ep.utc(final_j['observed_at_utc']) <= approved <= stamp <= now, 'Delivery chronology differs')
    delivery.time_gate(approved, approved)
    delivery.time_gate(stamp, approved)
    require(j['source_commit'] == COMMIT and j['scope'] == delivery.SCOPE and j['owner_approved'] is True
            and all(j.get(k) is True for k in ('source_reconciled', 'archived_final_noop', 'state_unchanged_verified',
                'state_data_event_delivery', 'access_log_data_event_delivery', 'actual_delivery_verified'))
            and all(j.get(k) is False for k in ('raw_logs_archived', 'new_test_event', 'state_download', 'aws_mutations',
                'formal_acceptance')) and j['aws_reads'] == 10, 'Exact completed delivery journal differs')
    samples, events = j['samples'], j['matched_events']
    require(len(samples) == 3 and len(events) == 9 and sum(x['new_matches'] for x in samples) == len(events)
            and len({x['sha256'] for x in samples}) == 3
            and all(set(x) == {'compressed_bytes', 'sha256', 'records_checked', 'new_matches'}
                and sha(x['sha256']) and type(x['compressed_bytes']) is int and 0 < x['compressed_bytes'] <= delivery.MAX_BYTES
                and type(x['records_checked']) is int and type(x['new_matches']) is int
                and x['records_checked'] > 0 and 0 <= x['new_matches'] <= x['records_checked'] for x in samples),
            'Bounded three-file/nine-event delivery summary differs')
    require({x['source'] for x in events} == {'state-bucket', 'access-log-bucket'}
            and len({x['event_id_sha256'] for x in events}) == len(events)
            and len({x['record_sha256'] for x in events}) == len(events), 'Duplicated or missing scoped delivery proof')
    for x in events:
        require(set(x) == {'source', 'event_name', 'event_time_utc', 'read_only', 'event_id_sha256', 'record_sha256'}
                and sha(x['event_id_sha256']) and sha(x['record_sha256'])
                and ep.utc(final_j['approved_at_utc']).replace(microsecond=0) <= ep.utc(x['event_time_utc']) <= stamp
                and ((x['event_name'] in ('GetObject', 'HeadObject') and x['read_only'] is True)
                    or (x['source'] == 'access-log-bucket' and x['event_name'] in ('PutObject', 'CompleteMultipartUpload')
                        and x['read_only'] is False)), 'Unexpected scoped event summary')
    return {'files': len(samples), 'events': len(events), 'both_buckets': True}

def delivery_archive(folder, root, ctx, final, mf, final_j, now):
    folder = p.m.scope.checked_folder(folder, root, 'stage7-cloudtrail-delivery-review-')
    manifest = p.m.native.complete_manifest(folder)
    marker = root / delivery.MARKER
    require(folder.name == DELIVERY_NAME and set(manifest) == {'results.json'}
            and marker.is_file() and not marker.is_symlink() and marker.read_text().strip() == folder.name,
            'Exact sealed delivery folder/attempt marker required')
    j = json.loads((folder / 'results.json').read_text())
    require(j['final_evidence'] == final.name
            and j['final_manifest_sha256'] == p.digest((final / 'checksums.txt').read_bytes())
            and j['archives'] == {z.name: p.digest((z / 'checksums.txt').read_bytes()) for z, _ in (*ctx['archives'], (final,mf))},
            'Delivery historical chain differs')
    return folder, manifest, check_delivery(j, final_j, now)

def verify_flow(response, row):
    entries = response['FlowLogs']
    require(not response.get('NextToken') and len(entries) == 1, 'Flow log inventory differs')
    x = entries[0]
    require(row['traffic_type'] == 'REJECT' and x['FlowLogId'] == row['id']
            and x['ResourceId'] == row['vpc_id'] and x['TrafficType'] == 'REJECT'
            and x['LogDestinationType'] == 'cloud-watch-logs' and x['LogDestination'] == row['log_destination']
            and x['DeliverLogsPermissionArn'] == row['iam_role_arn']
            and x['MaxAggregationInterval'] == row['max_aggregation_interval']
            and x['FlowLogStatus'] == 'ACTIVE' and x['DeliverLogsStatus'] == 'SUCCESS', 'Current flow-log configuration/status differs')

def verify_redirect(status, location):
    require(status == 301 and location in (f'https://{HOST}/', f'https://{HOST}:443/'), 'HTTP redirect differs')

def verify_body(status, body):
    require(status == 200 and 0 < len(body) <= 1024 * 1024
            and b'Welcome to My CloudOps Project' in body
            and b'Secure and Automated AWS Container Infrastructure' in body, 'HTTPS app content differs')

def probe(secure):
    # Direct bounded requests, never follow a redirect, never disable TLS verification.
    conn = (http.client.HTTPSConnection if secure else http.client.HTTPConnection)(HOST, timeout=15)
    try:
        conn.request('GET' if secure else 'HEAD', '/', headers={'User-Agent':'Project1Stage7Regression/1.0','Cache-Control':'no-cache'})
        response = conn.getresponse()
        if secure:
            body = response.read(1024*1024+1)
            verify_body(response.status, body)
            return {'status':response.status,'body_sha256':p.digest(body),'body_bytes':len(body),'content_verified':True}
        verify_redirect(response.status, response.getheader('Location'))
        return {'status':response.status,'redirect_verified':True}
    finally:
        conn.close()

def main():
    require(len(sys.argv) == 26, 'Pass the 23 historical context, final no-op and actual-delivery archives')
    now = lambda: datetime.now(timezone.utc)
    root = Path.home()/'.local/share/project1-security'
    repo = HERE.parents[1]
    time_gate(now())
    def no_attempt():
        marker = root/MARKER
        require(not marker.exists() and not marker.is_symlink() and not list(root.glob('stage7-final-regression-*')),
                'Prior or uncertain regression attempt; preserve evidence')
    no_attempt()
    ctx = f.context(sys.argv[1:-2], root, repo, now())
    final,mf,j = delivery.completed_final(Path(sys.argv[-2]), root, ctx, now())
    delivered,dm,proof = delivery_archive(Path(sys.argv[-1]), root, ctx, final, mf, j, now())
    archives = (*ctx['archives'], (final,mf), (delivered,dm))
    rows = ca.canonical_values(ctx['canonical'])
    require(len(rows) == 90, 'Expected 90 archived managed identities')
    base = p.m.scope.checked_folder(Path(sys.argv[1]), root, 'stage6-final-audit-')
    task_files = list(base.glob('*-aws-describe-tasks.stdout'))
    require(len(task_files) == 1 and not task_files[0].is_symlink(), 'Expected approved running task evidence')
    old = json.loads(task_files[0].read_text())['tasks']
    definition = rows['aws_ecs_service.app']['task_definition']
    require(len(old) == 2 and all(t['taskDefinitionArn'] == definition and len(t['containers']) == 1
                and t['containers'][0]['name'] == 'apache' for t in old), 'Archived task revision differs')
    digests = {t['containers'][0]['imageDigest'] for t in old}
    require(len(digests) == 1 and all(re.fullmatch(r'sha256:[0-9a-f]{64}', x) for x in digests), 'Archived image digest differs')
    digest = digests.pop()
    env = {k:x for k,x in os.environ.items() if not k.startswith(('TF_', 'TERRAFORM_', 'CHECKPOINT_', 'AWS_ENDPOINT_URL'))}
    env.update(AWS_REGION=p.REGION,AWS_DEFAULT_REGION=p.REGION,AWS_MAX_ATTEMPTS='1',AWS_PAGER='',AWS_CLI_AUTO_PROMPT='off',
               AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true',AWS_CLI_ERROR_FORMAT='json')
    def git(*args):
        result = subprocess.run(['git',*args],cwd=repo,env=env,capture_output=True,timeout=30)
        require(result.returncode == 0, 'Git check failed')
        return result.stdout.decode().strip()
    commit = git('rev-parse','HEAD')
    def guard():
        tf = repo/'automation/terraform/workload'
        require(git('branch','--show-current') == 'feature/terraform-docker-automation' and not git('status','--porcelain')
                and git('rev-parse','HEAD') == commit and not git('diff','--name-only',COMMIT,'HEAD','--','automation/terraform')
                and {z.name:p.digest(z.read_bytes()) for z in tf.iterdir() if z.is_file() and z.name.endswith(('.tf','.tf.json','.terraform.lock.hcl'))} == ctx['hashes']
                and all(p.m.native.complete_manifest(z) == m for z,m in archives),'Source/history changed')
    guard()
    require(sys.stdin.isatty(), 'Use interactive terminal')
    print('Archived actual CloudTrail delivery PASS: both exact buckets, 3 encrypted files, 9 unique events.')
    print('Read ONLY: up to 12 scoped AWS metadata reads (including two state HEADs), two normal website requests.')
    print('Check approved ECS image, task/target health, two AZs, scaling, enabled OK alarms, WAF association, REJECT flow logging and HTTP/HTTPS.')
    print('Normal requests may generate access logs. No state download, Terraform, apply, forced alarms, deployment, new services or Project 2.')
    print('Same INR 4000 proxy (3850 + shared reserve 150), expires',DEADLINE,'UTC. Actual bill/headroom unverified; not a hard cap.')
    require(input('Type '+APPROVAL+' to approve bounded regression: ').strip() == APPROVAL, 'Owner declined')
    approved = now()
    time_gate(approved, approved); guard(); no_attempt()
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix='stage7-final-regression-',dir=root))
    print('Private regression evidence directory:',out,flush=True)
    report = {'source_commit':commit,'scope':SCOPE,'owner_approved':True,'approved_at_utc':approved.isoformat(),
              'archives':{z.name:p.digest((z/'checksums.txt').read_bytes()) for z,_ in archives},
              'delivery_proof':proof,'archived_managed_noops':90,'regression_verified':False,'state_unchanged_verified':False,
              'aws_mutations':False,'formal_acceptance':False,'website_requests':0,'checks':{}}
    reads = 0
    def aws(service, op, *args):
        nonlocal reads
        time_gate(now(),approved); reads += 1
        require(reads <= MAX_READS and (service,op) in OPS,'Unexpected AWS read')
        r = subprocess.run(['aws',service,op,*args,'--region',p.REGION,'--output','json','--no-cli-pager','--no-paginate',
               '--color','off','--cli-connect-timeout','10','--cli-read-timeout','20'],cwd=repo,env=env,capture_output=True,timeout=60)
        require(r.returncode == 0, 'Scoped AWS read failed: '+op+'; no retry')
        return json.loads(r.stdout)
    account = ctx['account']
    def head():
        return aws('s3api','head-object','--bucket',ctx['bucket'],'--key',p.STATE_PATH,'--expected-bucket-owner',account)
    try:
        fd = os.open(root/MARKER,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as lock:
            lock.write(out.name+'\n');lock.flush();os.fsync(lock.fileno())
        ident = aws('sts','get-caller-identity')
        require(ident['Account'] == account and ident['Arn'] == ctx['owner']['Arn'], 'Operator differs')
        p.verify_head(ctx['head'],head(),ctx['key'])
        service_row = rows['aws_ecs_service.app']; cluster = rows['aws_ecs_cluster.app']['arn']
        service = service_row['name']; target = rows['aws_lb_target_group.app']['arn']
        response = aws('ecs','describe-services','--cluster',cluster,'--services',service)
        require(not response.get('failures') and len(response['services']) == 1,'Service lookup differs')
        s = response['services'][0]
        audit.app.safe_service(s); audit.apply.compare_network(s,service_row)
        require(s['serviceArn'] == service_row['id'] and s['clusterArn'] == cluster and audit.app.stable(s,definition)
                and s['loadBalancers'][0]['targetGroupArn'] == target,'Service identity/revision/health differs')
        count = s['runningCount']
        arns = aws('ecs','list-tasks','--cluster',cluster,'--service-name',service,'--desired-status','RUNNING')
        require(not arns.get('nextToken') and len(arns['taskArns']) == count == len(set(arns['taskArns'])),'Running task inventory differs')
        tasks = aws('ecs','describe-tasks','--cluster',cluster,'--tasks',*arns['taskArns'])
        targets = aws('elbv2','describe-target-health','--target-group-arn',target)
        require({t['taskArn'] for t in tasks['tasks']} == set(arns['taskArns'])
                and len(targets['TargetHealthDescriptions']) == count
                and all(t['TargetHealth']['State'] == 'healthy' for t in targets['TargetHealthDescriptions']), 'Exact healthy task target inventory differs')
        audit.post.verify_tasks(tasks,targets,definition,digest,count)
        report['checks']['workload'] = {'running':count,'healthy':count,'availability_zones':len({t['availabilityZone'] for t in tasks['tasks']}),'approved_image':True}
        scaling = ['--service-namespace','ecs','--scalable-dimension','ecs:service:DesiredCount']
        resource = rows['aws_appautoscaling_target.app']['resource_id']
        a = aws('application-autoscaling','describe-scalable-targets',*scaling,'--resource-ids',resource)
        b = aws('application-autoscaling','describe-scaling-policies',*scaling,'--resource-id',resource)
        require(not a.get('NextToken') and not b.get('NextToken') and len(a['ScalableTargets']) == len(b['ScalingPolicies']) == 1
                and b['ScalingPolicies'][0]['PolicyName'] == rows['aws_appautoscaling_policy.cpu']['name'],'Scaling inventory differs')
        audit.post.verify_scaling(a['ScalableTargets'][0],b['ScalingPolicies'][0])
        report['checks']['scaling'] = True
        alarm_names = sorted(x['alarm_name'] for k,x in rows.items() if k.startswith('aws_cloudwatch_metric_alarm.stage7_'))
        states = monitor.live_alarms(aws('cloudwatch','describe-alarms','--alarm-names',*alarm_names),rows,account,
                                    rows['aws_sns_topic.stage7_alerts']['arn'],True,require_ok=True)
        report['checks']['alarms'] = states
        acl = aws('wafv2','get-web-acl-for-resource','--resource-arn',rows['aws_lb.app']['arn'])['WebACL']
        require(acl['ARN'] == rows['aws_wafv2_web_acl.app']['arn'],'WAF association differs')
        report['checks']['waf_association'] = True
        verify_flow(aws('ec2','describe-flow-logs','--flow-log-ids',rows['aws_flow_log.app']['id']),rows['aws_flow_log.app'])
        report['checks']['reject_flow_log'] = True
        for secure,label in ((False,'http_redirect'),(True,'https_content')):
            time_gate(now(),approved);report['website_requests'] += 1
            report['checks'][label] = probe(secure)
        p.verify_head(ctx['head'],head(),ctx['key']);guard();time_gate(now(),approved)
        require(reads == MAX_READS,'Unexpected read count')
        report.update(regression_verified=True,state_unchanged_verified=True)
        print('STAGE 7 WORKLOAD REGRESSION PASS:',count,'approved-image healthy tasks across',report['checks']['workload']['availability_zones'],'AZs; scaling, 3 enabled OK alarms, WAF, REJECT flow log and HTTPS.')
        print('Both CloudTrail delivery archives verified; protected state version unchanged. CI/security dispositions, actual cost and formal acceptance remain separate.')
    finally:
        report.update(aws_reads=reads,observed_at_utc=now().isoformat());d.seal(out,report)

if __name__ == '__main__':
    try:
        main()
    except (ValueError,TypeError,KeyError,IndexError,OSError,EOFError,subprocess.SubprocessError,http.client.HTTPException,audit.app.Blocked) as exc:
        print('STOP:',str(exc) if type(exc) is ValueError else type(exc).__name__,'; preserve private evidence; no AWS mutations.',file=sys.stderr)
        sys.exit(1)
