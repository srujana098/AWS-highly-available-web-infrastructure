"""Offline checks for exact delivery evidence and bounded regression guards."""
from copy import deepcopy
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('regression',Path(__file__).resolve().parents[1]/'verify/stage7-final-regression.py')
x = importlib.util.module_from_spec(spec);spec.loader.exec_module(x)

def fixture():
    now = datetime(2027,1,1,19,tzinfo=timezone.utc)
    final = {'approved_at_utc':'2027-01-01T16:50:00+00:00','observed_at_utc':'2027-01-01T16:55:00+00:00'}
    j = {'source_commit':x.COMMIT,'scope':x.delivery.SCOPE,'owner_approved':True,
         'approved_at_utc':'2027-01-01T18:45:00+00:00','observed_at_utc':'2027-01-01T18:46:00+00:00','aws_reads':10,
         **dict.fromkeys(('source_reconciled','archived_final_noop','state_unchanged_verified','state_data_event_delivery',
                          'access_log_data_event_delivery','actual_delivery_verified'),True),
         **dict.fromkeys(('raw_logs_archived','new_test_event','state_download','aws_mutations','formal_acceptance'),False),
         'samples':[{'compressed_bytes':123,'sha256':f'{i:064x}','records_checked':10,'new_matches':3} for i in range(3)],
         'matched_events':[{'source':'state-bucket' if i<8 else 'access-log-bucket',
                            'event_name':'GetObject' if i<8 else 'PutObject','read_only':i<8,
                            'event_time_utc':'2027-01-01T18:30:00+00:00',
                            'event_id_sha256':f'{i:064x}','record_sha256':f'{i+20:064x}'} for i in range(9)]}
    return j,final,now

class RegressionTests(unittest.TestCase):
    def test_exact_archive(self):
        j,f,now = fixture()
        self.assertEqual(x.check_delivery(j,f,now),{'files':3,'events':9,'both_buckets':True})
    def test_reject_partial_and_bad_event(self):
        j,f,now = fixture()
        for edit in (lambda z:z.update(aws_reads=11),lambda z:z.update(state_data_event_delivery=False),
                     lambda z:z['matched_events'][8].update(source='state-bucket'),
                     lambda z:z['matched_events'][0].update(read_only=False),
                     lambda z:z['matched_events'][0].update(event_time_utc='2027-01-01T10:00:00+00:00'),
                     lambda z:z['matched_events'][0].update(event_id_sha256=z['matched_events'][1]['event_id_sha256']),
                     lambda z:z['samples'][0].update(compressed_bytes=x.delivery.MAX_BYTES+1),
                     lambda z:z.update(formal_acceptance=True)):
            c=deepcopy(j);edit(c)
            with self.assertRaises(ValueError):x.check_delivery(c,f,now)
    def test_flow(self):
        r={'traffic_type':'REJECT','id':'fl-test','vpc_id':'vpc-test','log_destination':'log',
           'iam_role_arn':'role','max_aggregation_interval':600}
        a={'FlowLogs':[{'FlowLogId':'fl-test','ResourceId':'vpc-test','TrafficType':'REJECT',
                        'LogDestinationType':'cloud-watch-logs','LogDestination':'log','DeliverLogsPermissionArn':'role',
                        'MaxAggregationInterval':600,'FlowLogStatus':'ACTIVE','DeliverLogsStatus':'SUCCESS'}]}
        x.verify_flow(a,r)
        for k,v in [('TrafficType','ALL'),('FlowLogStatus','FAILED'),('DeliverLogsStatus','FAILED'),('ResourceId','other')]:
            b=deepcopy(a);b['FlowLogs'][0][k]=v
            with self.assertRaises(ValueError):x.verify_flow(b,r)
    def test_website(self):
        x.verify_redirect(301,f'https://{x.HOST}:443/')
        body=b'Welcome to My CloudOps Project Secure and Automated AWS Container Infrastructure'
        x.verify_body(200,body)
        for code,url in [(302,f'https://{x.HOST}/'),(301,'https://elsewhere.invalid/')]:
            with self.assertRaises(ValueError):x.verify_redirect(code,url)
        with self.assertRaises(ValueError):x.verify_body(200,b'wrong site')
    def test_deadline(self):
        x.time_gate(x.ep.utc(x.DEADLINE))
        with self.assertRaises(ValueError):x.time_gate(x.ep.utc('2027-01-01T19:45:01+00:00'))
