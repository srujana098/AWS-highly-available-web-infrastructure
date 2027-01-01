from datetime import datetime,timezone,timedelta
import importlib.util
from pathlib import Path
import tempfile
import unittest

from test_stage7_monitoring_apply import write,manifest

spec=importlib.util.spec_from_file_location('audit_content',Path(__file__).resolve().parents[1]/'verify/stage7-s3-audit-content-review.py')
q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
SOURCE='test-project1-state-bucket'
STAMP=datetime(2027,1,1,6,30,tzinfo=timezone.utc)
ETAG='"'+'a'*32+'"'
def record(bucket=SOURCE,operation='REST.GET.OBJECT',status='200',key='project1/workload/terraform.tfstate'):
    return (('a'*64)+f' {bucket} [01/Jan/2027:06:00:00 +0000] 192.0.2.1 requester ABC123 {operation} {key} '
        f'"GET /example HTTP/1.1" {status} - 123 123 12 11 "-" "agent" -\n').encode()
def obj(key,size=120,storage='STANDARD',etag=ETAG):
    return {'Key':key,'Size':size,'ETag':etag,'StorageClass':storage}
def listing(*rows,prefix='state/'):
    return {'Prefix':prefix,'Contents':list(rows),'KeyCount':len(rows),'IsTruncated':True}

class TestContentReview(unittest.TestCase):
    def test_parse_valid_records_without_raw_fields(self):
        result=q.parse_log(record()+record(operation='REST.GET.BUCKET',status='403',key='-'),SOURCE,STAMP)
        self.assertEqual(result,{'records_verified':2,'object_key_present_count':1,'http_2xx_3xx_count':1,'http_4xx_5xx_count':1})
        for bad in (b'',b'bad log',record(bucket='other-project-bucket'),record(status='999'),
                record().replace(b'01/Jan/2027',b'02/Jan/2027'),record().replace(b'ABC123',b'-'),record()*3000):
            with self.subTest(bad=str(bad)[:50]),self.assertRaises((ValueError,UnicodeError)):
                q.parse_log(bad,SOURCE,STAMP)

    def test_exact_bounded_object_selection(self):
        a='state/2027-01-01-00-01-02-AA';b='state/2027-01-01-00-01-03-BB'
        data=listing(obj(a),obj(b),obj('state/2027-01-01-00-01-04-CC'),obj('state/random'),
                     obj('state/2027-01-01-00-01-05-EE',q.MAX_BYTES+1))
        self.assertEqual(q.selected_objects(data,'state/'),[(a,120,ETAG),(b,120,ETAG)])
        for bad in (listing(obj('alb-logs/2027-01-01-00-01-02-AA')),
                    listing(obj(a,storage='GLACIER')),listing(obj(a),obj(a)),
                    listing(obj(a,etag='oops')),listing(obj(a),prefix='other/'),listing()):
            with self.subTest(bad=bad),self.assertRaises(ValueError):q.selected_objects(bad,'state/')

    def test_response_guard(self):
        raw=b'abc';row=('state/file',len(raw),ETAG)
        meta={'ContentLength':len(raw),'ContentRange':'bytes 0-2/3','ETag':ETAG,'ServerSideEncryption':'AES256'}
        q.verify_object_response(meta,row,raw)
        for k,v in [('ContentLength',4),('ContentRange','bytes 0-2/4'),('ETag','bad'),('ServerSideEncryption','aws:kms')]:
            with self.subTest(k=k),self.assertRaises(ValueError):q.verify_object_response({**meta,k:v},row,raw)

    def test_destination_exact(self):
        x={'LoggingEnabled':{'TargetBucket':'sink','TargetPrefix':'state/','TargetObjectKeyFormat':{'SimplePrefix':{}}}}
        q.logging_matches(x,'sink','state/')
        for bad in ({},{'LoggingEnabled':{**x['LoggingEnabled'],'TargetBucket':'other'}},
                    {'LoggingEnabled':{**x['LoggingEnabled'],'TargetPrefix':'alb-logs/'}},
                    {'LoggingEnabled':{**x['LoggingEnabled'],'TargetGrants':[{}]}}):
            with self.assertRaises(ValueError):q.logging_matches(bad,'sink','state/')

    def test_cost_and_prior_sample(self):
        self.assertEqual(sum(q.cost_gate(q.AUTHORIZATION,STAMP)),2800)
        with self.assertRaises(ValueError):q.cost_gate({**q.AUTHORIZATION,'state_object_read_authorized':True},STAMP)
        with self.assertRaises(ValueError):q.cost_gate(q.AUTHORIZATION,q.a.utc(q.AUTHORIZATION['review_deadline_utc'])+timedelta(seconds=1))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);folder=root/q.DELIVERY;folder.mkdir()
            r={'all_prefixes_observed':True,'aws_reads':3,'aws_mutations':False,'log_contents_read':False,'formal_acceptance':False,
                'samples':{k:{'nonempty_sample_count':8,'status':'OBSERVED'} for k in q.PREFIXES}}
            write(folder,'results.json',r);manifest(folder)
            self.assertEqual(q.delivery_archive(folder,root)[0],folder)
            write(folder,'results.json',{**r,'log_contents_read':True});manifest(folder)
            with self.assertRaises(ValueError):q.delivery_archive(folder,root)

if __name__=='__main__':unittest.main()
