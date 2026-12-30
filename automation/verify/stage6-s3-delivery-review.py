"""One bounded read-only check for nonempty log objects at exact Project 1 prefixes.

Requires successful workload apply and targeted Prowler replay evidence first.
No object contents, new traffic, AWS mutation, polling, or unrelated discovery.
Object metadata is sampled evidence, not proof of every event or log authorship.
"""
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location("retest",Path(__file__).with_name("stage6-s3-targeted-retest.py"))
t=importlib.util.module_from_spec(spec);spec.loader.exec_module(t)
w,r,b,m,require=t.w,t.r,t.b,t.m,t.require
PREFIXES=("state/","alb-logs/")

def sample(data,prefix):
    require(prefix in PREFIXES and isinstance(data,dict) and data.get("Prefix")==prefix,
            "Unexpected delivery response prefix")
    rows=data.get("Contents",[])
    require(isinstance(rows,list) and len(rows)<=8 and data.get("KeyCount")==len(rows),
            "Unexpected delivery sample count")
    count=0;keys=set()
    for x in rows:
        k=x.get("Key");size=x.get("Size")
        require(isinstance(k,str) and k.startswith(prefix) and k not in keys and type(size) is int and size>=0,
                "Unexpected delivery object metadata")
        keys.add(k)
        if k!=prefix and size>0:count+=1
    return {"nonempty_sample_count":count,"status":"OBSERVED" if count else "PENDING",
            "truncated":data.get("IsTruncated") is True}

def commands(account,sink):
    return [("sts","get-caller-identity"),*(( "s3api","list-objects-v2","--bucket",sink,
        "--expected-bucket-owner",account,"--prefix",p,"--max-keys","8") for p in PREFIXES)]

def read_sample(read,account,sink):
    cmds=commands(account,sink)
    require(read(*cmds[0]).get("Account")==account,"Unexpected AWS account")
    return {prefix:sample(read(*cmd),prefix) for prefix,cmd in zip(PREFIXES,cmds[1:])}

class Reader:
    def __init__(self,account,sink):
        self.calls=0;self.allowed=commands(account,sink)
        self.env={k:v for k,v in os.environ.items() if not k.startswith("AWS_ENDPOINT_URL")}
        self.env.update(AWS_REGION="us-east-1",AWS_DEFAULT_REGION="us-east-1",AWS_MAX_ATTEMPTS="1",
                        AWS_PAGER="",AWS_CLI_AUTO_PROMPT="off",AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")
    def __call__(self,*args):
        require(self.calls<len(self.allowed) and args==self.allowed[self.calls],"Read scope differs")
        self.calls+=1
        p=subprocess.run(["aws",*args,"--region","us-east-1","--output","json","--no-cli-pager","--no-paginate",
                          "--cli-connect-timeout","10","--cli-read-timeout","20"],env=self.env,capture_output=True,timeout=45)
        require(p.returncode==0,"AWS read failed")
        return json.loads(p.stdout)

def main():
    require(len(sys.argv)==8,"Expected final audit, tag apply, drift, trail, bootstrap, workload and targeted retest folders")
    root=Path.home()/".local/share/project1-security"
    s=m.native.preflight(sys.argv[1:5],root)
    st=s["bootstrap"]["aws_s3_bucket"]["bucket"];al=s["values"]["aws_s3_bucket.access_logs"]["bucket"]
    a=s["account"];sink=b.sink_name(st)
    selected={"state":st,"logs":al,"account":a}
    boot=m.scope.checked_folder(Path(sys.argv[5]),root,"stage6-s3-bootstrap-remediation-")
    work=m.scope.checked_folder(Path(sys.argv[6]),root,"stage6-s3-workload-remediation-")
    scan=m.scope.checked_folder(Path(sys.argv[7]),root,"stage6-s3-targeted-retest-")
    for f in (boot,work,scan):m.native.complete_manifest(f)
    rep=json.loads((scan/"results.json").read_text())
    require(rep.get("expected_match") is True and rep.get("mode")=="archived_post_apply_replay"
            and rep.get("aws_reads")==0 and rep.get("aws_mutations") is False
            and rep.get("workload_manifest_sha256")==m.sha((work/"checksums.txt").read_bytes())
            and rep.get("bootstrap_manifest_sha256")==m.sha((boot/"checksums.txt").read_bytes())
            and t.result_guard({k:rep[k] for k in ("actual","negative_counts","source_files_matched")},selected),
            "Exact completed targeted replay required")
    j=json.loads((work/"results.json").read_text())
    require(all(j.get(k) is True for k in ("apply_succeeded","state_kms_verified","live_logging_verified","final_noop","unchanged_workload")),
            "Completed workload verification required")
    for folder,label,prefix in ((boot,"state-logging",PREFIXES[0]),(work,"alb-logging-after",PREFIXES[1])):
        cfg=r.archived(folder,label)["LoggingEnabled"]
        require(cfg["TargetBucket"]==sink and cfg["TargetPrefix"]==prefix and not cfg.get("TargetGrants"),"Delivery scope differs")
    require(m.native.policy_equal(r.archived(boot,"sink-policy")["Policy"],b.sink_policy(a,st,al,sink)),
            "Reviewed sink delivery permissions differ")
    print("Three single-attempt reads: identity and up to eight object metadata rows in each exact audit-log prefix.")
    print("No log contents, object download, writes, extra traffic or repeated polling. API reads may be metered.")
    require(input("Type READ-PROJECT1-LOG-DELIVERY to approve: ").strip()=="READ-PROJECT1-LOG-DELIVERY","Owner declined")
    read=Reader(a,sink);res=read_sample(read,a,sink)
    require(read.calls==3,"Read count differs")
    os.umask(0o077);out=Path(tempfile.mkdtemp(prefix="stage6-s3-delivery-review-",dir=root))
    result=dict(samples=res,all_prefixes_observed=all(v["status"]=="OBSERVED" for v in res.values()),
                retest_manifest_sha256=m.sha((scan/"checksums.txt").read_bytes()),aws_reads=read.calls,
                aws_mutations=False,log_contents_read=False,formal_acceptance=False,observed_at_utc=datetime.now(timezone.utc).isoformat())
    payload=(json.dumps(result,indent=2)+"\n").encode()
    (out/"results.json").write_bytes(payload);(out/"checksums.txt").write_text(hashlib.sha256(payload).hexdigest()+"  results.json\n")
    print("Private evidence directory:",out)
    for prefix,v in res.items():print(prefix,v["status"],"| nonempty objects sampled:",v["nonempty_sample_count"])
    print("Both exact destinations have sample object metadata." if result["all_prefixes_observed"] else "Delivery pending in one or more prefixes; no automatic retry.")
    print("Sampled metadata only; no per-event or content validation, no formal acceptance, no AWS mutations.")

if __name__=="__main__":
    try:main()
    except (ValueError,KeyError,TypeError,IndexError,OSError,EOFError,subprocess.SubprocessError) as e:
        print("STOP:",str(e) if type(e) is ValueError else type(e).__name__,"; no AWS mutations.",file=sys.stderr)
        sys.exit(1)
