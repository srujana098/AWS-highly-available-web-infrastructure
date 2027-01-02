"""Generate scanner-only HCL from the exact tracked Stage 7 JSON resources.

The actual Terraform source and archive hashes are never changed by projection.
A separate pinned Checkov scan exposes current findings and uncovered addresses.
No state, account credentials, provider initialization or AWS calls are used.
"""
import json
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "terraform"
FILES = {
    "project1-monitoring.tf.json": 9,
    "project1-deployment-events.tf.json": 6,
    "project1-cloudtrail-object-audit.tf.json": 16,
}
BLOCKS = {
    "validation", "lifecycle", "rule", "apply_server_side_encryption_by_default",
    "versioning_configuration", "filter", "expiration", "noncurrent_version_expiration",
    "abort_incomplete_multipart_upload", "advanced_event_selector", "field_selector", "queue",
}
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ADDRESS = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*")
CHECK = re.compile(r"CKV[0-9]*_[A-Z0-9_]+")
PATH = re.compile(r"(bootstrap|workload)/[A-Za-z0-9_.-]+\.tf")
VERSION = "3.4.16"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def hcl(value):
    if isinstance(value, str) and value.startswith("${") and value.endswith("}") and value.count("${") == 1:
        return value[2:-1]
    if isinstance(value, list):
        return "[" + ", ".join(hcl(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(json.dumps(k) + " = " + hcl(v) for k,v in value.items()) + "}"
    return json.dumps(value, ensure_ascii=True)


def body(values, depth, addrs):
    lines = []
    indent = "  " * depth
    require(isinstance(values, dict), "Non-object block")
    for k,v in values.items():
        require(NAME.fullmatch(k), "Invalid HCL key")
        if k in BLOCKS and isinstance(v, (dict, list)):
            for b in v if isinstance(v,list) else [v]:
                require(isinstance(b,dict), "Invalid nested block")
                lines.extend([indent+k+" {", *body(b,depth+1,addrs), indent+"}"])
        elif k == "type":
            require(v in ("string","number"), "Unsupported variable type")
            lines.append(indent+k+" = "+v)
        elif k == "depends_on":
            require(isinstance(v,list) and all(isinstance(z,str) and z in addrs for z in v),
                    "Unexpected dependency in projection")
            lines.append(indent+k+" = ["+", ".join(v)+"]")
        else:
            lines.append(indent+k+" = "+hcl(v))
    return lines


def render(config, addrs):
    require({"resource"} <= set(config) <= {"variable","locals","resource"}, "Unexpected JSON root")
    lines = []
    def block(header, values):
        lines.extend([header+" {",*body(values,1,addrs),"}",""])
    for k,v in config.get("variable",{}).items():
        require(NAME.fullmatch(k), "Invalid variable name")
        block("variable "+json.dumps(k),v)
    if "locals" in config:
        block("locals",config["locals"])
    for kind, rows in config["resource"].items():
        require(NAME.fullmatch(kind), "Invalid resource type")
        for name, values in rows.items():
            require(NAME.fullmatch(name), "Invalid resource name")
            block("resource "+json.dumps(kind)+" "+json.dumps(name), values)
    return "\n".join(lines).encode()


def inventory(root):
    work = root/"workload"
    require({p.name for p in work.glob("*.tf.json")} == set(FILES), "Stage 7 JSON file inventory changed; review required")
    configs = {}
    all_addrs = set()
    for filename,count in FILES.items():
        p = work/filename
        require(p.is_file() and not p.is_symlink(), "Unsafe JSON source")
        raw = p.read_bytes()
        config = json.loads(raw)
        addrs = {f"{k}.{n}" for k,rows in config["resource"].items() for n in rows}
        require(len(addrs) == count and all(ADDRESS.fullmatch(x) for x in addrs) and not (addrs & all_addrs),
                "Resource inventory differs")
        all_addrs |= addrs
        configs[filename] = (raw,config,addrs)
    return configs,all_addrs


def project(root, dest):
    require(dest.is_dir() and not any(dest.iterdir()), "Destination must be empty")
    configs,addrs = inventory(root)
    for directory in ("bootstrap","workload"):
        dst = dest/directory
        dst.mkdir()
        paths = sorted((root/directory).glob("*.tf"))
        require(paths and all(p.is_file() and not p.is_symlink() for p in paths), "Invalid HCL source inventory")
        for p in paths:
            (dst/p.name).write_bytes(p.read_bytes())
    for name,(raw,config,resource_addrs) in configs.items():
        # Only scanner-only copies have .tf rather than .tf.json extension.
        new = dest/"workload"/name.removesuffix(".json")
        require(not new.exists(), "Projection path collision")
        # The approved JSON CloudTrail log group uses the existing HCL log key.
        require((root/"workload/log-encryption.tf").read_text().count('resource "aws_kms_key" "logs" {')==1, "Exact external log key required")
        data = render(config,addrs|{"aws_kms_key.logs"})
        new.write_bytes(data)
        print("Projection:",name,"resources",len(resource_addrs), "source SHA256",hashlib.sha256(raw).hexdigest(),
              "projection SHA256",hashlib.sha256(data).hexdigest())
    print("Stage 7 JSON managed addresses:",len(addrs))


def report(data, rc, root):
    configs,addrs = inventory(root)
    projected = {f"workload/{name.removesuffix('.json')}":resource_addrs for name,(_,_,resource_addrs) in configs.items()}
    if isinstance(data,list):
        require(len(data)==1,"Unexpected multi-framework report")
        data=data[0]
    s,r=data["summary"],data["results"]
    require(data["check_type"]=="terraform" and str(s["checkov_version"])==VERSION and rc in (0,1)
            and s["failed"]==len(r["failed_checks"]) and s["passed"]==len(r["passed_checks"])>0
            and s["skipped"]==s["parsing_errors"]==0 and not r.get("skipped_checks") and not r.get("parsing_errors")
            and rc==int(bool(s["failed"])), "Scan report/coverage differs")
    seen=set(); findings=[]
    for group in ("passed_checks","failed_checks"):
        for row in r[group]:
            addr,check=row.get("resource"),row.get("check_id")
            path=row.get("file_path","").removeprefix("/scan/").lstrip("/")
            require(isinstance(addr,str) and isinstance(check,str) and CHECK.fullmatch(check), "Invalid scanner row")
            if path in projected:
                if addr in projected[path]:
                    seen.add(addr)
                if group=="failed_checks":
                    require(addr in projected[path] or addr.startswith("variable."), "Unexpected projected finding address")
                    findings.append((check,addr,path))
            elif group=="failed_checks":
                require(PATH.fullmatch(path) and len(addr)<200 and re.fullmatch(r'[A-Za-z0-9_.\[\]"-]+',addr),
                        "Unexpected base finding address/path")
                findings.append((check,addr,path))
    require(seen and len(findings)==len(set(findings))==s["failed"],"Missing projection coverage or duplicate finding")
    print("Projected Stage 7 managed resources checked:",len(seen),"of",len(addrs))
    for addr in sorted(addrs-seen):
        print("NO CHECK REPORTED:",addr)
    for check,addr,path in sorted(findings):
        print("REVIEW:",check,addr,path)
    print("Source projection scan:",s["passed"],"passed;",s["failed"],"findings; no skips/parser errors.")
    # New exact results require explicit disposition; don't claim a PASS because
    # an address is unexamined, or reuse the earlier disabled candidate allowlist.
    print("BLOCKED: current projected scan requires exact review before approval.")
    return 1


def main():
    try:
        if len(sys.argv)==3 and sys.argv[1]=="project":
            project(ROOT,Path(sys.argv[2]))
            return 0
        if len(sys.argv)==4 and sys.argv[1]=="report":
            return report(json.loads(Path(sys.argv[2]).read_text()),int(sys.argv[3]),ROOT)
        raise ValueError("Invalid scan operation")
    except (ValueError,KeyError,TypeError,OSError,AttributeError) as exc:
        print("Projection scan BLOCKED:",str(exc) if type(exc) is ValueError else type(exc).__name__,file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main())
