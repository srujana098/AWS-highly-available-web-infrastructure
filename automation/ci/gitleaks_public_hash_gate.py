"""Verify the exact three public-hash history fingerprints; no wildcard ignores.

The pre-existing fingerprint was accepted previously. The two newly verified
hits are source object IDs, not credentials. All other history remains scanned.
"""
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
HISTORY = (
    ("9e993c188af3a58e30d1bf99202137d88e3100a4",
     "automation/verify/stage6-prowler-adapter.py",16),
    ("e922369d88c19019c57b9f8bacac6092a92e2da3",
     "automation/verify/stage6-s3-state-key-plan.py",23),
    ("ec3d2a831fb87427e1ab0f67e6795fedfb08f7ec",
     "automation/verify/stage6-prowler-ecs-projection.py",30),
)
# Actual Git object ID independently checked at prowler-cloud/prowler tag
# 5.55.0, ecs_task_definitions_containers_readonly_access.py; public source.
UPSTREAM_BLOB = "85f11817a9bdd70261c0caf1081052328c66a447"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def check_ignore(raw):
    expected="".join(f"{commit}:{path}:generic-api-key:{line}\n" for commit,path,line in HISTORY)
    require(raw==expected.encode(),"Exact public history fingerprints differ")

def check_history(git):
    lines=[]
    for commit,path,line in HISTORY:
        content=git("show",f"{commit}:{path}").splitlines()
        require(len(content)>=line,"Historical line missing")
        lines.append(content[line-1])
    require(re.fullmatch(rb'    "prowler/providers/aws/services/ecr/ecr_repositories_not_publicly_accessible/ecr_repositories_not_publicly_accessible\.py": "[0-9a-f]{64}",',lines[0]),
            "Previously reviewed public source checksum line differs")
    match=re.fullmatch(rb'    "project1-state-key\.tf":"([0-9a-f]{40})",',lines[1])
    require(match and match[1]==git("rev-parse",HISTORY[1][0]+":automation/terraform/bootstrap/project1-state-key.tf").strip(),
            "Public project source object ID differs")
    match=re.fullmatch(rb'    "ecs_task_definitions_containers_readonly_access": "([0-9a-f]{40})",',lines[2])
    require(match and match[1].decode()==UPSTREAM_BLOB,"Public pinned upstream object ID differs")

def main():
    try:
        path=ROOT/".gitleaksignore"
        require(path.is_file() and not path.is_symlink(),"Invalid history ignore file")
        check_ignore(path.read_bytes())
        def git(*args):
            result=subprocess.run(["git",*args],cwd=ROOT,capture_output=True,timeout=30)
            require(result.returncode==0,"Historical Git lookup failed")
            return result.stdout
        check_history(git)
        print("Exact three public-source history fingerprints verified; all other findings remain blocking.")
        return 0
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print("Gitleaks public hash guard BLOCKED:",str(exc) if type(exc) is ValueError else type(exc).__name__,file=sys.stderr)
        return 1
if __name__=="__main__":
    sys.exit(main())
