"""Run eight original pinned Prowler ECS checks on exact scoped current API metadata.
Not a full Prowler CLI scan. Host CLI reads four exact resources/identity; Docker
receives only relevant projected fields through stdin, offline, no credentials.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("native", Path(__file__).with_name("stage6-native-security-audit.py"))
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
require = native.require
PIN = "prowlercloud/prowler@sha256:04538c3d4e52f7ec31317ed4f6e3869ab497a0ab8145ec76c480b25a0ab4f86f"
VERSION = "5.55.0"
CHECKS = {
    "ecs_cluster_container_insights_enabled": "c113e72a60f2c03e2993390620cbc3b6e107ab4e",
    "ecs_service_no_assign_public_ip": "34f991570210cdeee25384d9117504e3eb3afc96",
    "ecs_service_fargate_latest_platform_version": "2880fa93721060ab87f58b9063a81738cb7b570a",
    "ecs_task_definitions_logging_enabled": "4de607912a45c70ce9d2b0a4917820ef443017c2",
    "ecs_task_definitions_host_networking_mode_users": "8376afef6df4fbfa257b838a405dd88158045af6",
    "ecs_task_definitions_no_privileged_containers": "f0a18227eaed761659582955d357db01ae22ff14",
    "ecs_task_definitions_containers_readonly_access": "85f11817a9bdd70261c0caf1081052328c66a447",
    "ecs_task_definitions_host_namespace_not_shared": "5cfdd526fef43ef34aff9d652f378019028382f5",
}
# Git blob SHA-1 for upstream tag 5.55.0, not a signature or authenticity claim.
SERVICE_SHA = "f76d9074b1deb1cd5c37db52979a224185d32f89"
MODELS_SHA = "4e7f1d8945c3172cc9b4e5701077a247881269ab"


def project_scope(s):
    a = s["account"]
    base = f"arn:aws:ecs:us-east-1:{a}:"
    cluster, service = s["cluster"], s["service"]
    td = s["values"][native.gate.ADDRESS]["task_definition"]
    require(re.fullmatch(r"[0-9]{12}", a) and cluster == base + "cluster/project1-container-cluster"
            and service == base + "service/project1-container-cluster/project1-secure-apache"
            and re.fullmatch(re.escape(base) + r"task-definition/project1-secure-apache:[1-9][0-9]*", td),
            "Exact reviewed ECS identity differs")
    return a, cluster, service, td


def only(response, key, arn_field, arn):
    require(not response.get("failures"), "Exact ECS response includes failures")
    return native.exact_rows(response, key, arn_field, [arn])[arn]


def project(cluster, service, task, scope):
    account, cluster_arn, service_arn, td_arn = scope
    require(cluster["clusterArn"] == cluster_arn and cluster["status"] == "ACTIVE"
            and service["serviceArn"] == service_arn and service["clusterArn"] == cluster_arn
            and service["taskDefinition"] == td_arn and service["status"] == "ACTIVE"
            and task["taskDefinitionArn"] == td_arn and task["status"] == "ACTIVE"
            and task["family"] == "project1-secure-apache"
            and str(task["revision"]) == td_arn.rsplit(":", 1)[-1]
            and service["launchType"] == "FARGATE" and "FARGATE" in task["requiresCompatibilities"],
            "Current exact ECS scope differs")
    settings = [x for x in cluster["settings"] if x.get("name") == "containerInsights"]
    require(len(settings) == 1 and settings[0]["value"] in ("disabled", "enabled", "enhanced"),
            "Container Insights setting missing or unknown")
    public = service["networkConfiguration"]["awsvpcConfiguration"]["assignPublicIp"]
    require(public in ("ENABLED", "DISABLED"), "Public IP setting missing or unknown")
    platform, family = service.get("platformVersion"), service.get("platformFamily")
    require(isinstance(platform, str) and re.fullmatch(r"(?:LATEST|[0-9]+\.[0-9]+\.[0-9]+)", platform)
            and family in ("Linux", "Windows"), "Fargate platform metadata missing or unknown")
    require(task["networkMode"] in ("awsvpc", "bridge", "host", "none")
            and task.get("pidMode", "") in ("", "host", "task"), "Task namespace metadata differs")
    require(len(task["containerDefinitions"]) == 1 and task["containerDefinitions"][0]["name"] == "apache",
            "Reviewed single-container scope differs")
    containers = []
    for c in task["containerDefinitions"]:
        # These are exactly the relevant defaults used by the original pinned ECS model loader.
        # Deliberately do not transfer plaintext environment, secrets, image, log options or tags.
        vals = {"name": c["name"], "privileged": c.get("privileged", False),
                "readonly_rootfilesystem": c.get("readonlyRootFilesystem", False),
                "user": c.get("user", ""), "log_driver": c.get("logConfiguration", {}).get("logDriver", ""),
                "log_option": "", "environment": []}
        require(type(vals["privileged"]) is bool and type(vals["readonly_rootfilesystem"]) is bool
                and isinstance(vals["user"], str) and isinstance(vals["log_driver"], str),
                "Container field type differs")
        containers.append(vals)
    return {
        "cluster": {"name": "project1-container-cluster", "arn": cluster_arn, "region": "us-east-1",
                    "settings": [{"name": "containerInsights", "value": settings[0]["value"]}]},
        "service": {"name": "project1-secure-apache", "id": "project1-container-cluster/project1-secure-apache",
                    "arn": service_arn, "region": "us-east-1", "launch_type": "FARGATE",
                    "platform_version": platform, "platform_family": family, "assign_public_ip": public == "ENABLED"},
        "task": {"name": task["family"], "arn": td_arn, "region": "us-east-1",
                 "revision": str(task["revision"]), "network_mode": task["networkMode"],
                 "pid_mode": task.get("pidMode", ""), "container_definitions": containers},
    }


def read_projection(read, scope):
    account, cluster, service, td = scope
    require(read("sts", "get-caller-identity").get("Account") == account, "AWS account mismatch")
    c = only(read("ecs", "describe-clusters", "--clusters", cluster, "--include", "SETTINGS"),
             "clusters", "clusterArn", cluster)
    s = only(read("ecs", "describe-services", "--cluster", cluster, "--services", service),
             "services", "serviceArn", service)
    require(s.get("taskDefinition") == td, "Service now points to an unreviewed revision; stop")
    t = read("ecs", "describe-task-definition", "--task-definition", td)["taskDefinition"]
    return project(c, s, t, scope)


RUNNER = r"""
import copy, hashlib, importlib, importlib.util, json, sys, types
from pathlib import Path

payload = json.load(sys.stdin)
checks = payload["checks"]
prefix = "prowler.providers.aws.services.ecs."
def check_source(module, expected):
    spec = importlib.util.find_spec(module)
    assert spec is not None and spec.origin
    raw = Path(spec.origin).read_bytes()
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == expected, "Pinned source differs"
check_source(prefix + "ecs_service", payload["service_sha"])
check_source("prowler.lib.check.models", payload["models_sha"])
for check, sha in checks.items():
    check_source(prefix + check + "." + check, sha)
# Load original resource models, but never instantiate the discovery service.
from prowler.providers.aws.services.ecs.ecs_service import Cluster, Service, TaskDefinition
client = types.SimpleNamespace(audit_config={})
shim = types.ModuleType(prefix + "ecs_client")
shim.ecs_client = client
assert shim.__name__ not in sys.modules
sys.modules[shim.__name__] = shim
def load(project):
    cl, se, td = Cluster(**project["cluster"]), Service(**project["service"]), TaskDefinition(**project["task"])
    client.clusters = {cl.arn: cl}
    client.services = {se.arn: se}
    client.task_definitions = {td.arn: td}
def execute(check, project):
    load(project)
    impl = importlib.import_module(prefix + check + "." + check)
    result = getattr(impl, check)().execute()
    assert len(result) == 1
    r = result[0]
    resource = project["cluster" if check.startswith("ecs_cluster_") else "service" if check.startswith("ecs_service_") else "task"]
    assert r.check_metadata.CheckID == check and r.resource_arn == resource["arn"] and r.region == "us-east-1"
    assert not r.muted and r.status in ("PASS", "FAIL")
    return r.status
# Synthetic failure controls are separate from the actual project. They use a dummy account.
def control(check):
    p = copy.deepcopy(payload["project"])
    for key in p:
        arn = p[key]["arn"]
        parts = arn.split(":")
        parts[4] = "000000000000"
        p[key]["arn"] = ":".join(parts)
    c = p["task"]["container_definitions"][0]
    if check == "ecs_cluster_container_insights_enabled": p["cluster"]["settings"][0]["value"] = "disabled"
    elif check == "ecs_service_no_assign_public_ip": p["service"]["assign_public_ip"] = True
    elif check == "ecs_service_fargate_latest_platform_version": p["service"].update(platform_family="Linux", platform_version="0.0.0")
    elif check == "ecs_task_definitions_logging_enabled": c["log_driver"] = ""
    elif check == "ecs_task_definitions_host_networking_mode_users":
        p["task"]["network_mode"] = "host"
        c.update(user="root", privileged=False)
    elif check == "ecs_task_definitions_no_privileged_containers": c["privileged"] = True
    elif check == "ecs_task_definitions_containers_readonly_access": c["readonly_rootfilesystem"] = False
    elif check == "ecs_task_definitions_host_namespace_not_shared": p["task"]["pid_mode"] = "host"
    else: raise AssertionError("Unknown check")
    return execute(check, p)
negative = {k: control(k) for k in checks}
assert set(negative.values()) == {"FAIL"}, "Negative controls not detected"
actual = {k: execute(k, payload["project"]) for k in checks}
print(json.dumps({"actual": actual, "synthetic_negative": negative, "source_files_matched": len(checks)+2}))
"""


def run_docker(docker, projected):
    payload = {"project": projected, "checks": CHECKS, "service_sha": SERVICE_SHA, "models_sha": MODELS_SHA}
    name = "project1-prowler-ecs-" + secrets.token_hex(8)
    # No mounts, AWS variables or network. Source runner is public code; private projection is stdin only.
    cmd = [docker, "run", "--rm", "-i", "--pull=never", "--network=none",
           "--cap-drop=ALL", "--security-opt=no-new-privileges", "--name", name,
           "--entrypoint", "/home/prowler/.venv/bin/python", PIN, "-E", "-c", RUNNER]
    try:
        p = subprocess.run(cmd, input=json.dumps(payload).encode(), capture_output=True, timeout=180)
        require(p.returncode == 0, "Pinned offline Prowler execution failed")
        # Library logging may emit additional lines. Only accept one exact result object as final line.
        result = json.loads(p.stdout.decode().strip().splitlines()[-1])
        require(set(result) == {"actual", "synthetic_negative", "source_files_matched"}
                and set(result["actual"]) == set(CHECKS)
                and set(result["actual"].values()) <= {"PASS", "FAIL"}
                and result["synthetic_negative"] == dict.fromkeys(CHECKS, "FAIL")
                and result["source_files_matched"] == len(CHECKS)+2, "Prowler result inventory differs")
        return result
    finally:
        subprocess.run([docker, "rm", "-f", name], capture_output=True, timeout=30)


def main():
    require(len(sys.argv) == 5, "Usage: STAGE6_FINAL_AUDIT_DIR TAG_APPLY_DIR DRIFT_DIR TRAIL_DISCOVERY_DIR")
    root = Path.home() / ".local/share/project1-security"
    s = native.preflight(sys.argv[1:], root)
    scope = project_scope(s)
    docker = shutil.which("docker")
    require(docker is not None, "Local Docker unavailable")
    pinned = subprocess.run([docker, "image", "inspect", PIN, "--format", "{{json .RepoDigests}}"],
                            capture_output=True, timeout=30)
    require(pinned.returncode == 0 and any(x in (PIN, "docker.io/" + PIN) for x in json.loads(pinned.stdout)), "Exact cached Prowler image unavailable")
    print("Four single-attempt AWS reads: identity and exact project cluster, service and task definition.")
    print("No unfiltered discovery, credential transfer, new IAM role, Project 2 lookup or AWS mutations.")
    print("Eight pinned Prowler checks execute on projected live fields in network-disabled Docker. API reads may be metered.")
    require(input("Type READ-PROJECT1-PROWLER-ECS to approve: ").strip() == "READ-PROJECT1-PROWLER-ECS", "Owner consent not provided")
    read = native.Reader()
    projected = read_projection(read, scope)
    require(read.calls == 4, "Read count differs")
    result = run_docker(docker, projected)
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage6-prowler-ecs-projection-", dir=root))
    evidence = {"mode": "native_check_logic_on_projected_live_api_metadata", "version": VERSION, "image": PIN,
                "source_files_matched": result["source_files_matched"], "actual": result["actual"],
                "synthetic_negative": result["synthetic_negative"], "api_reads": read.calls,
                "aws_mutations": False, "full_cli_scan": False, "formal_acceptance": False}
    for name, obj in (("project-fields.json", projected), ("results.json", evidence)):
        (out / name).write_text(json.dumps(obj, indent=2) + "\n")
    (out / "checksums.txt").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest()+"  "+p.name+"\n"
                                                for p in sorted(out.iterdir())))
    print("Private evidence directory:", out)
    for k, value in result["actual"].items():
        print(k + ":", value)
    print("Source hashes:", result["source_files_matched"], "; synthetic failure controls: 8/8 detected")
    print("Prowler ECS native logic evaluated:", len(result["actual"]), "; AWS reads: 4; AWS changes: none.")
    print("Not full Prowler discovery, all revisions, secret scan, runtime security or formal acceptance.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, IndexError, subprocess.SubprocessError) as exc:
        print("BLOCKED:", str(exc) if type(exc) is ValueError else type(exc).__name__,
              "; keep evidence private. No planned AWS mutations.", file=sys.stderr)
        sys.exit(1)
