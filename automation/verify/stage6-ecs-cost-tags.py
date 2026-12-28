"""Bounded read-only current ECS tag verification; not historical cost attribution."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("baseline", Path(__file__).with_name("stage7-monitoring-read.py"))
baseline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(baseline)
require = baseline.require
REGION = baseline.REGION
PROJECT = "secure-container-infrastructure"


class ReadOnly:
    def __init__(self):
        self.calls = 0
        self.env = dict(os.environ, AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION,
                        AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_MAX_ATTEMPTS="1",
                        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")

    def __call__(self, service, operation, *args):
        require((service, operation) in {("sts", "get-caller-identity"),
                ("ecs", "describe-services"), ("ecs", "list-tasks"), ("ecs", "describe-tasks")}
                and self.calls < 4, "Unexpected API or call limit")
        self.calls += 1
        p = subprocess.run(["aws", service, operation, *args, "--region", REGION,
            "--output", "json", "--no-cli-pager", "--no-paginate", "--cli-connect-timeout", "10",
            "--cli-read-timeout", "20"], env=self.env, capture_output=True, timeout=45)
        require(p.returncode == 0, "Read-only AWS request failed")
        data = json.loads(p.stdout)
        require(isinstance(data, dict), "Unexpected AWS response")
        return data


def tag_status(resource):
    if "tags" not in resource:
        return "NOT_RETURNED"
    tags = resource["tags"]
    require(isinstance(tags, list) and all(isinstance(t, dict) and isinstance(t.get("key"), str)
            and isinstance(t.get("value"), str) for t in tags), "Invalid tag metadata")
    values = [t["value"] for t in tags if t["key"] == "Project"]
    require(len(values) <= 1, "Duplicate project tag")
    return ("MATCH" if values == [PROJECT] else "OTHER_VALUE" if values else "MISSING")


def review(read, account, cluster, service):
    require(read("sts", "get-caller-identity").get("Account") == account, "Wrong AWS account")
    response = read("ecs", "describe-services", "--cluster", cluster, "--services", service,
                    "--include", "TAGS")
    require(not response.get("failures") and len(response.get("services", [])) == 1, "Service lookup")
    s = response["services"][0]
    count = s.get("runningCount")
    require(s.get("serviceArn") == service and s.get("clusterArn") == cluster
            and s.get("status") == "ACTIVE" and s.get("launchType") == "FARGATE"
            and s.get("pendingCount") == 0 and s.get("desiredCount") == count
            and type(count) is int and count in (2, 3, 4)
            and len(s.get("deployments", [])) == 1, "Project service scope or state changed")
    propagation = s.get("propagateTags", "NOT_RETURNED")
    managed = s.get("enableECSManagedTags", "NOT_RETURNED")
    require(propagation in ("SERVICE", "TASK_DEFINITION", "NONE", "NOT_RETURNED")
            and (type(managed) is bool or managed == "NOT_RETURNED"), "Unexpected service tagging mode")
    listing = read("ecs", "list-tasks", "--cluster", cluster, "--service-name",
                   service.rsplit("/", 1)[-1], "--desired-status", "RUNNING")
    arns = listing["taskArns"]
    task_prefix = f"arn:aws:ecs:{REGION}:{account}:task/{cluster.rsplit('/', 1)[-1]}/"
    require(not listing.get("nextToken") and len(arns) == len(set(arns)) == count
            and all(isinstance(a, str) and re.fullmatch(re.escape(task_prefix) + r"[0-9a-f]{32}", a)
                    for a in arns), "Unexpected/paginated project tasks")
    response = read("ecs", "describe-tasks", "--cluster", cluster, "--tasks", *arns, "--include", "TAGS")
    tasks = response["tasks"]
    require(not response.get("failures") and len(tasks) == count
            and {t["taskArn"] for t in tasks} == set(arns), "Unexpected task response")
    counts = {k: 0 for k in ("MATCH", "MISSING", "OTHER_VALUE", "NOT_RETURNED")}
    for t in tasks:
        require(t.get("clusterArn") == cluster and t.get("group") == "service:" + service.rsplit("/", 1)[-1]
                and t.get("launchType") == "FARGATE" and t.get("lastStatus") == "RUNNING"
                and t.get("desiredStatus") == "RUNNING", "Project task scope or state changed")
        counts[tag_status(t)] += 1
    return {"service_project_tag": tag_status(s), "propagate_tags": propagation,
            "ecs_managed_tags": managed, "running_task_count": count,
            "task_project_tag_counts": counts, "actual_historical_cost_verified": False,
            "aws_mutations": False, "formal_acceptance": False}


def main():
    require(len(sys.argv) == 2, "Usage: stage6-ecs-cost-tags.py STAGE6_FINAL_AUDIT_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, result, n = baseline.archive.read_archive(Path(sys.argv[1]), root)
    account, cluster, service, *_ = baseline.scope(plan, result)
    print(f"Stage 6 archive checksums verified: {n}; exact project service scope: PASS", flush=True)
    print("Four single-attempt AWS reads: identity, exact service tags/settings, its running task list, its task tags.", flush=True)
    print("Only tag match counts and service modes retained; no other tag values or resource IDs saved.", flush=True)
    print("No Cost Explorer API, tagging, new tasks, restart, Terraform or AWS configuration changes. API usage may be metered.", flush=True)
    require(input("Type READ-PROJECT1-COST-TAGS to approve: ").strip() == "READ-PROJECT1-COST-TAGS",
            "Owner did not approve")
    read = ReadOnly()
    summary = review(read, account, cluster, service)
    summary["aws_reads"] = read.calls
    require(read.calls == 4, "Unexpected API count")
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="stage6-ecs-cost-tags-", dir=root))
    payload = (json.dumps(summary, indent=2) + "\n").encode()
    (folder / "results.json").write_bytes(payload)
    (folder / "checksums.txt").write_text(hashlib.sha256(payload).hexdigest() + "  results.json\n")
    print("Private evidence directory:", folder)
    print("Service Project tag:", summary["service_project_tag"])
    print("Tag propagation:", summary["propagate_tags"], "| ECS managed tags:", summary["ecs_managed_tags"])
    print("Running project tasks:", summary["running_task_count"])
    print("Task Project tag counts:", summary["task_project_tag_counts"])
    print("CURRENT TAG METADATA VERIFIED. Historical ECS cost attribution remains pending.")
    print("AWS reads:", read.calls, "| AWS changes: none")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, EOFError):
        print("BLOCKED: archive, approval, API, exact project scope or tag metadata. No AWS configuration changes.",
              file=sys.stderr)
        sys.exit(1)
