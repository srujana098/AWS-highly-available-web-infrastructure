"""Project-scoped native AWS control review; no Prowler-equivalence or acceptance claim."""
from collections import Counter
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("tag_apply", Path(__file__).with_name("stage6-ecs-cost-tag-apply.py"))
apply = importlib.util.module_from_spec(spec)
spec.loader.exec_module(apply)
gate = apply.gate
require = gate.require
REGION = gate.REGION
MAX_CALLS = 53
AREAS = ("ECS", "IAM", "VPC", "S3", "WAF", "ELB", "CloudWatch", "CloudTrail", "KMS", "ECR")
ALLOWED = {
    "sts": {"get-caller-identity"},
    "ecs": {"describe-services", "describe-clusters", "describe-task-definition", "list-tasks", "describe-tasks"},
    "iam": {"get-role", "list-attached-role-policies", "list-role-policies", "get-role-policy", "get-open-id-connect-provider"},
    "ec2": {"describe-security-groups", "describe-security-group-rules", "describe-subnets", "describe-route-tables",
            "describe-vpc-endpoints", "describe-flow-logs"},
    "s3api": {"get-public-access-block", "get-bucket-policy-status", "get-bucket-policy",
              "get-bucket-encryption", "get-bucket-versioning", "get-bucket-ownership-controls"},
    "wafv2": {"get-web-acl-for-resource", "get-logging-configuration"},
    "elbv2": {"describe-load-balancers", "describe-listeners", "describe-load-balancer-attributes", "describe-target-health"},
    "logs": {"describe-log-groups"},
    "kms": {"describe-key", "get-key-rotation-status", "get-key-policy"},
    "ecr": {"describe-repositories", "get-lifecycle-policy", "get-repository-policy", "describe-images"},
}


class ReadError(ValueError):
    pass


class Reader:
    def __init__(self):
        self.calls = 0
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_ENDPOINT_URL")}
        self.env.update(AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off",
                        AWS_MAX_ATTEMPTS="1", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")

    def __call__(self, service, op, *args):
        require(op in ALLOWED.get(service, ()) and self.calls < MAX_CALLS, "Read allowlist or request limit")
        self.calls += 1
        p = subprocess.run(["aws", service, op, *args, "--region", REGION, "--output", "json",
                            "--no-cli-pager", "--no-paginate", "--cli-connect-timeout", "10",
                            "--cli-read-timeout", "20"], env=self.env, capture_output=True, timeout=45)
        if (service, op) == ("ecr", "get-repository-policy") and p.returncode != 0 and re.search(
                rb"\(RepositoryPolicyNotFoundException\) when calling the GetRepositoryPolicy operation", p.stderr):
            return None
        if p.returncode != 0:
            raise ReadError("AWS read failed: " + service + " " + op)
        try:
            obj = json.loads(p.stdout)
        except (ValueError, UnicodeError):
            raise ReadError("Invalid JSON: " + service + " " + op) from None
        if not isinstance(obj, dict) or any(obj.get(k) for k in
                ("NextToken", "nextToken", "Marker", "NextMarker", "IsTruncated", "nextMarker")):
            raise ReadError("Incomplete or unexpected response: " + service + " " + op)
        return obj


def complete_manifest(folder):
    files = list(folder.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in files), "Invalid evidence file")
    entries = {}
    for line in (folder / "checksums.txt").read_text().splitlines():
        sha, sep, name = line.partition("  ")
        require(sep and re.fullmatch(r"[0-9a-f]{64}", sha) and re.fullmatch(r"[A-Za-z0-9_.-]+", name)
                and name not in {".", "..", "checksums.txt"} and name not in entries, "Invalid checksum entry")
        require((folder / name).is_file() and apply.digest(folder / name) == sha, "Checksum mismatch")
        entries[name] = sha
    require(set(entries) == {p.name for p in files} - {"checksums.txt"}, "Incomplete checksum inventory")
    return entries


def archived_api(folder, operation):
    files = list(folder.glob("*-aws-" + operation + ".stdout"))
    require(len(files) == 1, "Missing exact archived API response")
    return json.loads(files[0].read_text())


def plan_values(plan):
    require(not plan.get("errored", False) and plan.get("complete", True)
            and not plan.get("deferred_changes") and not plan.get("resource_drift"), "Unexpected archived drift")
    rows = gate.managed(plan)
    require(all(c["actions"] == ["no-op"] and c["before"] == c["after"] for c in rows.values()),
            "Expected reviewed no-op resource values")
    return {a: c["after"] for a, c in rows.items()}


def preflight(args, private):
    archive = Path(args[0])
    plan, summary, count = gate.tags.baseline.archive.read_archive(archive, private)
    account, cluster, service, lb, tg, groups, app = gate.tags.baseline.scope(plan, summary)
    original = plan_values(plan)
    folder = gate.scope.checked_folder(Path(args[1]), private, "stage6-ecs-cost-tag-apply-")
    hashes = complete_manifest(folder)
    require({"results.json", "final-show.stdout"} <= set(hashes), "Missing applied evidence")
    journal = json.loads((folder / "results.json").read_text())
    require(all(journal.get(k) is True for k in ("apply_attempted", "apply_succeeded", "live_verified", "final_noop"))
            and journal.get("tag_attempts") == journal.get("tag_successes") == 2, "Tag remediation not verified")
    after_plan = json.loads((folder / "final-show.stdout").read_text())
    after = plan_values(after_plan)
    require(after_plan["variables"] == plan["variables"] and set(after) == set(original), "Remediation scope differs")
    for a, val in original.items():
        require(all(after[a].get(k) == val[k] for k in ("id", "arn") if k in val), "Resource identity differs")
    require(after[gate.ADDRESS].get("propagate_tags") == "SERVICE"
            and after[gate.ADDRESS]["task_definition"] == original[gate.ADDRESS]["task_definition"],
            "Applied service settings differ")
    drift = gate.scope.checked_folder(Path(args[2]), private, "final-drift-")
    state = gate.scope.digest_entry(drift, "bootstrap-before.tfstate", "state-checksums.txt")
    bucket, _ = gate.scope.state_identity(state)
    bootstrap = {r["type"]: r["instances"][0]["attributes"] for r in state["resources"] if r["mode"] == "managed"}
    trail = gate.scope.checked_folder(Path(args[3]), private, "stage7-cloudtrail-discovery-")
    gate.scope.discovery_evidence(gate.scope.digest_entry(trail, "results.json", "checksums.txt"))
    require(bucket != original["aws_s3_bucket.access_logs"]["bucket"], "Expected two different buckets")
    roles = ("execution", "flow", "github_release")
    require({a for a in original if a.startswith("aws_iam_role.")} == {"aws_iam_role." + x for x in roles},
            "Unexpected reviewed roles")
    require(all(original["aws_iam_role." + x]["arn"] ==
                "arn:aws:iam::" + account + ":role/" + original["aws_iam_role." + x]["name"] for x in roles),
            "Role scope differs")
    require(original["aws_iam_openid_connect_provider.github"]["arn"] ==
            "arn:aws:iam::" + account + ":oidc-provider/token.actions.githubusercontent.com",
            "OIDC scope differs")
    approved = apply.approved_digest(archive, original[gate.ADDRESS]["task_definition"])
    acl = archived_api(archive, "get-web-acl-for-resource")["WebACL"]
    waf_logs = archived_api(archive, "get-logging-configuration")["LoggingConfiguration"]
    require(acl["ARN"] == original["aws_wafv2_web_acl.app"]["arn"]
            and waf_logs["ResourceArn"] == acl["ARN"], "WAF archive identity differs")
    return dict(account=account, cluster=cluster, service=service, lb=lb, tg=tg, groups=groups,
                app=app, values=original, approved=approved, bootstrap=bootstrap, trail=trail.name,
                acl=acl, waf_logs=waf_logs, archive_count=count, applied_count=len(hashes))


def canonical(obj):
    # IAM, endpoint and lifecycle policy arrays here are sets of statements/actions/values.
    if isinstance(obj, str):
        return obj
    if isinstance(obj, list):
        return sorted((canonical(x) for x in obj), key=lambda x: json.dumps(x, sort_keys=True))
    if isinstance(obj, dict):
        return {k: canonical(v) for k, v in obj.items()}
    return obj


def policy_equal(actual, expected):
    def unpack(p):
        return json.loads(p) if isinstance(p, str) else p
    return canonical(unpack(actual)) == canonical(unpack(expected))


def exact_rows(data, key, identity, expected):
    rows = data[key]
    require(isinstance(rows, list) and len(rows) == len(expected)
            and {r[identity] for r in rows} == set(expected), "Unexpected scoped resource response")
    return {r[identity]: r for r in rows}


ECS_COMBINED_CONTROL = "Circuit breaker, rollback, ECS Exec disabled, tag propagation"
ECS_CONTROL_LABELS = ("Deployment circuit breaker enabled", "Deployment rollback enabled",
                      "ECS Exec disabled", "Service tag propagation SERVICE")


def ecs_control_states(service):
    """Return safe field-level observations and statuses, never private API values."""
    config = service.get("deploymentConfiguration")
    breaker = config.get("deploymentCircuitBreaker") if isinstance(config, dict) else None
    breaker = breaker if isinstance(breaker, dict) else {}
    def boolean(value, expected):
        if type(value) is not bool:
            return {"observed": "NOT_RETURNED" if value is None else "UNEXPECTED_TYPE", "status": "BLOCKED"}
        return {"observed": str(value).upper(), "status": "PASS" if value is expected else "FAIL"}
    propagation = service.get("propagateTags")
    if propagation in ("NONE", "TASK_DEFINITION", "SERVICE"):
        tags = {"observed": propagation, "status": "PASS" if propagation == "SERVICE" else "FAIL"}
    else:
        tags = {"observed": "NOT_RETURNED" if propagation is None else "UNEXPECTED_VALUE", "status": "BLOCKED"}
    return dict(zip(ECS_CONTROL_LABELS, (boolean(breaker.get("enable"), True),
        boolean(breaker.get("rollback"), True), boolean(service.get("enableExecuteCommand"), False), tags)))


class Audit:
    def __init__(self, read, s):
        self.read, self.s, self.v = read, s, s["values"]
        self.rows = []
        self.area = ""

    def record(self, label, status):
        require(status in {"PASS", "FAIL", "REVIEW", "PENDING", "BLOCKED"}, "Invalid result")
        self.rows.append({"area": self.area, "control": label, "status": status})
        print(f"  {status}: {label}", flush=True)

    def check(self, label, condition):
        self.record(label, "PASS" if condition else "FAIL")

    def group(self, name, func):
        self.area = name
        print("\n" + name, flush=True)
        try:
            func()
        except ReadError as error:
            self.record(str(error) + "; remaining area controls not tested", "BLOCKED")
        except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
            # Do not print other exception text, private IDs, API responses or policy documents.
            self.record("Remaining controls blocked by scope, permission, or response verification", "BLOCKED")

    def ecs(self):
        s, v = self.s, self.v
        cluster = self.read("ecs", "describe-clusters", "--clusters", s["cluster"], "--include", "SETTINGS")
        require(not cluster.get("failures"), "Cluster response failure")
        c = exact_rows(cluster, "clusters", "clusterArn", [s["cluster"]])[s["cluster"]]
        self.check("Active cluster and Container Insights", c["status"] == "ACTIVE" and
                   any(x["name"] == "containerInsights" and x["value"] in {"enabled", "enhanced"} for x in c["settings"]))
        response = self.read("ecs", "describe-services", "--cluster", s["cluster"], "--services", s["service"], "--include", "TAGS")
        require(not response.get("failures"), "Service failure")
        e = exact_rows(response, "services", "serviceArn", [s["service"]])[s["service"]]
        expected = v[gate.ADDRESS]
        require(e["clusterArn"] == s["cluster"], "Wrong cluster")
        self.check("Fargate service healthy within reviewed scaling bounds", e["status"] == "ACTIVE" and
                   e["launchType"] == "FARGATE" and 2 <= e["runningCount"] == e["desiredCount"] <= 4
                   and e["pendingCount"] == 0)
        n, cfg = e["networkConfiguration"]["awsvpcConfiguration"], expected["network_configuration"][0]
        self.check("Private task connectivity, no public IP assignment", n["assignPublicIp"] == "DISABLED"
                   and set(n["subnets"]) == set(cfg["subnets"]) and set(n["securityGroups"]) == set(cfg["security_groups"]))
        for label, state in ecs_control_states(e).items():
            self.record(label, state["status"])
        definition = expected["task_definition"]
        require(e["taskDefinition"] == definition, "Task definition differs; new release review needed")
        d = self.read("ecs", "describe-task-definition", "--task-definition", definition)["taskDefinition"]
        require(d["taskDefinitionArn"] == definition and len(d["containerDefinitions"]) == 1, "Task definition scope differs")
        a = d["containerDefinitions"][0]
        self.check("Approved image digest and execution role, no task role", a["name"] == "apache"
                   and a["image"] == v["aws_ecr_repository.app"]["repository_url"] + "@" + s["approved"]
                   and d["executionRoleArn"] == v["aws_iam_role.execution"]["arn"] and not d.get("taskRoleArn")
                   and "FARGATE" in d["requiresCompatibilities"] and d["networkMode"] == "awsvpc")
        self.check("Non-root, read-only root FS, no privilege, drop all capabilities",
                   bool(re.fullmatch(r"[1-9][0-9]*(?::[1-9][0-9]*)?", a.get("user", "")))
                   and a.get("readonlyRootFilesystem") is True and not a.get("privileged", False)
                   and set(a["linuxParameters"]["capabilities"]["drop"]) == {"ALL"}
                   and not a["linuxParameters"]["capabilities"].get("add"))
        self.check("No plaintext environment entries or environment files", not a.get("environment")
                   and not a.get("environmentFiles"))
        self.check("Exact CloudWatch destination", a["logConfiguration"]["logDriver"] == "awslogs"
                   and a["logConfiguration"]["options"]["awslogs-group"] == s["app"]
                   and a["logConfiguration"]["options"]["awslogs-region"] == REGION)
        listing = self.read("ecs", "list-tasks", "--cluster", s["cluster"], "--service-name",
                            s["service"].rsplit("/", 1)[-1], "--desired-status", "RUNNING")["taskArns"]
        prefix = f"arn:aws:ecs:{REGION}:{s['account']}:task/{s['cluster'].rsplit('/', 1)[-1]}/"
        require(2 <= len(listing) <= 4 and len(set(listing)) == len(listing)
                and all(re.fullmatch(re.escape(prefix) + r"[0-9a-f]{32}", x) for x in listing), "Task scope differs")
        response = self.read("ecs", "describe-tasks", "--cluster", s["cluster"], "--tasks", *listing, "--include", "TAGS")
        require(not response.get("failures"), "Running task response failure")
        tasks = exact_rows(response, "tasks", "taskArn", listing).values()
        self.check("Running tasks use reviewed definition and approved digest", all(
            t["clusterArn"] == s["cluster"] and t["group"] == "service:" + s["service"].rsplit("/", 1)[-1]
            and t["taskDefinitionArn"] == definition and t["lastStatus"] == t["desiredStatus"] == "RUNNING"
            and t["launchType"] == "FARGATE"
            and len(t["containers"]) == 1 and t["containers"][0]["name"] == "apache"
            and t["containers"][0]["lastStatus"] == "RUNNING"
            and t["containers"][0]["imageDigest"] == s["approved"] for t in tasks))
        tag_states = [gate.tags.tag_status(t) for t in tasks]
        if "NOT_RETURNED" in tag_states:
            self.record("Current task tag metadata unavailable", "BLOCKED")
        else:
            self.check("All current tasks carry Project tag", all(t == "MATCH" for t in tag_states))
        self.record("Historical cost attribution and naturally replaced task proof separate", "PENDING")

    def iam(self):
        for key in ("execution", "flow", "github_release"):
            r, p = self.v["aws_iam_role." + key], self.v["aws_iam_role_policy." + key]
            name = r["name"]
            live = self.read("iam", "get-role", "--role-name", name)["Role"]
            require(live["Arn"] == r["arn"], "Role identity mismatch")
            self.check(key + " exact reviewed trust", policy_equal(live["AssumeRolePolicyDocument"], r["assume_role_policy"]))
            attached = self.read("iam", "list-attached-role-policies", "--role-name", name)["AttachedPolicies"]
            inline = self.read("iam", "list-role-policies", "--role-name", name)["PolicyNames"]
            self.check(key + " only reviewed inline policy, no managed attachments", not attached and inline == [p["name"]])
            response = self.read("iam", "get-role-policy", "--role-name", name, "--policy-name", p["name"])
            require(response["RoleName"] == name and response["PolicyName"] == p["name"], "Inline identity mismatch")
            self.check(key + " exact reviewed permission document", policy_equal(response["PolicyDocument"], p["policy"]))
        provider = self.v["aws_iam_openid_connect_provider.github"]
        live = self.read("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", provider["arn"])
        self.check("GitHub OIDC issuer and exact STS audience", live["Url"] in {"token.actions.githubusercontent.com", "https://token.actions.githubusercontent.com"}
                   and set(live["ClientIDList"]) == {"sts.amazonaws.com"})
        self.record("Effective permissions, SCPs and account users/MFA outside this review", "REVIEW")

    def vpc(self):
        v = self.v
        vpc = v["aws_vpc.app"]["id"]
        groups = {x["id"] for a, x in v.items() if a.startswith(("aws_security_group.", "aws_default_security_group."))}
        require(len(groups) == 4, "Security group inventory differs")
        g = exact_rows(self.read("ec2", "describe-security-groups", "--group-ids", *sorted(groups)),
                       "SecurityGroups", "GroupId", groups)
        require(all(x["VpcId"] == vpc and x["OwnerId"] == self.s["account"] for x in g.values()), "Group scope mismatch")
        rules = self.read("ec2", "describe-security-group-rules", "--filters", "Name=group-id,Values=" + ",".join(sorted(groups)))["SecurityGroupRules"]
        require(all(x["GroupId"] in groups for x in rules), "Unrelated rule response")
        def live_rule(x):
            return (x["GroupId"], x["IsEgress"], x["IpProtocol"], x.get("FromPort"), x.get("ToPort"),
                    x.get("CidrIpv4"), x.get("CidrIpv6"), x.get("PrefixListId"), (x.get("ReferencedGroupInfo") or {}).get("GroupId"))
        def planned_rule(a, x):
            return (x["security_group_id"], a.startswith("aws_vpc_security_group_egress_rule."),
                    x["ip_protocol"], x.get("from_port"), x.get("to_port"), x.get("cidr_ipv4") or None,
                    x.get("cidr_ipv6") or None, x.get("prefix_list_id") or None, x.get("referenced_security_group_id") or None)
        expected = [planned_rule(a, x) for a, x in v.items() if a.startswith(("aws_vpc_security_group_ingress_rule.", "aws_vpc_security_group_egress_rule."))]
        require(len(expected) == 7, "Expected seven security group rules")
        self.check("Exact seven ingress/egress rules; default SG empty", Counter(map(live_rule, rules)) == Counter(expected))
        subnets = {x["id"]: x for a, x in v.items() if a.startswith("aws_subnet.")}
        live = exact_rows(self.read("ec2", "describe-subnets", "--subnet-ids", *sorted(subnets)), "Subnets", "SubnetId", subnets)
        self.check("Four scoped subnets, two AZs, automatic public IP assignment off",
                   len(subnets) == 4 and len({x["AvailabilityZone"] for x in live.values()}) == 2
                   and all(x["VpcId"] == vpc and x["CidrBlock"] == subnets[k]["cidr_block"]
                           and x["MapPublicIpOnLaunch"] is False for k, x in live.items()))
        tables = {x["id"]: a for a, x in v.items() if a.startswith("aws_route_table.")}
        routes = exact_rows(self.read("ec2", "describe-route-tables", "--route-table-ids", *sorted(tables)),
                            "RouteTables", "RouteTableId", tables)
        local_cidr = v["aws_vpc.app"]["cidr_block"]
        endpoint_id = v["aws_vpc_endpoint.s3"]["id"]
        igw = v["aws_internet_gateway.app"]["id"]
        safe = len(tables) == 3
        for k, table in routes.items():
            public = tables[k] == "aws_route_table.public"
            wanted = {x["subnet_id"] for a, x in v.items() if a.startswith("aws_route_table_association.") and x["route_table_id"] == k}
            actual = {x.get("SubnetId") for x in table["Associations"]}
            safe &= table["VpcId"] == vpc and wanted == actual and len(table["Routes"]) == 2
            safe &= any(x.get("DestinationCidrBlock") == local_cidr and x.get("GatewayId") == "local" and x["State"] == "active" for x in table["Routes"])
            safe &= any(x["State"] == "active" and (
                (public and x.get("DestinationCidrBlock") == "0.0.0.0/0" and x.get("GatewayId") == igw) or
                (not public and x.get("DestinationPrefixListId") == v["aws_vpc_endpoint.s3"]["prefix_list_id"]
                 and x.get("GatewayId") == endpoint_id)) for x in table["Routes"])
        self.check("Exact public/isolated private routes, no private internet default", safe)
        endpoints = {x["id"]: x for a, x in v.items() if a.startswith("aws_vpc_endpoint.")}
        ep = exact_rows(self.read("ec2", "describe-vpc-endpoints", "--vpc-endpoint-ids", *sorted(endpoints)),
                        "VpcEndpoints", "VpcEndpointId", endpoints)
        self.check("Four private connectivity endpoints with reviewed destinations/policy",
                   len(ep) == 4 and all(x["VpcId"] == vpc and x["State"] == "available"
                   and x["ServiceName"] == endpoints[k]["service_name"] and x["VpcEndpointType"] == endpoints[k]["vpc_endpoint_type"]
                   and (x["VpcEndpointType"] == "Gateway" and policy_equal(x["PolicyDocument"], endpoints[k]["policy"])
                        and set(x["RouteTableIds"]) == set(endpoints[k]["route_table_ids"])
                        or x["VpcEndpointType"] == "Interface" and x.get("PrivateDnsEnabled") is True
                        and set(x["SubnetIds"]) == set(endpoints[k]["subnet_ids"])
                        and {g["GroupId"] for g in x["Groups"]} == set(endpoints[k]["security_group_ids"]))
                   for k, x in ep.items()))
        f = v["aws_flow_log.app"]
        flows = self.read("ec2", "describe-flow-logs", "--flow-log-ids", f["id"])
        x = exact_rows(flows, "FlowLogs", "FlowLogId", [f["id"]])[f["id"]]
        self.check("Project REJECT flow log active and correct destination", x["ResourceId"] == vpc
                   and x["FlowLogStatus"] == "ACTIVE" and x["TrafficType"] == "REJECT"
                   and x["LogDestination"] == f["log_destination"] and x.get("DeliverLogsStatus") == "SUCCESS")
        self.record("REJECT-only flow logs; accepted-traffic logging not enabled", "REVIEW")

    def s3(self):
        for label, b, p in (("state", self.s["bootstrap"]["aws_s3_bucket"]["bucket"], self.s["bootstrap"]["aws_s3_bucket_policy"]["policy"]),
                            ("access logs", self.v["aws_s3_bucket.access_logs"]["bucket"], self.v["aws_s3_bucket_policy.access_logs"]["policy"])):
            def read(op):
                return self.read("s3api", op, "--bucket", b, "--expected-bucket-owner", self.s["account"])
            block = read("get-public-access-block")["PublicAccessBlockConfiguration"]
            self.check(label + " all four public access blocks", all(block[k] is True for k in
                       ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")))
            self.check(label + " non-public bucket policy", read("get-bucket-policy-status")["PolicyStatus"]["IsPublic"] is False)
            self.check(label + " exact reviewed bucket access/TLS policy", policy_equal(read("get-bucket-policy")["Policy"], p))
            rules = read("get-bucket-encryption")["ServerSideEncryptionConfiguration"]["Rules"]
            self.check(label + " encryption at rest (reviewed SSE-S3)", len(rules) == 1
                       and rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "AES256")
            self.check(label + " versioning enabled", read("get-bucket-versioning").get("Status") == "Enabled")
            self.check(label + " BucketOwnerEnforced", read("get-bucket-ownership-controls")["OwnershipControls"]["Rules"]
                       == [{"ObjectOwnership": "BucketOwnerEnforced"}])
        self.record("SSE-S3 baseline, not customer-managed KMS; object access logging pending", "REVIEW")

    def waf(self):
        expected = self.s["acl"]
        actual = self.read("wafv2", "get-web-acl-for-resource", "--resource-arn", self.s["lb"])["WebACL"]
        require(actual["ARN"] == expected["ARN"], "WAF scope differs")
        self.check("Associated ACL, default action, exact managed rules and visibility", all(
            canonical(actual[k]) == canonical(expected[k]) for k in ("Rules", "DefaultAction", "VisibilityConfig")))
        log = self.read("wafv2", "get-logging-configuration", "--resource-arn", expected["ARN"])["LoggingConfiguration"]
        require(log["ResourceArn"] == expected["ARN"], "WAF logging scope differs")
        self.check("Reviewed BLOCK filter, log destination and redacted headers/query", all(
            canonical(log[k]) == canonical(self.s["waf_logs"][k]) for k in
            ("LogDestinationConfigs", "LoggingFilter", "RedactedFields")))

    def elb(self):
        s, v = self.s, self.v
        lb = exact_rows(self.read("elbv2", "describe-load-balancers", "--load-balancer-arns", s["lb"]),
                        "LoadBalancers", "LoadBalancerArn", [s["lb"]])[s["lb"]]
        self.check("Reviewed active public ALB in two AZs with exact security group/subnets",
                   lb["Type"] == "application" and lb["Scheme"] == "internet-facing" and lb["State"]["Code"] == "active"
                   and lb["VpcId"] == v["aws_vpc.app"]["id"] and set(lb["SecurityGroups"]) == set(v["aws_lb.app"]["security_groups"])
                   and {z["SubnetId"] for z in lb["AvailabilityZones"]} == set(v["aws_lb.app"]["subnets"]))
        listeners = self.read("elbv2", "describe-listeners", "--load-balancer-arn", s["lb"])["Listeners"]
        require(len(listeners) == 2 and {x["Port"] for x in listeners} == {80, 443}
                and all(x["LoadBalancerArn"] == s["lb"] for x in listeners), "Listener scope differs")
        h, t = sorted(listeners, key=lambda x: x["Port"])
        redirect = h["DefaultActions"][0]
        self.check("HTTP redirects to HTTPS", h["Protocol"] == "HTTP" and len(h["DefaultActions"]) == 1
                   and redirect["Type"] == "redirect"
                   and all(redirect["RedirectConfig"][k] == val for k, val in
                           {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"}.items()))
        a = t["DefaultActions"][0]
        self.check("HTTPS reviewed TLS policy, certificate and target", t["Protocol"] == "HTTPS"
                   and t["SslPolicy"] == v["aws_lb_listener.https"]["ssl_policy"]
                   and {x["CertificateArn"] for x in t["Certificates"]} == {v["aws_lb_listener.https"]["certificate_arn"]}
                   and len(t["DefaultActions"]) == 1 and a["Type"] == "forward" and a.get("TargetGroupArn") == s["tg"])
        attrs = {x["Key"]: x["Value"] for x in self.read("elbv2", "describe-load-balancer-attributes",
                                                       "--load-balancer-arn", s["lb"])["Attributes"]}
        self.check("Deletion protection, invalid headers dropped, access logs enabled", all(attrs.get(k) == val for k, val in {
            "deletion_protection.enabled": "true", "routing.http.drop_invalid_header_fields.enabled": "true",
            "access_logs.s3.enabled": "true", "access_logs.s3.bucket": v["aws_s3_bucket.access_logs"]["bucket"],
            "access_logs.s3.prefix": "web"}.items()))
        targets = self.read("elbv2", "describe-target-health", "--target-group-arn", s["tg"])["TargetHealthDescriptions"]
        self.check("Two to four healthy targets", 2 <= len(targets) <= 4 and all(x["TargetHealth"]["State"] == "healthy" for x in targets))

    def cloudwatch(self):
        for name, expected in sorted(self.s["groups"].items()):
            data = self.read("logs", "describe-log-groups", "--log-group-name-prefix", name, "--limit", "2")
            live = exact_rows(data, "logGroups", "logGroupName", [name])[name]
            self.check(name + " retention 365+ days and exact KMS key", live.get("retentionInDays", 0) >= 365
                       and live.get("kmsKeyId") == expected["kms_key_id"])
        self.record("Operational alarms, dashboard and notifications not yet deployed", "PENDING")

    def cloudtrail(self):
        self.record("Historical regional trail inventory verified; Stage 7 object trail and actual delivery not verified", "PENDING")

    def kms(self):
        k = self.v["aws_kms_key.logs"]
        live = self.read("kms", "describe-key", "--key-id", k["arn"])["KeyMetadata"]
        require(live["Arn"] == k["arn"], "KMS scope differs")
        self.check("Customer-managed symmetric key enabled", live["Enabled"] is True and live["KeyState"] == "Enabled"
                   and live["KeyManager"] == "CUSTOMER" and live["KeyUsage"] == "ENCRYPT_DECRYPT"
                   and live["KeySpec"] == "SYMMETRIC_DEFAULT")
        self.check("Automatic key rotation", self.read("kms", "get-key-rotation-status", "--key-id", k["arn"])["KeyRotationEnabled"] is True)
        self.check("Exact reviewed key policy and CloudWatch encryption contexts",
                   policy_equal(self.read("kms", "get-key-policy", "--key-id", k["arn"], "--policy-name", "default")["Policy"], k["policy"]))

    def ecr(self):
        r, account = self.v["aws_ecr_repository.app"], self.s["account"]
        args = ("--registry-id", account, "--repository-name", r["name"])
        x = exact_rows(self.read("ecr", "describe-repositories", "--registry-id", account, "--repository-names", r["name"]),
                       "repositories", "repositoryArn", [r["arn"]])[r["arn"]]
        require(x["registryId"] == account and x["repositoryName"] == r["name"], "Repository scope differs")
        self.check("Immutable tags", x["imageTagMutability"] == "IMMUTABLE")
        self.check("Scan on push configured", x["imageScanningConfiguration"]["scanOnPush"] is True)
        self.check("Reviewed ECR encryption at rest (AES256)", x["encryptionConfiguration"]["encryptionType"] == "AES256")
        lifecycle = self.read("ecr", "get-lifecycle-policy", *args)
        require(lifecycle["registryId"] == account and lifecycle["repositoryName"] == r["name"], "Lifecycle scope differs")
        self.check("Exact reviewed lifecycle policy", policy_equal(lifecycle["lifecyclePolicyText"], self.v["aws_ecr_lifecycle_policy.app"]["policy"]))
        self.check("No repository resource policy (private ECR repository)", self.read("ecr", "get-repository-policy", *args) is None)
        image = self.read("ecr", "describe-images", *args, "--image-ids", "imageDigest=" + self.s["approved"])
        images = exact_rows(image, "imageDetails", "imageDigest", [self.s["approved"]])
        self.check("Approved digest stored in exact repository", all(z["registryId"] == account and z["repositoryName"] == r["name"] for z in images.values()))
        self.record("No new vulnerability scan or image-layer secret scan; ECR Prowler four PASS are historical", "REVIEW")


def main():
    require(len(sys.argv) == 5, "Usage: native audit FINAL_AUDIT TAG_APPLY BOOTSTRAP_DRIFT TRAIL_DISCOVERY")
    private = Path.home() / ".local/share/project1-security"
    s = preflight(sys.argv[1:], private)
    print(f"Verified Stage 6 archive ({s['archive_count']} checksums), applied tag evidence ({s['applied_count']} checksums), two bucket identities and historical trail inventory.", flush=True)
    print(f"At most {MAX_CALLS} single-attempt project-scoped AWS read calls; no AWS changes, downloads, scans, log contents, or Terraform calls. API usage may be metered.", flush=True)
    print("Current configuration checks in nine areas; CloudTrail historical/pending. No broad account posture or effective IAM proof.", flush=True)
    require(input("Type READ-PROJECT1-SECURITY-AUDIT to approve: ").strip() == "READ-PROJECT1-SECURITY-AUDIT", "Owner approval missing")
    read = Reader()
    require(read("sts", "get-caller-identity")["Account"] == s["account"], "AWS account mismatch")
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage6-native-security-audit-", dir=private))
    print("Private evidence directory:", out, flush=True)
    a = Audit(read, s)
    for area, method in zip(AREAS, (a.ecs, a.iam, a.vpc, a.s3, a.waf, a.elb, a.cloudwatch, a.cloudtrail, a.kms, a.ecr)):
        a.group(area, method)
    counts = Counter(row["status"] for row in a.rows)
    report = {"checked_at_utc": datetime.now(timezone.utc).isoformat(), "checks": a.rows,
              "counts": dict(counts), "aws_reads": read.calls, "aws_mutations": False,
              "formal_acceptance": False, "full_prowler_equivalence": False}
    (out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (out / "checksums.txt").write_text(apply.digest(out / "results.json") + "  results.json\n")
    print("\nSUMMARY:", " | ".join(f"{k}={counts[k]}" for k in ("PASS", "FAIL", "REVIEW", "PENDING", "BLOCKED")))
    print(f"AWS reads: {read.calls}; AWS changes: none. No formal acceptance.")
    print("NATIVE SECURITY EVIDENCE COLLECTED. Review non-PASS controls; keep evidence private.")
    return 2 if counts["FAIL"] or counts["BLOCKED"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, TypeError, OSError, EOFError, KeyboardInterrupt, subprocess.SubprocessError):
        print("BLOCKED: private archive, approval, scoped identity or AWS response. No AWS changes.", file=sys.stderr)
        sys.exit(1)
