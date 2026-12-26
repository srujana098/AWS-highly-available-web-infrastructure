"""Verify Stage 5 IAM-only Terraform plan and simulate exact planned policy.
Run with private local plan JSON and the already-guarded AWS CLI identity.
This script only reads plan data and calls the IAM policy simulator.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SUBJECT = "repo:srujana098@185207453/AWS-highly-available-web-infrastructure@1438212941:environment:project1-release"
CREATES = {
    "aws_iam_openid_connect_provider.github",
    "aws_iam_role.github_release",
    "aws_iam_role_policy.github_release",
}


def require(condition, label):
    if not condition:
        raise SystemExit("BLOCKED: " + label)


def main():
    plan = json.loads(Path(sys.argv[1]).read_text())
    account = os.environ["TF_VAR_expected_account_id"]
    require(re.fullmatch(r"[0-9]{12}", account), "Invalid expected account")
    require(not plan.get("errored", False) and plan.get("complete", True), "Incomplete Terraform plan")
    changes = {r["address"]: r["change"]["actions"] for r in plan["resource_changes"]
               if r["mode"] == "managed" and r["change"]["actions"] != ["no-op"]}
    require(changes == {a: ["create"] for a in CREATES}, "Not exactly three IAM creates")
    for drift in plan.get("resource_drift", []):
        change = drift["change"]
        require(drift["address"] == "aws_appautoscaling_target.app", "Unexpected drift address")
        before = {k: v for k, v in change["before"].items() if k not in ("tags", "tags_all")}
        after = {k: v for k, v in change["after"].items() if k not in ("tags", "tags_all")}
        require(before == after, "Scaling target drift beyond known tag normalization")
    rs = {r["address"]: r["values"] for r in plan["planned_values"]["root_module"]["resources"]}
    provider = rs["aws_iam_openid_connect_provider.github"]
    role = rs["aws_iam_role.github_release"]
    policy_resource = rs["aws_iam_role_policy.github_release"]
    require(provider["url"] == "https://token.actions.githubusercontent.com"
            and provider["client_id_list"] == ["sts.amazonaws.com"], "Unexpected provider configuration")
    require(role["name"] == "project1-github-release" and role["max_session_duration"] == 3600,
            "Unexpected release role name or lifetime")
    require(policy_resource["name"] == "project1-release-minimal", "Unexpected inline policy name")
    trust = json.loads(role["assume_role_policy"])
    provider_arn = f"arn:aws:iam::{account}:oidc-provider/token.actions.githubusercontent.com"
    require(trust == {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
        "Principal": {"Federated": provider_arn},
        "Condition": {"StringEquals": {
            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
            "token.actions.githubusercontent.com:sub": SUBJECT,
        }},
    }]}, "Unexpected trust policy")
    ecr = f"arn:aws:ecr:us-east-1:{account}:repository/project1-secure-apache"
    cluster = f"arn:aws:ecs:us-east-1:{account}:cluster/project1-container-cluster"
    service = f"arn:aws:ecs:us-east-1:{account}:service/project1-container-cluster/project1-secure-apache"
    family = f"arn:aws:ecs:us-east-1:{account}:task-definition/project1-secure-apache:*"
    execution = rs["aws_iam_role.execution"]["arn"]
    require(rs["aws_ecr_repository.app"]["arn"] == ecr
            and rs["aws_ecs_cluster.app"]["arn"] == cluster
            and rs["aws_ecs_service.app"]["id"] == service
            and rs["aws_ecs_task_definition.app"]["family"] == "project1-secure-apache"
            and execution.startswith(f"arn:aws:iam::{account}:role/"), "Unexpected existing resource identity")

    policy = json.loads(policy_resource["policy"])
    expected = [
        ("RegistryAuthentication", "ecr:GetAuthorizationToken", "*",
         {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}),
        ("PublishAndVerifyProjectImage", [
            "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage",
            "ecr:CompleteLayerUpload", "ecr:DescribeImages", "ecr:DescribeImageScanFindings",
            "ecr:DescribeRepositories", "ecr:GetLifecyclePolicy", "ecr:InitiateLayerUpload",
            "ecr:PutImage", "ecr:UploadLayerPart"], ecr, None),
        ("ReadTaskDefinition", "ecs:DescribeTaskDefinition", "*",
         {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}),
        ("RegisterProjectTaskRevision", "ecs:RegisterTaskDefinition", family, {
            "ForAllValues:StringEquals": {"ecs:compute-compatibility": ["FARGATE"]},
            "Null": {"ecs:compute-compatibility": "false"},
            "NumericEquals": {"ecs:task-cpu": 256, "ecs:task-memory": 512},
            "StringEqualsIfExists": {"ecs:privileged": "false"},
        }),
        ("ReadProjectService", "ecs:DescribeServices", service, None),
        ("DeployProjectTaskRevision", "ecs:UpdateService", service, {
            "ArnEquals": {"ecs:cluster": cluster},
            "ArnLike": {"ecs:task-definition": family},
            "StringEqualsIfExists": {"ecs:enable-execute-command": "false"},
            "BoolIfExists": {"ecs:auto-assign-public-ip": "false"},
        }),
        ("PassOnlyExistingExecutionRole", "iam:PassRole", execution,
         {"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}}),
    ]
    expected_statements = []
    for sid, action, resource, condition in expected:
        statement = {"Sid": sid, "Effect": "Allow", "Action": action, "Resource": resource}
        if condition:
            statement["Condition"] = condition
        expected_statements.append(statement)
    require(policy == {"Version": "2012-10-17", "Statement": expected_statements},
            "Unexpected or missing IAM permission")
    print("Exactly three IAM creates; zero update/delete: PASS")
    print("Exact immutable OIDC trust and release role policy: PASS")

    def simulate(label, actions, resource, allowed, contexts=()):
        command = ["aws", "iam", "simulate-custom-policy", "--policy-input-list",
                   json.dumps(policy, separators=(",", ":")), "--action-names", *actions,
                   "--resource-arns", resource, "--output", "json"]
        if contexts:
            entries = [{"ContextKeyName": key, "ContextKeyValues": vals, "ContextKeyType": kind}
                       for key, vals, kind in contexts]
            command += ["--context-entries", json.dumps(entries)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        require(result.returncode == 0, "IAM simulation request failed: " + label)
        rows = json.loads(result.stdout)["EvaluationResults"]
        require({r["EvalActionName"].lower() for r in rows} == {a.lower() for a in actions},
                "Incomplete simulation: " + label)
        for row in rows:
            decision = row["EvalDecision"]
            require((decision == "allowed") if allowed else decision in ("implicitDeny", "explicitDeny"),
                    "Unexpected simulation decision: " + label)
            if allowed:
                require(not row.get("MissingContextValues"), "Missing context: " + label)
        print(label + ": PASS")

    region = [("aws:RequestedRegion", ["us-east-1"], "string")]
    wrong_region = [("aws:RequestedRegion", ["us-west-2"], "string")]
    task = family[:-1] + "99999"
    other_task = f"arn:aws:ecs:us-east-1:{account}:task-definition/not-project1:99999"
    registration = [
        ("ecs:compute-compatibility", ["FARGATE"], "stringList"),
        ("ecs:task-cpu", ["256"], "numeric"),
        ("ecs:task-memory", ["512"], "numeric"),
        ("ecs:privileged", ["false"], "string"),
    ]
    deploy = [("ecs:cluster", [cluster], "string"), ("ecs:task-definition", [task], "string")]
    pass_role = [("iam:PassedToService", ["ecs-tasks.amazonaws.com"], "string")]
    simulate("Required regional authentication/read", ["ecr:GetAuthorizationToken", "ecs:DescribeTaskDefinition"], "*", True, region)
    simulate("Wrong-region global actions denied", ["ecr:GetAuthorizationToken", "ecs:DescribeTaskDefinition"], "*", False, wrong_region)
    simulate("Project ECR publish and reads", expected[1][1], ecr, True)
    simulate("Unrelated ECR push denied", ["ecr:PutImage"], ecr.replace("project1-secure-apache", "not-project1"), False)
    simulate("ECR deletion denied", ["ecr:BatchDeleteImage", "ecr:DeleteRepository"], ecr, False)
    simulate("Project task registration", ["ecs:RegisterTaskDefinition"], task, True, registration)
    simulate("Unrelated task registration denied", ["ecs:RegisterTaskDefinition"], other_task, False, registration)
    simulate("Oversized task denied", ["ecs:RegisterTaskDefinition"], task, False,
             [(k, ["1024"] if k == "ecs:task-cpu" else v, t) for k, v, t in registration])
    simulate("Privileged task denied", ["ecs:RegisterTaskDefinition"], task, False,
             [(k, ["true"] if k == "ecs:privileged" else v, t) for k, v, t in registration])
    simulate("Non-Fargate task denied", ["ecs:RegisterTaskDefinition"], task, False,
             [(k, ["EC2"] if k == "ecs:compute-compatibility" else v, t) for k, v, t in registration])
    simulate("Project service read", ["ecs:DescribeServices"], service, True)
    simulate("Project service release", ["ecs:UpdateService"], service, True, deploy)
    simulate("Unrelated service update denied", ["ecs:UpdateService"], service.replace("project1-secure-apache", "not-project1"), False, deploy)
    simulate("Unrelated revision deployment denied", ["ecs:UpdateService"], service, False,
             [("ecs:cluster", [cluster], "string"), ("ecs:task-definition", [other_task], "string")])
    simulate("ECS Exec enable denied", ["ecs:UpdateService"], service, False, deploy + [
        ("ecs:enable-execute-command", ["true"], "string")])
    simulate("Public IP enable denied", ["ecs:UpdateService"], service, False, deploy + [
        ("ecs:auto-assign-public-ip", ["true"], "boolean")])
    simulate("Only existing execution role can pass", ["iam:PassRole"], execution, True, pass_role)
    simulate("Unrelated pass-role denied", ["iam:PassRole"], f"arn:aws:iam::{account}:role/not-project1", False, pass_role)
    simulate("Non-ECS role pass denied", ["iam:PassRole"], execution, False,
             [("iam:PassedToService", ["lambda.amazonaws.com"], "string")])
    simulate("IAM creation denied", ["iam:CreateRole"], f"arn:aws:iam::{account}:role/not-project1", False)
    simulate("Direct ECS task stop denied", ["ecs:StopTask"], f"arn:aws:ecs:us-east-1:{account}:task/project1-container-cluster/example", False)
    simulate("S3 state read denied", ["s3:GetObject"], "arn:aws:s3:::example-state-bucket/project1/workload/terraform.tfstate", False)
    print("IAM policy simulations: PASS (not a live role assumption or deployment)")
    print("No AWS resources modified.")


if __name__ == "__main__":
    main()
