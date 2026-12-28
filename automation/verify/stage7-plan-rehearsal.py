"""Stage 7.8a offline CREATE-only action-shape rehearsal, not a Terraform plan."""
import copy
import importlib.util
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location("scope", Path(__file__).with_name("stage7-cloudtrail-scope.py"))
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)
archive = scope.discovery.archive
require = scope.require

# Proposed addresses for planning only. Any approved design change needs a new
# explicit inventory and independent review. Not an apply allowlist.
GROUPS = {
    "monitoring_and_sns": (
        "aws_cloudwatch_metric_alarm.stage7_healthy_targets",
        "aws_cloudwatch_metric_alarm.stage7_memory",
        "aws_cloudwatch_metric_alarm.stage7_target_5xx",
        "aws_cloudwatch_dashboard.stage7_project",
        "aws_sns_topic.stage7_alerts",
        "aws_sns_topic_policy.stage7_alerts",
        "aws_sns_topic_subscription.stage7_email",
    ),
    "deployment_events": (
        "aws_cloudwatch_event_rule.stage7_deployment_failed",
        "aws_cloudwatch_log_group.stage7_deployment_failures",
        "aws_cloudwatch_log_resource_policy.stage7_deployment_failures",
        "aws_cloudwatch_event_target.stage7_deployment_failures",
    ),
    "object_audit": (
        "aws_s3_bucket.stage7_cloudtrail",
        "aws_s3_bucket_public_access_block.stage7_cloudtrail",
        "aws_s3_bucket_ownership_controls.stage7_cloudtrail",
        "aws_s3_bucket_server_side_encryption_configuration.stage7_cloudtrail",
        "aws_s3_bucket_versioning.stage7_cloudtrail",
        "aws_s3_bucket_lifecycle_configuration.stage7_cloudtrail",
        "aws_s3_bucket_policy.stage7_cloudtrail",
        "aws_cloudtrail.stage7_object_audit",
    ),
    "budget": ("aws_budgets_budget.stage7_project_before_credit",),
}
NEW = {addr for group in GROUPS.values() for addr in group}


def budget_evidence(report):
    require(report.get("api_reads") == 2 and report.get("page_complete") is True
            and all(type(report.get(k)) is int and report[k] == v for k, v in (
                ("budgets_on_page", 2), ("monthly_cost_budget_count", 2),
                ("candidate_exact_name_matches", 0), ("project_tag_reference_count", 0),
                ("no_visible_filter_count", 2)))
            and all(report.get(k) is False for k in (
                "existing_budget_scope_verified", "project_gross_cost_verified",
                "project_cost_tag_available_verified", "aws_mutations", "formal_acceptance")),
            "Budget discovery evidence differs; review before proposing")


def managed(plan):
    rows = plan["resource_changes"]
    require(isinstance(rows, list), "Missing resource change list")
    result = {}
    for row in rows:
        require(row.get("mode") in ("managed", "data"), "Unknown resource mode")
        if row["mode"] == "data":
            continue
        address = row.get("address")
        require(isinstance(address, str) and address not in result and not row.get("deposed")
                and not row.get("previous_address") and not row.get("change", {}).get("importing"),
                "Duplicate, moved, deposed or importing managed resource")
        result[address] = row
    return result


def check_actions(baseline, proposal):
    """Checks synthetic shape only; it deliberately doesn't validate configuration values."""
    require(proposal.get("complete") is True and proposal.get("errored") is False
            and not proposal.get("resource_drift", []) and not proposal.get("deferred_changes", [])
            and not proposal.get("action_invocations", []), "Incomplete, errored, drifted or deferred plan")
    before = managed(baseline)
    after = managed(proposal)
    require(len(before) == 63 and not (set(before) & NEW) and len(NEW) == 20,
            "Unexpected baseline or candidate address collision")
    require(set(after) == set(before) | NEW, "Unexpected missing or additional managed resource")
    require(not any(row["mode"] == "data" for row in proposal["resource_changes"]),
            "Synthetic rehearsal contains an unexpected data-source action")
    for addr, row in before.items():
        proposed = after[addr]
        c = proposed["change"]
        original = row["change"]
        require(original["actions"] == ["no-op"] and c["actions"] == ["no-op"]
                and proposed["type"] == row["type"]
                and c.get("before") == original.get("after") == c.get("after"),
                "Existing resource differs from archived no-op baseline")
    for addr in NEW:
        row = after[addr]
        c = row["change"]
        require(row["type"] == addr.split(".")[0] and row.get("provider_name") == "registry.terraform.io/hashicorp/aws"
                and c["actions"] == ["create"] and c.get("before") is None
                and isinstance(c.get("after"), dict), "Candidate action is not an exact create")
    return len(before), len(NEW)


def synthetic(baseline):
    rows = list(copy.deepcopy(managed(baseline)).values())
    for row in rows:
        row["change"]["before"] = copy.deepcopy(row["change"]["after"])
    for addr in sorted(NEW):
        rows.append({"address": addr, "mode": "managed", "type": addr.split(".")[0],
                     "provider_name": "registry.terraform.io/hashicorp/aws",
                     "change": {"actions": ["create"], "before": None, "after": {}}})
    return {"complete": True, "errored": False, "resource_changes": rows, "resource_drift": []}


def negative_cases(baseline, proposal):
    edits = (
        lambda p: p["resource_changes"][0]["change"].update(actions=["update"]),
        lambda p: p["resource_changes"][0]["change"].update(actions=["delete"]),
        lambda p: p["resource_changes"][0]["change"].update(actions=["delete", "create"]),
        lambda p: p["resource_changes"].pop(),
        lambda p: p["resource_changes"].append({"address": "aws_iam_role.unapproved", "mode": "managed",
            "type": "aws_iam_role", "change": {"actions": ["create"], "before": None, "after": {}}}),
        lambda p: p["resource_drift"].append({"address": "existing"}),
        lambda p: p["resource_changes"][0]["change"].update(after={"unexpected": True}),
        lambda p: p.update(complete=False),
        lambda p: p["resource_changes"][-1]["change"].update(actions=["update"]),
    )
    for edit in edits:
        altered = copy.deepcopy(proposal)
        edit(altered)
        try:
            check_actions(baseline, altered)
        except ValueError:
            continue
        raise ValueError("Unexpected synthetic unsafe plan accepted")
    return len(edits)


def main():
    require(len(sys.argv) == 3, "Usage: stage7-plan-rehearsal.py STAGE6_FINAL_AUDIT_DIR STAGE7_BUDGET_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, result, n = archive.read_archive(Path(sys.argv[1]), root)
    archive.inspect(plan, result)
    budgets = scope.checked_folder(Path(sys.argv[2]), root, "stage7-budget-discovery-")
    budget_evidence(scope.digest_entry(budgets, "results.json", "checksums.txt"))
    candidate = synthetic(plan)
    old, new = check_actions(plan, candidate)
    rejected = negative_cases(plan, candidate)
    print(f"Stage 6 archive checksums verified: {n}; existing managed resources: {old}")
    print("Archived budget metadata checksum and two sampled unclassified monthly budgets: PASS")
    print("PROPOSED RESOURCE INVENTORY (not an actual plan or authorization)")
    for name, addresses in GROUPS.items():
        print(f"{name}: {len(addresses)} proposed creates")
    print(f"Synthetic action rehearsal: {old} unchanged + {new} proposed creates, no drift: PASS")
    print(f"Synthetic prohibited action cases rejected: {rejected}")
    print("STAGE 7.8a OFFLINE ACTION-SHAPE REHEARSAL PASS. No real Terraform plan, AWS calls, writes or apply.")
    print("Configuration values, fresh state, security, costs, approvals and actual plan review remain pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Private archive/structure error.",
              file=sys.stderr)
        sys.exit(1)
