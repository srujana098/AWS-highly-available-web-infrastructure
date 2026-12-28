"""Stage 7.7a: bounded, consented budget metadata inventory; no changes or spend queries."""
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("archive", Path(__file__).with_name("stage7-archive-preflight.py"))
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)
require = archive.require
REGION = "us-east-1"
PROJECT = "secure-container-infrastructure"
NAME = "project1-before-credit-monthly"
LEGACY_TAG = "user:Project$" + PROJECT
PAGE_LIMIT = 20
QUERY = "{" + (
    "NextToken:NextToken,Budgets:Budgets[].{BudgetName:BudgetName,BudgetType:BudgetType,"
    "TimeUnit:TimeUnit,CostFilters:CostFilters,FilterExpression:FilterExpression}"
) + "}"


def commands(account):
    require(isinstance(account, str) and re.fullmatch(r"[0-9]{12}", account), "Invalid account scope")
    return (
        ("sts", "get-caller-identity", "--query", "Account"),
        ("budgets", "describe-budgets", "--account-id", account, "--max-results", str(PAGE_LIMIT),
         "--show-filter-expression", "--query", QUERY),
    )


def tag_mentioned(expr):
    # Only detect a reference; do not infer exclusive scope, especially under Not/Or.
    if isinstance(expr, dict):
        tags = expr.get("Tags")
        if isinstance(tags, dict) and tags.get("Key") in ("Project", "user:Project"):
            values = tags.get("Values")
            if isinstance(values, list) and PROJECT in values:
                return True
        return any(tag_mentioned(v) for v in expr.values())
    if isinstance(expr, list):
        return any(tag_mentioned(v) for v in expr)
    return False


def classify(response):
    require(isinstance(response, dict) and set(response) <= {"Budgets", "NextToken"}
            and isinstance(response.get("Budgets"), list), "Unexpected budget metadata response")
    rows = response["Budgets"]
    token = response.get("NextToken")
    require(token is None or isinstance(token, str), "Unexpected budget pagination token")
    require(len(rows) <= PAGE_LIMIT, "Unexpected budget page size")
    names = set()
    mentioned = collision = no_visible_filter = monthly_cost = 0
    for row in rows:
        require(isinstance(row, dict) and set(row) <= {
                    "BudgetName", "BudgetType", "TimeUnit", "CostFilters", "FilterExpression"}
                and isinstance(row.get("BudgetName"), str) and row["BudgetName"]
                and isinstance(row.get("BudgetType"), str) and isinstance(row.get("TimeUnit"), str)
                and row["BudgetName"] not in names, "Unexpected or duplicate budget metadata")
        names.add(row["BudgetName"])
        filters, expression = row.get("CostFilters"), row.get("FilterExpression")
        require((filters is None or isinstance(filters, dict))
                and (expression is None or isinstance(expression, dict)), "Unexpected budget filter shape")
        legacy = (filters or {}).get("TagKeyValue", [])
        require(isinstance(legacy, list) and all(isinstance(v, str) for v in legacy),
                "Unexpected budget tag filter shape")
        mentioned += int(LEGACY_TAG in legacy or tag_mentioned(expression))
        collision += int(row["BudgetName"] == NAME)
        no_visible_filter += int(not filters and not expression)
        monthly_cost += int(row["BudgetType"] == "COST" and row["TimeUnit"] == "MONTHLY")
    return {
        "budgets_on_page": len(rows),
        "page_complete": not bool(token),
        "monthly_cost_budget_count": monthly_cost,
        "candidate_exact_name_matches": collision,
        "project_tag_reference_count": mentioned,
        "no_visible_filter_count": no_visible_filter,
        "existing_budget_scope_verified": False,
        "project_gross_cost_verified": False,
        "project_cost_tag_available_verified": False,
        "aws_mutations": False,
        "formal_acceptance": False,
    }


class Reader:
    def __init__(self, account):
        self.allowed = commands(account)
        self.calls = 0

    def __call__(self, command):
        require(self.calls < len(self.allowed) and command == self.allowed[self.calls],
                "Budget read allowlist or limit")
        self.calls += 1
        env = dict(os.environ, AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_PAGER="",
                   AWS_CLI_AUTO_PROMPT="off", AWS_MAX_ATTEMPTS="1",
                   AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")
        argv = ["aws", *command, "--region", REGION, "--output", "json", "--no-paginate",
                "--no-cli-pager", "--cli-connect-timeout", "10", "--cli-read-timeout", "20"]
        p = subprocess.run(argv, env=env, capture_output=True, timeout=45)
        require(p.returncode == 0, "Bounded budget metadata read failed; keep details private")
        return json.loads(p.stdout)


def review(read, account):
    identity, budget = commands(account)
    require(read(identity) == account, "AWS identity mismatch")
    return classify(read(budget))


def main():
    require(len(sys.argv) == 2, "Usage: stage7-budget-discovery.py STAGE6_FINAL_AUDIT_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, result, n = archive.read_archive(Path(sys.argv[1]), root)
    archive.inspect(plan, result)
    account = plan["variables"]["expected_account_id"]["value"]
    print(f"Private Stage 6 archive checksums verified: {n}; expected account scope: PASS")
    print("Two single-attempt reads: identity and first page of up to 20 account budget metadata records.")
    print("No individual names, spend amounts, recipients, filters or pagination token saved or printed.")
    print("No Cost Explorer call, budget creation, subscriptions, actions or AWS mutations.")
    require(input("Type READ-STAGE7-BUDGETS to approve: ").strip() == "READ-STAGE7-BUDGETS",
            "Owner did not approve AWS reads")
    reader = Reader(account)
    report = review(reader, account)
    report["api_reads"] = reader.calls
    report["checked_at_utc"] = datetime.now(timezone.utc).isoformat()
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage7-budget-discovery-", dir=root))
    raw = (json.dumps(report, indent=2) + "\n").encode()
    (out / "results.json").write_bytes(raw)
    (out / "checksums.txt").write_text(hashlib.sha256(raw).hexdigest() + "  results.json\n")
    print("Private evidence directory:", out)
    print("Budgets on reviewed page:", report["budgets_on_page"])
    print("Monthly cost budgets:", report["monthly_cost_budget_count"])
    print("Exact candidate name matches:", report["candidate_exact_name_matches"])
    print("Exact Project tag/value references (not exclusive coverage):", report["project_tag_reference_count"])
    print("Budgets with no visible filter (scope not established):", report["no_visible_filter_count"])
    print("AWS reads:", reader.calls, "; AWS changes: none")
    require(report["page_complete"], "Inventory incomplete (more pages); no additional reads made")
    print("STAGE 7.7a BOUNDED BUDGET INVENTORY PASS (metadata only).")
    print("Budget scope/alerts, tag availability, project cost, currency conversion and owner approvals pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, EOFError, subprocess.SubprocessError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Private archive or AWS response error.",
              file=sys.stderr)
        sys.exit(1)
