"""Inventory named, private project evidence. No AWS calls or file mutations."""
from pathlib import Path

EVIDENCE = {
    "Stage 3": [
        "checkov-final-pTNW3V", "bug022-retest-6hIerD", "final-drift-aXDSRo",
        "network-audit-RkSssf", "iam-audit-AWvHvZ", "certificate-final-Zr3jsR",
        "runtime-verify-RTDTcI", "waf-retest-b4pMdD", "infra-logs-bmuNam",
        "bug022-regression-CccgMy", "stage3-final-mKfUiz",
    ],
    "Stage 4": [
        "stage4-scaling-final-frF833", "stage4-delayed-cpu-H76QLD",
        "stage4-automatic-rollback-ivUxz5", "stage4-self-healing-jhkEue",
        "stage4-checkov-rqYBCB", "stage4-final-audit-k1pbvm",
        "stage4-final-cleanup-l2AXbF",
    ],
    "Stage 5": ["stage5-preflight-2IDQJO", "stage5-iam-plan-psvTYN",
                "stage5-post-release-wi5uujns"],
    "Stage 6 plan (not apply)": ["stage6-iam-plan-6qtwv5h4"],
}


def main():
    home = Path.home()
    roots = [home / ".local/share/project1-security", home,
             home / "project1-plan-fQHspC", Path("/tmp")]
    found_count = 0
    total = 0
    print("=== PROJECT 1 PRIVATE EVIDENCE INVENTORY ===")
    print("Stages 0–2: detailed raw evidence directory references need reconciliation.")
    for stage, names in EVIDENCE.items():
        print("\n" + stage)
        for name in names:
            total += 1
            found = [root / name for root in roots if (root / name).is_dir()]
            label = "FOUND" if len(found) == 1 else ("MULTIPLE" if found else "NOT FOUND")
            found_count += bool(found)
            print(f"{name}: {label}")
    print(f"\nEvidence directory names located: {found_count}/{total}")
    print("Inventory only; no claim that located files prove acceptance.")
    print("No AWS calls. No files modified. Share this summary only.")


if __name__ == "__main__":
    main()
