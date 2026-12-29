"""Explicitly approved fresh Project 1 key-only plan/apply and disposable S3 proof.
No backend reconfiguration, state-object read/write, workload change, or auto-retry.
Never rerun after an uncertain mutation; inspect the private journal first.
"""
from decimal import Decimal, InvalidOperation
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

spec = importlib.util.spec_from_file_location("keyplan", Path(__file__).with_name("stage6-s3-state-key-plan.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
require = m.require
CEILING = Decimal("1500")
RESERVE = Decimal("50")
MAX_AGE = 900


def budget_guard(raw):
    require(re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,2})?", raw.strip()) is not None,
            "Current conservative INR cost unknown; do not authorize new spend")
    try:
        value = Decimal(raw.strip())
    except InvalidOperation as exc:
        raise ValueError("Invalid gross cost estimate") from exc
    require(0 <= value <= CEILING - RESERVE,
            "Less than INR 50 estimated headroom; stop before paid resources")
    return value


def saved_plan_guard(out, report):
    expected = m.native.complete_manifest(out)
    require("state-key.tfplan" in expected and "show.stdout" in expected and "results.json" in expected
            and json.loads((out / "results.json").read_text()) == report,
            "Fresh private plan evidence differs")
    require(0 <= time.time() - (out / "state-key.tfplan").stat().st_mtime <= MAX_AGE,
            "Fresh plan is older than 15 minutes; no apply")
    return expected


def post_state(before, after, plan, account):
    require(after.get("lineage") == before.get("lineage") and type(after.get("serial")) is int
            and after["serial"] > before["serial"], "Bootstrap lineage or serial differs")
    def rows(state):
        result = {}
        for row in state["resources"]:
            if row["mode"] != "managed":
                continue
            require(not row.get("module") and len(row["instances"]) == 1, "Unexpected managed state scope")
            instance = row["instances"][0]
            require(not instance.get("deposed") and not instance.get("status"), "Unexpected deposed/tainted instance")
            addr = row["type"] + "." + row["name"]
            if "index_key" in instance:
                require(type(instance["index_key"]) is int and instance["index_key"] == 0, "Unexpected indexed resource")
                addr += "[0]"
            require(addr not in result, "Duplicate state address")
            result[addr] = instance["attributes"]
        return result
    old, new = rows(before), rows(after)
    require(len(old) == 8 and set(new) == set(old) | {m.KEY}, "Post-apply state resource inventory differs")
    changes = {row["address"]: row["change"] for row in plan["resource_changes"] if row["mode"] == "managed"}
    for addr in old:
        require(new[addr] == changes[addr]["after"], "Existing bootstrap state differs from planned no-op value")
    k = new[m.KEY]
    arn = k["arn"]
    require(re.fullmatch(r"arn:aws:kms:us-east-1:" + account + r":key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", arn)
            and k["key_id"] == arn.rsplit("/", 1)[-1], "Unexpected new key identity")
    want = changes[m.KEY]["after"]
    require(all(k.get(f) == want.get(f) for f in ("description", "customer_master_key_spec", "key_usage",
                "is_enabled", "enable_key_rotation", "multi_region", "tags", "tags_all"))
            and m.native.policy_equal(k["policy"], want["policy"]), "Post-apply key settings differ")
    return arn


def verify_live_key(aws, arn, account, bucket, owner):
    k = aws("kms", "describe-key", "--key-id", arn)["KeyMetadata"]
    require(k.get("Arn") == arn and k.get("AWSAccountId") == account and k.get("Enabled") is True
            and k.get("KeyState") == "Enabled" and k.get("KeyManager") == "CUSTOMER"
            and k.get("KeySpec") == "SYMMETRIC_DEFAULT" and k.get("KeyUsage") == "ENCRYPT_DECRYPT"
            and k.get("MultiRegion") is False, "Live key metadata differs")
    rot = aws("kms", "get-key-rotation-status", "--key-id", arn)
    require(rot.get("KeyRotationEnabled") is True, "Live key rotation is not enabled")
    p = aws("kms", "get-key-policy", "--key-id", arn, "--policy-name", "default")
    require(m.native.policy_equal(json.loads(p["Policy"]), m.key_policy(account, bucket, owner)),
            "Live key policy differs")
    r = aws("kms", "list-resource-tags", "--key-id", arn)
    tags = r["Tags"]
    require(not r.get("Truncated") and len(tags) == 4 and
            {t["TagKey"]: t["TagValue"] for t in tags} == {
                "Name": "project1-terraform-state-key", "Purpose": "TerraformState",
                "Project": m.PROJECT, "ManagedBy": "Terraform"}, "Live key tags differ")


def apply_and_probe(*, out, repo, boot, state_path, backend, state_raw, backend_raw,
                    account, bucket, owner, env, tracked, decoded, report, gross):
    hashes = saved_plan_guard(out, report)
    print("Fresh plan: one key create, eight existing no-ops; no changes to the state bucket or workload.", flush=True)
    print("Owner-reported conservative cost:", gross, "INR; INR 50 reserved for near-term work, NOT a spending guarantee.")
    print("New key costs $1/month prorated plus usage. The existing workload continues billing.")
    print("Approve exact saved key creation, four KMS reads, one STS read, and two versioned disposable S3 encryption/decryption tests (object and bucket key contexts) and exact-version cleanup.")
    print("No real state-object data read/write, backend migration, service restart, old-key changes or Project 2 operations.")
    require(input("Type APPLY-PROJECT1-STATE-KEY to approve: ").strip() == "APPLY-PROJECT1-STATE-KEY",
            "Owner declined paid key creation")
    private = out.parent
    os.umask(0o077)
    ev = Path(tempfile.mkdtemp(prefix="stage6-s3-state-key-apply-", dir=private))
    print("Private apply evidence directory:", ev, flush=True)
    journal = {"plan_folder": out.name, "plan_sha256": hashes["state-key.tfplan"],
               "owner_estimate_inr": str(gross), "owner_ceiling_inr": str(CEILING),
               "near_term_reserve_inr": str(RESERVE), "apply_attempted": False, "apply_succeeded": False,
               "live_key_verified": False, "probes": [], "backend_changed": False,
               "state_object_written": False, "formal_acceptance": False}
    def save():
        (ev / "results.json").write_text(json.dumps(journal, indent=2) + "\n")
    def call(label, args, timeout=60):
        result = subprocess.run(args, cwd=repo, env=env, capture_output=True, timeout=timeout)
        (ev / (label + ".stdout")).write_bytes(result.stdout)
        (ev / (label + ".stderr")).write_bytes(result.stderr)
        require(result.returncode == 0, label + " failed; inspect private evidence before any retry")
        return result.stdout
    seq = 0
    def aws(service, operation, *args):
        nonlocal seq
        allowed = {"sts": {"get-caller-identity"}, "kms": {"describe-key", "get-key-rotation-status", "get-key-policy", "list-resource-tags"},
                   "s3api": {"put-object", "get-object", "delete-object"}}
        require(operation in allowed.get(service, set()), "Unexpected AWS operation")
        seq += 1
        require(seq <= 11, "Unexpected direct API count")
        raw = call(f"{seq:02d}-{service}-{operation}", ["aws", service, operation, *args,
                  "--region", m.REGION, "--output", "json", "--no-cli-pager", "--no-paginate",
                  "--cli-connect-timeout", "10", "--cli-read-timeout", "20"])
        return json.loads(raw) if raw.strip() else {}
    save()
    try:
        require(saved_plan_guard(out, report) == hashes and state_path.read_bytes() == state_raw
                and backend.read_bytes() == backend_raw, "Plan, bootstrap state or backend changed before apply")
        require(call("git-branch", ["git", "branch", "--show-current"]).strip() == b"feature/terraform-docker-automation"
                and not call("git-status", ["git", "status", "--porcelain"]).strip(), "Unexpected branch or dirty tree")
        m.source_guard(boot, tracked)
        # Generate input skeleton locally: ensure the installed AWS CLI supports the conditional put and bucket-key flags before creation.
        model = json.loads(call("put-object-cli-model", ["aws", "s3api", "put-object", "--generate-cli-skeleton", "input", "--no-cli-pager"]))
        require({"IfNoneMatch", "BucketKeyEnabled", "ExpectedBucketOwner", "SSEKMSKeyId"} <= set(model),
                "Installed AWS CLI lacks required safe conditional S3 probe options")
        identity = aws("sts", "get-caller-identity")
        require(m.ready.identity_type(identity, account) == "IAM_USER" and identity["Arn"] == owner,
                "Current caller differs from exact fresh plan")
        require(state_path.read_bytes() == state_raw and backend.read_bytes() == backend_raw
                and saved_plan_guard(out, report) == hashes, "Pre-apply inputs changed")
        m.source_guard(boot, tracked)
        # Backup stays private outside the git tree. Terraform also writes its local backup.
        (ev / "bootstrap-before.tfstate").write_bytes(state_raw)
        journal["apply_attempted"] = True; save()
        call("terraform-apply", ["terraform", "-chdir=" + str(boot), "apply", "-input=false", "-no-color",
             "-lock-timeout=60s", str(out / "state-key.tfplan")], timeout=360)
        journal["apply_succeeded"] = True; save()
        after = state_path.read_bytes()
        (ev / "bootstrap-after.tfstate").write_bytes(after)
        require(backend.read_bytes() == backend_raw, "Workload backend metadata changed")
        arn = post_state(json.loads(state_raw), json.loads(after), decoded, account)
        verify_live_key(aws, arn, account, bucket, owner)
        journal["live_key_verified"] = True; save()
        print("Dedicated state KMS key created and exact metadata, rotation, policy and tags verified.", flush=True)

        for bucket_key in (False, True):
            key = "project1/workload/.kms-probe/" + uuid.uuid4().hex + ".txt"
            payload = ev / ("probe-payload-" + str(bucket_key) + ".txt")
            payload.write_text("Project 1 disposable KMS proof " + uuid.uuid4().hex + "\n")
            probe = {"key": key, "bucket_key_enabled": bucket_key, "put_attempted": True,
                     "get_verified": False, "delete_attempted": False, "deleted": False}
            journal["probes"].append(probe); save()
            target = ("--bucket", bucket, "--key", key, "--expected-bucket-owner", account)
            p = aws("s3api", "put-object", *target, "--body", str(payload), "--if-none-match", "*",
                    "--server-side-encryption", "aws:kms", "--ssekms-key-id", arn,
                    "--bucket-key-enabled" if bucket_key else "--no-bucket-key-enabled")
            version = p.get("VersionId")
            require(isinstance(version, str) and version not in ("", "null"), "Probe version not known; no deletion")
            probe["version"] = version; save()
            require(p.get("ServerSideEncryption") == "aws:kms" and p.get("SSEKMSKeyId") == arn
                    and p.get("BucketKeyEnabled", False) is bucket_key, "Probe encryption/context differs")
            readback = ev / ("probe-readback-" + str(bucket_key) + ".txt")
            g = aws("s3api", "get-object", *target, "--version-id", version, str(readback))
            require(g.get("VersionId") == version and g.get("ServerSideEncryption") == "aws:kms"
                    and g.get("SSEKMSKeyId") == arn and g.get("BucketKeyEnabled", False) is bucket_key
                    and readback.read_bytes() == payload.read_bytes(), "Exact version decryption proof differs")
            probe["get_verified"] = True; save()
            probe["delete_attempted"] = True; save()
            d = aws("s3api", "delete-object", *target, "--version-id", version)
            require(d.get("VersionId") == version and not d.get("DeleteMarker"), "Probe exact-version deletion not confirmed")
            probe["deleted"] = True; save()
        require(state_path.read_bytes() == after and backend.read_bytes() == backend_raw,
                "State/backend metadata changed during probe")
        m.source_guard(boot, tracked)
        print("Both disposable Project 1 S3 objects encrypted/decrypted with the same key (object and bucket-key contexts); exact versions removed.", flush=True)
        print("STATE KEY + DISPOSABLE S3 PERMISSION PROOF PASS. Actual Terraform backend and state object NOT migrated yet.", flush=True)
        print("Keep the private approved-inputs.tfvars.json for subsequent bootstrap plans. Do not run ordinary bootstrap apply without the approved operator input.")
    finally:
        journal["direct_aws_calls"] = seq
        journal["observed_at_utc"] = datetime.now(timezone.utc).isoformat()
        save()
        (ev / "checksums.txt").write_text("".join(m.sha(f.read_bytes())+"  "+f.name+"\n"
                     for f in sorted(ev.iterdir()) if f.is_file() and f.name != "checksums.txt"))


def main():
    print("Stage 6 new key and disposable object proof. Owner-approved INR 1,500 total includes prior charges.")
    print("Use a conservative updated project gross INR estimate including known untagged usage, tax and allowance for delay.")
    print("If you cannot estimate confidently, type UNKNOWN. No paid key will be created. INR 50 is a near-term reserve, not a hard limit.")
    try:
        gross = budget_guard(input("Conservative total project cost so far (INR or UNKNOWN): "))
    except ValueError as exc:
        print("BUDGET HOLD:", str(exc), "; no plan, AWS calls, or changes.", file=sys.stderr)
        sys.exit(1)
    m.main(apply_hook=lambda **ctx: apply_and_probe(**ctx, gross=gross))

if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, IndexError, OSError, EOFError, subprocess.SubprocessError) as exc:
        print("STOP:", str(exc) if type(exc) is ValueError else type(exc).__name__,
              "; check private journal before retry. Do not assume there were no mutations.", file=sys.stderr)
        sys.exit(1)
