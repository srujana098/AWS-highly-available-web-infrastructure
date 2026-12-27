"""Pure release guards; no network, AWS or Docker calls."""
import datetime as dt
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / "release" / "release.py"
spec = importlib.util.spec_from_file_location("project1_release", path)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

D = "sha256:" + "a" * 64
NOW = dt.datetime(2026, 12, 26, tzinfo=dt.timezone.utc)


def image(digest, date, tag):
    return {"imageDigest": digest, "imagePushedAt": date, "imageTags": [tag]}


def scan(counts, age=0, status="COMPLETE"):
    return {"imageId": {"imageDigest": D}, "imageScanStatus": {"status": status},
            "imageScanFindings": {"findingSeverityCounts": counts,
                                  "imageScanCompletedAt": (NOW - dt.timedelta(seconds=age)).isoformat()}}


class ReleaseGuardTests(unittest.TestCase):
    def service_fixture(self, breaker):
        return {
            "status": "ACTIVE", "launchType": "FARGATE", "desiredCount": 2,
            "deploymentController": {"type": "ECS"},
            "deploymentConfiguration": {
                "minimumHealthyPercent": 100, "maximumPercent": 200,
                "deploymentCircuitBreaker": breaker,
            },
            "networkConfiguration": {"awsvpcConfiguration": {"assignPublicIp": "DISABLED"}},
            "loadBalancers": [{"containerName": "apache", "containerPort": 8080}],
        }

    def test_breaker_accepts_minimal_and_extended_aws_responses(self):
        for extra in ({}, {"resetOnHealthyTask": True},
                      {"resetOnHealthyTask": True, "thresholdConfiguration": {
                          "type": "BOUNDED_PERCENT", "value": 50}}):
            with self.subTest(extra=extra):
                release.safe_service(self.service_fixture(
                    {"enable": True, "rollback": True, **extra}))

    def test_breaker_requires_both_flags_even_with_extra_fields(self):
        for flag in ("enable", "rollback"):
            for bad in (False, None, 1, "true", "false", "missing"):
                breaker = {"enable": True, "rollback": True, "resetOnHealthyTask": True}
                if bad == "missing":
                    del breaker[flag]
                else:
                    breaker[flag] = bad
                with self.subTest(flag=flag, bad=bad), self.assertRaises(release.Blocked):
                    release.safe_service(self.service_fixture(breaker))

    def test_breaker_missing_or_malformed_blocks(self):
        for breaker in (None, [], "enabled", {}):
            with self.subTest(breaker=breaker), self.assertRaises(release.Blocked):
                release.safe_service(self.service_fixture(breaker))
        s = self.service_fixture(None)
        del s["deploymentConfiguration"]["deploymentCircuitBreaker"]
        with self.assertRaises(release.Blocked):
            release.safe_service(s)

    def test_scan_clean(self):
        self.assertTrue(release.scan_status(scan({"LOW": 1}), D, NOW))

    def test_scan_high_critical_blocked(self):
        for severity in ("HIGH", "CRITICAL"):
            with self.subTest(severity=severity), self.assertRaises(release.Blocked):
                release.scan_status(scan({severity: 1}), D, NOW)

    def test_missing_counts_blocked(self):
        with self.assertRaises(release.Blocked):
            release.scan_status(scan(None), D, NOW)

    def test_stale_scan_blocked(self):
        with self.assertRaises(release.Blocked):
            release.scan_status(scan({}, age=86401), D, NOW)

    def test_scan_pending(self):
        self.assertFalse(release.scan_status(scan({}, status="IN_PROGRESS"), D, NOW))

    def test_wrong_digest_blocked(self):
        with self.assertRaises(release.Blocked):
            release.scan_status(scan({}), "sha256:" + "b" * 64, NOW)

    def test_failed_scan_blocked(self):
        with self.assertRaises(release.Blocked):
            release.scan_status(scan({}, status="FAILED"), D, NOW)

    def test_retention(self):
        images = [image(D, "2026-12-20T00:00:00Z", "release-original")]
        for i in range(3):
            images.append(image(str(i), "2026-12-21T00:00:00Z", f"release-{i}"))
        release.retention_guard(images, {D}, "release-new")
        images.append(image("extra", "2026-12-22T00:00:00Z", "release-extra"))
        with self.assertRaises(release.Blocked):
            release.retention_guard(images, {D}, "release-new")

    def test_tag_reuse_blocked(self):
        with self.assertRaises(release.Blocked):
            release.retention_guard([image(D, "2026-12-20T00:00:00Z", "release-old")],
                                    {D}, "release-old")

    def test_missing_protected_digest_blocked(self):
        with self.assertRaises(release.Blocked):
            release.retention_guard([], {D}, "release-new")

    def test_revision_image_only(self):
        old = {"taskDefinitionArn": "old", "revision": 1, "family": "project1-secure-apache",
               "containerDefinitions": [{"image": "old-image", "user": "65534:65534"}]}
        new = {"taskDefinitionArn": "new", "revision": 4, "family": "project1-secure-apache",
               "containerDefinitions": [{"image": "new-image", "user": "65534:65534"}]}
        release.verify_revision(old, new, "new-image")
        self.assertEqual(old["containerDefinitions"][0]["image"], "old-image")
        new["containerDefinitions"][0]["user"] = "0"
        with self.assertRaises(release.Blocked):
            release.verify_revision(old, new, "new-image")

    def test_stable_only_completed_revision(self):
        s = {"taskDefinition": "old", "desiredCount": 2, "runningCount": 2,
             "pendingCount": 0, "deployments": [{"taskDefinition": "old", "rolloutState": "COMPLETED"}]}
        self.assertTrue(release.stable(s, "old"))
        self.assertFalse(release.stable(s, "new"))
        s["deployments"][0]["rolloutState"] = "IN_PROGRESS"
        self.assertFalse(release.stable(s, "old"))


if __name__ == "__main__":
    unittest.main()
