"""Release transport, authoritative recovery and offline acceptance rehearsal."""
from datetime import timedelta
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from clouddr.db import timestamp, utc_now
from clouddr.fixtures import generate_fixtures
from clouddr.web import create_app
from clouddr.workflow import Refusal
from test_storage import MemoryS3
from tools import live_s3_acceptance, local_demo_fixture


class ReleaseSecurityTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory(prefix="clouddr-release-test-")
        self.addCleanup(root.cleanup)
        self.settings = {"DATA_DIR": Path(root.name) / "runtime", "MODE": "demo", "STORE": "local",
                         "SECRET_KEY": "temporary-release-test-placeholder", "TESTING": True,
                         "REQUIRE_HTTPS": True, "SESSION_COOKIE_SECURE": True}

    def test_hosted_transport_fails_closed_and_sets_secure_cookie(self):
        with self.assertRaisesRegex(ValueError, "requires secure session cookies"):
            create_app(self.settings | {"SESSION_COOKIE_SECURE": False})
        client = create_app(self.settings).test_client()
        http = client.get("/login", headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(http.status_code, 400)
        self.assertNotIn("Set-Cookie", http.headers)
        response = client.get("/login", base_url="https://localhost")
        self.assertEqual(response.status_code, 200)
        cookie = response.headers["Set-Cookie"]
        for option in ("Secure", "HttpOnly", "SameSite=Strict"):
            self.assertIn(option, cookie)
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_staging_refuses_inconsistent_authority(self):
        app = create_app(self.settings)
        service = app.extensions["clouddr"]
        generate_fixtures(service.runtime.sources)
        service.backup("mumbai", "operator-review")
        instant = timestamp(utc_now())
        incident = service.incident("mumbai", "accidental_loss", instant, instant, "operator-review")
        plan = service.assess("mumbai", incident["id"], "operator-review")
        with service.db.write() as conn:
            conn.execute("UPDATE plans SET decision='NO_SAFE_RECOVERY_POINT' WHERE id=?", (plan["id"],))
        with self.assertRaises(Refusal):
            service.stage(plan["id"], "operator-review")
        self.assertEqual(service.get_plan(plan["id"])["state"], "STALE")
        self.assertEqual(list(service.runtime.staging.iterdir()), [])

    def test_recording_fixture_changes_only_the_initialized_disposable_demo(self):
        service = create_app(self.settings).extensions["clouddr"]
        generate_fixtures(service.runtime.sources)
        local_demo_fixture.prepare(service.runtime.root, "before")
        for age in (20, 3):
            with patch("clouddr.workflow.timestamp", return_value=timestamp(utc_now() - timedelta(minutes=age))):
                service.backup("mumbai", "demo-fixture")
        local_demo_fixture.prepare(service.runtime.root, "after")
        self.assertEqual(len(list((service.runtime.sources / "mumbai/training-notes").glob("*.csv"))), 13)
        ordinary = self.settings["DATA_DIR"].with_name("ordinary")
        create_app(self.settings | {"MODE": "local", "DATA_DIR": ordinary})
        with self.assertRaisesRegex(ValueError, "local demo runtime"):
            local_demo_fixture.prepare(ordinary, "before")


class OfflineVerifier:
    def __init__(self, runtime, scope):
        self.runtime = runtime
        self.scope = scope
        self.read_count = 0

    def get_bucket_location(self, **owner):
        assert owner == self.scope.owner
        return {"LocationConstraint": None}

    def get_bucket_versioning(self, **owner):
        assert owner == self.scope.owner
        return {"Status": "Enabled"}

    def get_bucket_encryption(self, **owner):
        assert owner == self.scope.owner
        return {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
        ]}}

    def get_public_access_block(self, **owner):
        assert owner == self.scope.owner
        return {"PublicAccessBlockConfiguration": dict.fromkeys(
            ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True
        )}

    def get_bucket_ownership_controls(self, **owner):
        assert owner == self.scope.owner
        return {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}

    def get_paginator(self, operation):
        assert operation == "list_object_versions"
        return self

    def paginate(self, *, Bucket, ExpectedBucketOwner, Prefix):
        assert {"Bucket": Bucket, "ExpectedBucketOwner": ExpectedBucketOwner} == self.scope.owner
        return self.runtime.paginate(Bucket=Bucket, Prefix=Prefix)

    def get_object(self, *, ExpectedBucketOwner, **kwargs):
        assert ExpectedBucketOwner == self.scope.account
        self.read_count += 1
        return {**self.runtime.get_object(**kwargs), "ServerSideEncryption": "AES256"}


class AcceptanceProcedureTests(unittest.TestCase):
    scope = live_s3_acceptance.Scope("111111111111", "offline-bucket", "us-east-1",
                                     "clouddr-demo/acceptance-aaaaaaaaaaaaaaaa",
                                     "arn:aws:sts::111111111111:assumed-role/workload/test",
                                     "arn:aws:sts::111111111111:assumed-role/verifier/test")

    def test_default_entry_point_refuses_to_make_cloud_calls(self):
        args = Mock(execute_live=False)
        with patch.object(live_s3_acceptance, "arguments", return_value=(args, self.scope)):
            with self.assertRaisesRegex(SystemExit, "No AWS calls were made"):
                live_s3_acceptance.main()

    def test_wrong_caller_and_incomplete_bucket_fail_before_capture(self):
        sts = Mock()
        sts.get_caller_identity.return_value = {"Account": self.scope.account, "Arn": self.scope.verifier_arn}
        with self.assertRaisesRegex(RuntimeError, "differs"):
            live_s3_acceptance.check_identity(sts, self.scope, self.scope.runtime_arn)
        runtime = MemoryS3()
        verifier = OfflineVerifier(runtime, self.scope)
        with patch.object(verifier, "get_bucket_versioning", return_value={"Status": "Suspended"}):
            with self.assertRaisesRegex(RuntimeError, "Versioning"):
                live_s3_acceptance.bucket_preflight(verifier, self.scope)
        self.assertEqual(runtime.objects, {})

    def test_complete_s3_procedure_against_distinct_offline_clients(self):
        runtime = MemoryS3()
        verifier = OfflineVerifier(runtime, self.scope)
        result = live_s3_acceptance.exercise(
            self.scope, runtime, verifier, lambda: ("disposable_admin_test_pass", "disposable_other_test_pass"),
            lambda plan: "disposable_other_test_pass",
        )
        self.assertGreater(verifier.read_count, 2)
        self.assertTrue(result["report"]["hash_verified"])
        self.assertEqual(result["report"]["files"], 7)
        self.assertTrue(result["invalid_source_rejected"])
        self.assertTrue(result["same_account_approval_denied"])
        self.assertTrue(result["before_approval_restore_denied"])
        self.assertTrue(result["replay_verified"])
