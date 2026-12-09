"""Offline acceptance checks through the real Flask boundary."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from io import BytesIO
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError

from werkzeug.security import generate_password_hash

from clouddr.db import decode, encode, parse_utc, timestamp, utc_now
from clouddr.fixtures import BRANCHES, generate_fixtures
from clouddr.storage import stage_backup
from clouddr.web import OVERVIEW_TELEMETRY_SAMPLES, create_app
from test_storage import MemoryS3


PASSWORD = "A test-only disposable password"
PLAN_KEY = "restore-test-0001"


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = generate_password_hash(PASSWORD)
        cls.sites = {
            "operator": "operator", "approver": "approver", "viewer": "viewer",
            "admin": "admin", "supervisor": "admin",
        }

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "runtime"
        self.mode = "local"
        self.app = self.build()
        self.service = self.app.extensions["clouddr"]
        generate_fixtures(self.service.runtime.sources)
        with self.service.db.write() as conn:
            conn.executemany("INSERT INTO users VALUES (?,?,?)",
                             [(name, self.password_hash, role) for name, role in self.sites.items()])
        self.operator = self.login("operator")
        self.approver = self.login("approver")

    def build(self, **extra):
        return create_app({"TESTING": True, "SECRET_KEY": "disposable-test-key-" * 4,
                           "DATA_DIR": str(self.root), "MODE": self.mode, "STORE": "local", **extra})

    def login(self, username, app=None):
        client = (app or self.app).test_client()
        form = client.get("/login")
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', form.text)[1]
        result = client.post("/login", data={"username": username, "password": PASSWORD, "csrf_token": csrf})
        self.assertEqual(result.status_code, 302, result.text)
        return client

    def post(self, client, path, data=None, key=None, expected=200, *, with_csrf=True):
        with client.session_transaction() as session:
            headers = {"X-CSRF-Token": session["csrf_token"]} if with_csrf else {}
        if key:
            headers["Idempotency-Key"] = key
        result = client.post(path, json={} if data is None else data, headers=headers)
        self.assertEqual(result.status_code, expected, result.text)
        return result.json

    def backup(self, branch="mumbai", key=None):
        return self.post(self.operator, "/api/backups", {"branch": branch}, key=key, expected=201)["backup"]

    def incident(self, branch="mumbai", kind="accidental_loss", earliest=None, latest=None):
        now = timestamp()
        result = self.post(self.operator, "/api/incidents", {
            "branch": branch, "kind": kind, "earliest_at": earliest or now, "latest_at": latest or now,
        }, expected=201)
        return result["incident"]

    def assess(self, opened):
        return self.post(self.operator, "/api/plans", {
            "branch": opened["branch"], "incident_id": opened["id"],
        }, expected=201)["plan"]

    def planned(self):
        point = self.backup()
        opened = self.incident()
        plan = self.assess(opened)
        self.assertEqual(plan["selected_backup_id"], point["id"])
        return plan, opened

    def staged(self, plan, actor=None):
        return self.post(actor or self.operator, f"/api/plans/{plan['id']}/stage")["plan"]

    def approved(self, plan, actor=None):
        response = self.post(actor or self.approver, f"/api/plans/{plan['id']}/approve")
        return response["plan"]

    def restored(self, plan, actor=None, key=PLAN_KEY):
        return self.post(actor or self.operator, f"/api/plans/{plan['id']}/restore", key=key)["plan"]

    def verify_output(self, plan):
        runtime = self.service.runtime
        source = runtime.sources / plan["branch"]
        target = runtime.restored / plan["target"]
        expected_files = sorted(p.relative_to(source) for p in source.rglob("*") if p.is_file())
        self.assertEqual(expected_files, sorted(p.relative_to(target) for p in target.rglob("*") if p.is_file()))
        self.assertEqual(len(expected_files), plan["report"]["files"])
        for file in expected_files:
            self.assertEqual((source / file).read_bytes(), (target / file).read_bytes())
        self.assertTrue(plan["report"]["hash_verified"])

    def test_secure_round_trip_and_idempotent_execute(self):
        plan, _ = self.planned()
        self.assertEqual(plan["decision"], "SAFE_TO_RECOVER")
        self.assertTrue(plan["details"]["requires_approval"])
        endpoint = f"/api/plans/{plan['id']}/restore"
        self.post(self.operator, endpoint, key=PLAN_KEY, expected=409)
        self.assertEqual(list(self.service.runtime.restored.iterdir()), [])
        staged = self.staged(plan)
        self.assertEqual(staged["state"], "STAGED")
        self.assertEqual(list(self.service.runtime.restored.iterdir()), [])
        result = self.approved(staged)
        self.assertEqual(result["approval"]["actor"], "approver")
        restored = self.restored(result)
        self.assertEqual(restored["state"], "RESTORED")
        self.verify_output(restored)
        self.assertEqual(restored["report"], self.restored(result)["report"])
        self.post(self.operator, endpoint, key="restore-test-0002", expected=409)
        self.assertEqual(self.service.db.one(
            "SELECT COUNT(*) n FROM audit WHERE action='RECOVERY_VERIFIED'")["n"], 1)

    def test_auth_roles_csrf_form_and_gets_do_not_mutate_app_state(self):
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get("/api/state").status_code, 401)
        self.assertEqual(anonymous.post("/api/backups", json={"branch": "mumbai"}).status_code, 401)
        self.post(self.operator, "/api/backups", {"branch": "mumbai"}, expected=403, with_csrf=False)
        viewer = self.login("viewer")
        self.post(viewer, "/api/backups", {"branch": "mumbai"}, expected=403)
        self.post(self.operator, "/api/backups", {"branch": "regional"}, expected=400)
        self.post(self.operator, "/api/demo/reset", expected=404)
        plan, _ = self.planned()
        old_rows = {table: self.service.db.one(f"SELECT COUNT(*) n FROM {table}")["n"]
                    for table in ("telemetry", "backups", "plans", "audit")}
        urls = ["/", "/risk-analysis", "/ai-detection", "/recovery", "/recovery-results",
                "/api/state", "/api/state?view=overview", f"/api/plans/{plan['id']}", "/api/alerts"]
        for _ in range(2):
            for url in urls:
                response = self.operator.get(url)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        for table, count in old_rows.items():
            self.assertEqual(self.service.db.one(f"SELECT COUNT(*) n FROM {table}")["n"], count)
        self.assertEqual(list(self.service.runtime.pending.iterdir()), [])

    def test_overview_counts_full_catalog_and_returns_bounded_saved_host_history(self):
        url = "/api/state?view=overview"
        self.assertEqual(self.app.test_client().get(url).status_code, 401)
        self.assertNotIn("overview", self.approver.get("/api/state").json)
        now = utc_now()
        times = [timestamp(now - timedelta(minutes=90 - index)) for index in range(20)]
        with self.service.db.write() as conn:
            conn.executemany(
                "INSERT INTO backups (id,branch,captured_at,size,manifest,digest,provider,status) VALUES (?,?,?,?,?,?,?,?)",
                [(str(index), "mumbai", timestamp(now), 1, "{}", "fixture", "local",
                  "QUARANTINED" if index == 0 else "AVAILABLE") for index in range(55)],
            )
            conn.executemany(
                "INSERT INTO telemetry (branch,observed_at,source,details,snapshot) VALUES (?,?,?,?,?)",
                [("mumbai", observed, "test", encode({"risk_level": "LOW", "risk_score": 0,
                    "system": {"cpu_percent": 0, "memory_percent": index}}), "null")
                 for index, observed in enumerate(times)],
            )
        response = self.approver.get(url)
        self.assertEqual(response.status_code, 200)
        state = response.json
        self.assertEqual(len(state["backups"]), 50)
        self.assertEqual(state["telemetry"][0]["observed_status"], "STALE")
        overview = state["overview"]
        self.assertEqual(overview["backup_counts"], {b: 55 if b == "mumbai" else 0 for b in BRANCHES})
        history = overview["telemetry"]["mumbai"]
        self.assertEqual(len(history), OVERVIEW_TELEMETRY_SAMPLES)
        self.assertEqual([sample["observed_at"] for sample in history], times[-OVERVIEW_TELEMETRY_SAMPLES:][::-1])
        self.assertEqual(history[0], {"observed_at": times[-1], "cpu_percent": 0, "memory_percent": 19,
                                     "disk_percent": None})
        self.assertEqual(overview["telemetry"]["delhi"], [])

    def test_logout_revokes_session_and_failed_authentication_is_recorded(self):
        anonymous = self.app.test_client()
        form = anonymous.get("/login")
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', form.text)[1]
        denied = anonymous.post("/login", data={
            "username": "operator", "password": "wrong test password", "csrf_token": csrf,
        })
        self.assertEqual(denied.status_code, 401)
        self.assertIsNotNone(self.service.db.one("SELECT id FROM audit WHERE action='LOGIN_FAILED'"))
        stale_cookie = self.operator.get_cookie("session").value
        with self.operator.session_transaction() as session:
            logout = self.operator.post("/logout", data={"csrf_token": session["csrf_token"]})
        self.assertEqual(logout.status_code, 302)
        self.operator.set_cookie("session", stale_cookie)
        self.assertEqual(self.operator.get("/api/state").status_code, 401)

    def test_approval_requires_a_different_human_and_exact_signature(self):
        admin = self.login("admin")
        plan, _ = self.planned()
        self.staged(plan, admin)
        endpoint = f"/api/plans/{plan['id']}/approve"
        self.post(admin, endpoint, expected=403)
        self.post(self.operator, endpoint, expected=403)
        supervisor = self.login("supervisor")
        approved = self.approved(plan, supervisor)
        restore_endpoint = f"/api/plans/{plan['id']}/restore"
        self.post(supervisor, restore_endpoint, expected=403, key=PLAN_KEY)
        with self.service.db.write() as conn:
            approval = dict(approved["approval"], expires_at=timestamp(utc_now() - timedelta(minutes=1)))
            conn.execute("UPDATE plans SET approval=? WHERE id=?", (encode(approval), plan["id"]))
        self.post(admin, restore_endpoint, expected=409, key=PLAN_KEY)
        self.assertEqual(list(self.service.runtime.restored.iterdir()), [])
        self.approved(plan, supervisor)
        with self.service.db.write() as conn:
            conn.execute("UPDATE plans SET target=? WHERE id=?", ("mumbai/changed-plan", plan["id"]))
        self.post(admin, restore_endpoint, expected=409, key=PLAN_KEY)
        self.assertEqual(list(self.service.runtime.restored.iterdir()), [])

    def test_incident_revision_invalidates_approval(self):
        plan, opened = self.planned()
        self.staged(plan)
        self.approved(plan)
        when = timestamp()
        self.post(self.operator, f"/api/incidents/{opened['id']}/revise", {"earliest_at": when, "latest_at": when})
        self.post(self.operator, f"/api/plans/{plan['id']}/restore", key=PLAN_KEY, expected=409)
        refreshed = self.service.get_plan(plan["id"])
        self.assertIsNone(refreshed["approval"])
        self.assertEqual(refreshed["state"], "STALE")

    def test_logical_agent_attestation_revokes_approval_and_changes_policy(self):
        plan, opened = self.planned()
        self.staged(plan)
        self.approved(plan)
        self.service.attest_agent("Recovery Execution Agent", "COMPROMISED", "local-admin-cli", score=20)
        self.assertEqual(self.service.get_plan(plan["id"])["state"], "STALE")
        isolated = self.assess(opened)
        self.assertEqual(isolated["decision"], "ISOLATE_COMPROMISED_AGENT")
        self.assertEqual(isolated["details"]["agent_scores"]["Recovery Execution Agent"], 20)
        self.post(self.operator, f"/api/plans/{isolated['id']}/restore", key=PLAN_KEY, expected=409)
        alerts = self.operator.get("/api/alerts").json
        self.assertIn(isolated["id"], [p["id"] for p in alerts["blocked_plans"]])
        self.service.attest_agent("Recovery Verification Agent", "COMPROMISED", "local-admin-cli")
        self.assertEqual(self.assess(opened)["decision"], "EMERGENCY_CONTAINMENT")
        self.service.attest_agent("Recovery Verification Agent", "TRUSTED", "local-admin-cli", fallback_verified=True)
        alternate = self.assess(opened)
        self.assertEqual(alternate["decision"], "RECOVER_WITH_TRUSTED_AGENT")
        self.assertTrue(alternate["details"]["requires_approval"])
        self.post(self.operator, f"/api/plans/{alternate['id']}/restore", key=PLAN_KEY, expected=409)

    def test_damage_rejects_newest_and_older_gets_its_own_approval(self):
        older = self.backup()
        newest = self.backup()
        opened = self.incident()
        first = self.assess(opened)
        self.assertEqual(first["selected_backup_id"], newest["id"])
        self.staged(first)
        self.approved(first)
        with self.service.db.write() as conn:
            backup = conn.execute("SELECT manifest FROM backups WHERE id=?", (newest["id"],)).fetchone()
        path = decode(backup["manifest"])["files"][0]["path"]
        stored_file = self.service.runtime.objects / newest["id"] / path
        stored_file.chmod(0o600)
        stored_file.write_text("Harmless altered local test data")
        self.post(self.operator, f"/api/plans/{first['id']}/restore", key=PLAN_KEY, expected=422)
        second = self.assess(opened)
        self.assertEqual(second["decision"], "SELECT_ALTERNATIVE_RECOVERY_POINT")
        self.assertEqual(second["selected_backup_id"], older["id"])
        self.assertEqual(second["details"]["latest_backup_baseline_id"], newest["id"])
        self.post(self.operator, f"/api/plans/{second['id']}/restore", key=PLAN_KEY, expected=409)
        self.staged(second)
        self.approved(second)
        self.verify_output(self.restored(second))

    def test_blocked_branch_and_timezone_enforce_fail_closed(self):
        self.backup("chennai")
        opened = self.incident("mumbai")
        answer = self.assess(opened)
        self.assertEqual(answer["state"], "BLOCKED")
        for route, actor in (("stage", self.operator), ("approve", self.approver), ("restore", self.operator)):
            self.post(actor, f"/api/plans/{answer['id']}/{route}", key=PLAN_KEY, expected=409)
        self.post(self.operator, "/api/plans", {"branch": "chennai", "incident_id": opened["id"]}, expected=404)
        self.post(self.operator, "/api/incidents", {
            "branch": "delhi", "kind": "cyber", "earliest_at": "2026-01-02T04:00:00", "latest_at": timestamp(),
        }, expected=400)

    def test_concurrent_execute_creates_one_verified_record(self):
        plan, _ = self.planned()
        self.staged(plan)
        self.approved(plan)

        def execute():
            return self.service.restore(plan["id"], "operator", PLAN_KEY)["report"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = list(pool.map(lambda _: execute(), range(2)))
        self.assertEqual(first, second)
        self.assertEqual(self.service.db.one(
            "SELECT COUNT(*) n FROM audit WHERE action='RECOVERY_VERIFIED'")["n"], 1)

    def test_expired_approval_blocks_restore_and_different_approver_can_renew(self):
        plan, _ = self.planned()
        self.staged(plan)
        approved = self.approved(plan)
        expiry = parse_utc(approved["approval"]["expires_at"])
        self.assertAlmostEqual((expiry - parse_utc(approved["approval"]["recorded_at"])).total_seconds(), 900, delta=0.01)
        with patch("clouddr.workflow.utc_now", return_value=expiry):
            error = self.post(self.operator, f"/api/plans/{plan['id']}/restore", key=PLAN_KEY, expected=409)
            self.assertIn("Approval expired", error["error"])
            self.assertIsNone(self.service.db.one("SELECT id FROM audit WHERE action='RECOVERY_STARTED'"))
            self.post(self.operator, f"/api/plans/{plan['id']}/approve", expected=403)
            renewed = self.approved(plan)
            self.assertEqual(renewed["approval"]["actor"], "approver")
            self.assertEqual(renewed["approval"]["plan_digest"], approved["approval"]["plan_digest"])
            self.assertEqual(parse_utc(renewed["approval"]["expires_at"]), expiry + timedelta(minutes=15))
            self.verify_output(self.restored(renewed))

    def test_older_tab_csrf_token_is_rejected_after_sign_in_rotates_the_cookie(self):
        plan, _ = self.planned()
        self.staged(plan)
        self.approved(plan)
        with self.operator.session_transaction() as session:
            old_token = session["csrf_token"]
        response = self.operator.post("/login", data={"username": "operator", "password": PASSWORD,
                                                       "csrf_token": old_token})
        self.assertEqual(response.status_code, 302)
        with self.operator.session_transaction() as session:
            self.assertNotEqual(session["csrf_token"], old_token)
        refused = self.operator.post(f"/api/plans/{plan['id']}/restore", json={},
                                     headers={"X-CSRF-Token": old_token, "Idempotency-Key": PLAN_KEY})
        self.assertEqual(refused.status_code, 403)
        self.assertEqual(refused.json["code"], "INVALID_CSRF")
        self.assertIn("Reload this browser tab", refused.json["error"])
        self.assertIsNone(self.service.db.one("SELECT id FROM audit WHERE action='RECOVERY_STARTED'"))
        row = self.service.db.one("SELECT detail FROM audit WHERE action='CSRF_REJECTED'")
        self.assertEqual(decode(row["detail"]), {"endpoint": "restore", "reason": "mismatch"})
        self.verify_output(self.restored(plan))

    def test_restart_reconciles_interrupted_publish_without_reporting_invented_time(self):
        plan, _ = self.planned()
        self.staged(plan)
        plan = self.approved(plan)
        source = self.service.db.one("SELECT manifest FROM backups WHERE id=?", (plan["selected_backup_id"],))
        target = self.service.runtime.restored / plan["target"]
        target.parent.mkdir(mode=0o700)
        stage_backup(self.service.store, plan["selected_backup_id"], decode(source["manifest"]), target)
        with self.service.db.write() as conn:
            conn.execute("UPDATE plans SET state='RESTORING',restore_actor=?,restore_key=? WHERE id=?",
                         ("operator", PLAN_KEY, plan["id"]))
        new_app = self.build()
        state = new_app.extensions["clouddr"].get_plan(plan["id"])
        self.assertEqual(state["state"], "RESTORED")
        self.assertTrue(state["report"]["crash_reconciled"])
        self.assertIsNone(state["report"]["restore_seconds"])
        self.verify_output(state)

    def test_restart_refuses_unpublished_interrupted_restore(self):
        plan, _ = self.planned()
        self.staged(plan)
        self.approved(plan)
        with self.service.db.write() as conn:
            conn.execute("UPDATE plans SET state='RESTORING',restore_actor=?,restore_key=? WHERE id=?",
                         ("operator", PLAN_KEY, plan["id"]))
        state = self.build().extensions["clouddr"].get_plan(plan["id"])
        self.assertEqual(state["state"], "FAILED")
        self.assertIsNone(state["approval"])

    def test_explicit_collection_scheduling_and_bounded_csv(self):
        before = self.operator.get("/api/state").json
        self.assertEqual(before["telemetry"], [])
        self.assertFalse(before["backup_advice"]["mumbai"]["allowed"])
        system = {"source": "test-fixture", "status": "OBSERVED", "cpu_percent": 15,
                  "memory_percent": 35, "disk_percent": 40, "risk_score": 28.25}
        with patch("clouddr.telemetry._system", return_value=system):
            self.post(self.operator, "/api/monitor", {"branch": "mumbai"}, expected=201)
            observed = self.post(self.operator, "/api/monitor", {"branch": "mumbai"}, expected=201)["telemetry"]
        self.assertEqual(observed["details"]["files"]["status"], "OBSERVED")
        self.assertIn(observed["details"]["weather"]["status"], {"NOT_CONFIGURED", "UNAVAILABLE"})
        with patch.object(self.service, "backup_advice", return_value={"allowed": True}):
            backup = self.service.backup("mumbai", "test-scheduler", scheduled_interval=timedelta(minutes=10))
            self.assertEqual(backup["status"], "AVAILABLE")
            self.assertIsNone(self.service.backup("mumbai", "test-scheduler", scheduled_interval=timedelta(minutes=10)))
        self.assertEqual(self.backup("delhi", key="backup-test-0001"), self.backup("delhi", key="backup-test-0001"))
        with self.operator.session_transaction() as session:
            headers = {"X-CSRF-Token": session["csrf_token"]}
        content = b"volume,duration\n" + b"10,2\n" * 12
        csv_response = self.operator.post("/api/risk/csv", data={"cyber_csv": (BytesIO(content), "measurements.csv")},
                                          headers=headers)
        self.assertEqual(csv_response.status_code, 200, csv_response.text)
        self.assertEqual(csv_response.json["analysis"]["records"], 12)
        oversized = self.operator.post("/api/risk/csv", data=b" " * (1024 * 1024 + 1),
                                        content_type="multipart/form-data; boundary=local-test", headers=headers)
        self.assertEqual(oversized.status_code, 413)

    def test_recent_high_file_risk_holds_new_backups_and_records_reason(self):
        details = {"risk_level": "MEDIUM", "files": {"status": "OBSERVED", "risk_score": 75}}
        with self.service.db.write() as conn:
            conn.execute("INSERT INTO telemetry(branch,observed_at,source,details,snapshot) VALUES (?,?,?,?,?)",
                         ("mumbai", timestamp(), "synthetic-test", encode(details), "null"))
        self.assertFalse(self.operator.get("/api/state").json["backup_advice"]["mumbai"]["allowed"])
        self.post(self.operator, "/api/backups", {"branch": "mumbai"}, expected=409)
        self.assertIsNotNone(self.service.db.one("SELECT id FROM audit WHERE action='BACKUP_HELD_FOR_REVIEW'"))

    def test_weather_provenance_and_fallback_exclude_unavailable_weight(self):
        system = {"source": "test-host", "status": "OBSERVED", "risk_score": 40}
        with patch("clouddr.telemetry._system", return_value=system), patch("clouddr.telemetry.urlopen") as request:
            with patch.dict(os.environ, {"CLOUDDR_WEATHER_API_KEY": ""}):
                self.post(self.operator, "/api/monitor", {"branch": "mumbai"}, expected=201)
                missing = self.post(self.operator, "/api/monitor", {"branch": "mumbai"}, expected=201)["telemetry"]
            request.assert_not_called()
            self.assertEqual(missing["details"]["weather"], {"source": None, "status": "NOT_CONFIGURED"})
            self.assertEqual(missing["details"]["weight_coverage"], 0.75)
            self.assertEqual(missing["details"]["risk_score"], 16)

            with patch.dict(os.environ, {"CLOUDDR_WEATHER_API_KEY": "test-only-provider-key"}):
                request.return_value = BytesIO(b'{"current":{"wind_kph":20,"precip_mm":2}}')
                observed = self.post(self.operator, "/api/monitor", {"branch": "mumbai"}, expected=201)["telemetry"]
                self.assertTrue(request.call_args.args[0].startswith("https://api.weatherapi.com/v1/current.json?"))
                self.assertEqual(request.call_args.kwargs, {"timeout": 3})
                self.assertEqual(observed["details"]["weather"]["source"], "WeatherAPI")
                self.assertEqual(observed["details"]["weather"]["status"], "OBSERVED")
                self.assertEqual(observed["details"]["weight_coverage"], 1)
                self.assertEqual(observed["details"]["risk_score"], 18.5)

                request.side_effect = URLError("simulated provider outage")
                failed = self.post(self.operator, "/api/monitor", {"branch": "mumbai"}, expected=201)["telemetry"]
            self.assertEqual(failed["details"]["weather"], {"source": "WeatherAPI", "status": "UNAVAILABLE"})
            self.assertEqual(failed["details"]["weight_coverage"], 0.75)
            self.assertEqual(failed["details"]["risk_score"], 16)

        state = self.operator.get("/api/state").json
        self.assertEqual(state["telemetry"][0]["details"]["weather"], failed["details"]["weather"])
        self.assertTrue(any(event["actor"] == "operator" and event["subject"] == "mumbai"
                            and event["action"] == "TELEMETRY_COLLECTED" for event in state["audit"]))
        self.assertNotIn("test-only-provider-key", str(state))

    def test_expired_server_session_denies_reads_and_writes(self):
        with self.service.db.write() as conn:
            conn.execute("UPDATE sessions SET expires_at=? WHERE username=?",
                         (timestamp(utc_now() - timedelta(seconds=1)), "operator"))
        self.assertEqual(self.operator.get("/api/state").status_code, 401)
        refused = self.post(self.operator, "/api/monitor", {"branch": "mumbai"}, expected=401)
        self.assertEqual(refused["code"], "AUTHENTICATION_REQUIRED")
        self.assertIn("Sign in again", refused["error"])
        self.assertIn("Your sign-in session ended", self.operator.get("/recovery", follow_redirects=True).text)
        self.assertEqual(self.approver.get("/api/state").status_code, 200)

    def test_demo_is_runtime_bound_and_has_no_web_reset(self):
        with self.assertRaises(ValueError):
            self.build(MODE="demo")
        with self.assertRaises(ValueError):
            self.build(DATA_DIR=str(self.root.parent / "demo"), MODE="demo", STORE="s3",
                       S3_BUCKET="offline", S3_CLIENT=MemoryS3())
        self.assertEqual(set(self.operator.get("/api/state").json["branches"]), set(BRANCHES))

    def test_whole_s3_adapter_workflow_uses_offline_versioned_double(self):
        remote_root = self.root.parent / "s3"
        memory = MemoryS3()
        with patch("socket.socket.connect", side_effect=AssertionError("Cloud is disabled in tests")):
            remote = self.build(DATA_DIR=str(remote_root), STORE="s3", S3_BUCKET="synthetic-audit", S3_CLIENT=memory)
            service = remote.extensions["clouddr"]
            generate_fixtures(service.runtime.sources)
            with service.db.write() as conn:
                conn.executemany("INSERT INTO users VALUES (?,?,?)",
                                 [(name, self.password_hash, role) for name, role in self.sites.items()])
            self.app, self.service = remote, service
            self.operator, self.approver = self.login("operator"), self.login("approver")
            plan, _ = self.planned()
            self.staged(plan)
            self.approved(plan)
            final = self.restored(plan)
            self.verify_output(final)
            self.assertEqual(list(service.runtime.objects.iterdir()), [])
            keys = [key for _, key in memory.objects]
            self.assertEqual(len(keys), 8)
            self.assertTrue(all(key.startswith("clouddr/mumbai/") for key in keys))
            self.assertIn(f'clouddr/mumbai/_manifests/{final["selected_backup_id"]}/manifest.json', keys)

    def test_failed_remote_manifest_does_not_publish_catalog_point(self):
        memory = MemoryS3()
        memory.fail_on_key = "/manifest.json"
        with patch("socket.socket.connect", side_effect=AssertionError("Cloud is disabled in tests")):
            remote = self.build(DATA_DIR=str(self.root.parent / "s3"), STORE="s3",
                                S3_BUCKET="synthetic-audit", S3_CLIENT=memory)
            service = remote.extensions["clouddr"]
            generate_fixtures(service.runtime.sources)
            from clouddr.workflow import Refusal
            with self.assertRaises(Refusal):
                service.backup("mumbai", "testoperator")
            self.assertTrue(memory.objects)
            self.assertEqual(service.db.rows("SELECT id FROM backups"), [])
