"""Practice Files acceptance through Flask and the existing versioned-S3 double."""

from contextlib import ExitStack
from datetime import timedelta
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from clouddr.db import parse_utc, timestamp, utc_now
from clouddr.fixtures import generate_fixtures
from clouddr.web import create_app
from test_storage import MemoryS3


class PracticeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "runtime"
        self.s3 = MemoryS3()
        self.config = dict(TESTING=True, DATA_DIR=self.root, SECRET_KEY="practice-local-disposable-tests",
                           STORE="s3", S3_BUCKET="synthetic-bucket", S3_PREFIX="clouddr-demo", S3_CLIENT=self.s3,
                           FILE_MODEL="synthetic", PRACTICE_ENABLED=True,
                           PRACTICE_USERS={"studentop", "studentapprove", "studentviewer"})
        self.app = create_app(self.config)
        self.main = self.app.extensions["clouddr"]
        generate_fixtures(self.main.runtime.sources)
        self.password = "disposable practice test password"
        password_hash = generate_password_hash(self.password)
        with self.main.db.write() as db:
            db.executemany("INSERT INTO users VALUES (?,?,?)", [(name, password_hash, role) for name, role in
                           [("studentop", "operator"), ("studentapprove", "approver"),
                            ("anotherop", "operator"), ("studentviewer", "viewer")]])
        self.operator = self.login("studentop")
        self.approver = self.login("studentapprove")

    def login(self, name, app=None):
        client = (app or self.app).test_client()
        token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/login").text)[1]
        response = client.post("/login", data={"username": name, "password": self.password, "csrf_token": token})
        self.assertEqual(response.status_code, 302)
        return client

    def post(self, client, url, body=None, status=200, key="practice-test-123", csrf=True):
        with client.session_transaction() as session:
            headers = {"Idempotency-Key": key}
            if csrf:
                headers["X-CSRF-Token"] = session["csrf_token"]
        response = client.post(url, json=body or {}, headers=headers)
        self.assertEqual(response.status_code, status, response.json)
        return response.json

    def run_url(self):
        run = self.post(self.operator, "/api/practice", status=201)["run"]
        return "/api/practice/" + run["id"]

    def test_scope_permissions_csrf_caps_and_safe_text(self):
        run = self.run_url()
        self.assertIn("Practice Files", self.operator.get("/").text)
        self.assertEqual(self.app.test_client().get(run).status_code, 401)
        for username in ("anotherop", "studentviewer"):
            self.assertEqual(self.login(username).get(run).status_code, 403)
        self.post(self.approver, "/api/practice", status=403)
        self.post(self.approver, run + "/collect", status=403)
        initial = self.operator.get(run).json["files"]
        self.assertEqual(len(initial), 32)
        self.assertEqual(initial[0]["content"], "Synthetic routine reporting entry 0\n")
        data = {"name": "student-demo.txt", "content": "<script>alert(1)</script>", "expected": None}
        self.post(self.operator, run + "/edit", data, status=403, csrf=False)
        for name in ("../README.txt", "student-test.sh", "student-a/escape.txt", "note-00.txt"):
            self.post(self.operator, run + "/edit", dict(data, name=name), status=400)
        self.post(self.operator, run + "/edit", dict(data, content="é" * 1025), status=413)
        self.post(self.operator, run + "/edit", dict(data, content="bad\x00"), status=400)
        self.post(self.operator, run + "/edit", data)
        self.post(self.operator, run + "/edit", data, status=409)
        saved = next(file for file in self.operator.get(run).json["files"] if file["name"] == data["name"])
        self.assertEqual(saved["content"], data["content"])
        updated = dict(data, content="updated harmless note", expected=saved["sha256"])
        self.post(self.operator, run + "/edit", updated)
        self.post(self.operator, run + "/edit", updated, status=409)
        for index in range(7):
            self.post(self.operator, run + "/edit", dict(data, name=f"student-note-{index}.txt"))
        self.post(self.operator, run + "/edit", dict(data, name="student-over-limit.txt"), status=429)
        self.assertEqual(self.operator.get(run + "/manifest/" + "a" * 32).status_code, 404)
        self.assertEqual(self.main.db.rows("SELECT * FROM backups"), [])
        self.assertEqual(self.s3.objects, {})

    def test_real_detector_cutoff_staging_approval_and_exact_version_comparison(self):
        run = self.run_url()
        clock = [utc_now() - timedelta(minutes=20)]
        seed = (self.main.runtime.sources / "hyderabad" / "README.txt").read_bytes()
        with ExitStack() as stack:
            stack.enter_context(patch("clouddr.telemetry._system", return_value={
                "source": "isolated-test-system", "status": "OBSERVED", "risk_score": 10,
                "cpu_percent": 8, "memory_percent": 40, "disk_percent": 45,
            }))
            # Compress elapsed time in the offline harness only. The app accepts no onset from the practice client.
            for module in ["practice", "workflow", "telemetry"]:
                stack.enter_context(patch(f"clouddr.{module}.utc_now", side_effect=lambda: clock[0]))
                stack.enter_context(patch(f"clouddr.{module}.timestamp", side_effect=lambda value=None: timestamp(value or clock[0])))
            self.post(self.operator, run + "/collect")
            clock[0] += timedelta(seconds=2)
            self.post(self.operator, run + "/collect")
            earlier = self.post(self.operator, run + "/backup", key="practice-earlier")["result"]
            self.post(self.operator, run + "/backup", status=409, key="practice-too-early")
            clock[0] += timedelta(minutes=11)
            self.post(self.operator, run + "/collect")
            later = self.post(self.operator, run + "/backup", key="practice-later")["result"]
            clock[0] += timedelta(seconds=2)
            onset = self.post(self.operator, run + "/pattern")["result"]["onset"]
            self.assertEqual(parse_utc(onset), clock[0])
            clock[0] += timedelta(seconds=25)
            self.post(self.operator, run + "/collect")
            state = self.operator.get(run).json
            self.assertEqual((len(state["detection"]["changes"]["edited"]), len(state["detection"]["changes"]["renamed"])), (11, 11))
            model = state["detection"]["files"]["model"]
            self.assertGreater(model["score"], model["threshold"])
            self.assertIsNotNone(state["alert"])
            self.post(self.operator, run + "/backup", status=409, key="practice-model-review")
            self.assertEqual(self.operator.get(run).json["decisions"][0]["action"], "REQUEST_REVIEW")
            self.post(self.operator, run + "/incident", {"earliest_at": timestamp()}, status=400)
            incident = self.post(self.operator, run + "/incident")["result"]
            self.assertEqual(incident["earliest_at"], onset)
            self.assertTrue(incident["simulated"])
            plan = self.post(self.operator, run + "/assess")["result"]
            self.assertEqual(plan["selected_backup_id"], earlier["id"])
            candidates = {item["backup_id"]: item for item in plan["details"]["candidates"]}
            self.assertFalse(candidates[later["id"]]["eligible"])
            self.assertIn("cutoff", str(candidates[later["id"]]["reasons"]))
            self.assertEqual(plan["details"]["detection_evidence"]["model"]["score"], model["score"])
            binder = {"plan_id": plan["id"]}
            self.post(self.operator, run + "/restore", binder, status=409)
            self.post(self.operator, run + "/stage", binder)
            self.post(self.operator, run + "/approve", binder, status=403)
            self.post(self.approver, run + "/restore", binder, status=403)
            manifest = self.operator.get(run + "/manifest/" + earlier["id"]).json
            self.assertTrue(manifest["verified_at_publication"])
            self.assertIn("/practice-lab/", manifest["object_prefix"])
            detail = {**binder, "backup_id": earlier["id"], "name": "note-00.txt"}
            before = self.post(self.approver, run + "/compare", detail)
            self.assertEqual(before["backup"]["sha256"], before["stage"]["sha256"])
            self.assertIsNone(before["restored"])
            approved = self.post(self.approver, run + "/approve", binder)["plan"]
            clock[0] = parse_utc(approved["approval"]["expires_at"])
            expired = self.post(self.operator, run + "/restore", binder, status=409)
            self.assertIn("Approval expired", expired["error"])
            self.assertIsNone(self.post(self.approver, run + "/compare", detail)["restored"])
            renewed = self.post(self.approver, run + "/approve", binder)["plan"]
            self.assertEqual(parse_utc(renewed["approval"]["expires_at"]), clock[0] + timedelta(minutes=15))
            self.assertEqual(renewed["approval"]["plan_digest"], approved["approval"]["plan_digest"])
            restored = self.post(self.operator, run + "/restore", binder)["plan"]
            self.assertTrue(restored["report"]["hash_verified"])
            self.assertEqual(restored["report"]["files"], 32)
            after = self.post(self.operator, run + "/compare", detail)
            self.assertEqual(after["restored"]["content"], before["backup"]["content"])
            self.assertNotEqual(after["source"]["sha256"], after["restored"]["sha256"])
            self.s3.flip_version = True
            self.post(self.operator, run + "/compare", detail, status=422)
        self.assertEqual(seed, (self.main.runtime.sources / "hyderabad" / "README.txt").read_bytes())
        self.assertTrue(all(key.startswith("clouddr-demo/practice-lab/") for _, key in self.s3.objects))
        self.assertEqual(self.main.db.rows("SELECT * FROM plans"), [])
        restarted = create_app(self.config)
        self.assertEqual(self.login("studentop", restarted).get(run).json["plans"][0]["state"], "RESTORED")

    def test_disabled_surface_is_absent(self):
        disabled = create_app(dict(self.config, PRACTICE_ENABLED=False))
        browser = self.login("studentop", disabled)
        self.assertNotIn("Practice Files", browser.get("/").text)
        self.assertEqual(browser.get("/practice").status_code, 404)
        self.assertEqual(browser.get("/api/practice").status_code, 404)
