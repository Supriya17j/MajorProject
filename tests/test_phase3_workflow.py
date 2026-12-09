"""Phase 3 authorization, capture isolation and branch evidence regressions."""
from datetime import timedelta
from io import BytesIO
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from clouddr.db import encode, timestamp, utc_now
from clouddr.demo import _post, _register_incident, _session, rehearse
from clouddr.fixtures import generate_fixtures
from clouddr.web import create_app


HEALTHY_TEST_HOST = {
    "source": "test-fixture", "status": "OBSERVED", "cpu_percent": 15,
    "memory_percent": 35, "disk_percent": 40, "risk_score": 28.25,
}


class Phase3WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = secrets.token_urlsafe(25)
        cls.password_hash = generate_password_hash(cls.password)

    def setUp(self):
        settings = tempfile.TemporaryDirectory(prefix="clouddr-phase3-test-")
        self.addCleanup(settings.cleanup)
        self.app = create_app({"DATA_DIR": Path(settings.name) / "demo", "SECRET_KEY": secrets.token_bytes(32),
                               "MODE": "demo", "STORE": "local", "TESTING": True})
        self.service = self.app.extensions["clouddr"]
        generate_fixtures(self.service.runtime.sources)
        with self.service.db.write() as conn:
            conn.executemany("INSERT INTO users VALUES (?,?,?)", [
                ("demooperator", self.password_hash, "operator"),
                ("demoviewer", self.password_hash, "viewer"),
            ])
        self.operator = _session(self.app, "demooperator", self.password)

    def sample(self, branch, system=None, files=None, at=None):
        payload = {"risk_level": "LOW", "system": system or {"status": "OBSERVED", "cpu_percent": 20},
                   "files": files or {"status": "OBSERVED", "severity": "LOW"}}
        with self.service.db.write() as conn:
            conn.execute("INSERT INTO telemetry(branch,observed_at,source,details,snapshot) VALUES (?,?,?,?,?)",
                         (branch, timestamp(at), "synthetic-test-observation", encode(payload), "null"))

    def test_investigative_copy_isolated_and_deduplicated(self):
        branch = "mumbai"
        backup = _post(self.operator, "/api/backups", {"branch": branch}, status=201)["backup"]
        self.sample(branch, files={"status": "OBSERVED", "severity": "HIGH", "rules": {"strong": True}})
        opened = _register_incident(self.operator, branch, "cyber", utc_now())
        key = "investigate-example-once"
        initial = _post(self.operator, "/api/backups", {"branch": branch}, status=202, key=key)["decision"]
        replay = _post(self.operator, "/api/backups", {"branch": branch}, status=202, key=key)["decision"]
        another_request = _post(self.operator, "/api/backups", {"branch": branch}, status=202)["decision"]
        self.assertEqual(initial, replay)
        self.assertEqual(another_request["outcome"], "ALREADY_RETAINED")
        self.assertEqual(initial["action"], "RETAIN_SUSPICIOUS_BACKUP")
        reports = self.service.db.rows("SELECT id FROM investigative_captures")
        self.assertEqual(len(reports), 1)
        self.assertTrue((self.service.runtime.investigative / reports[0]["id"]).is_dir())
        self.assertEqual(self.service.db.rows("SELECT id,status FROM backups"), [{"id": backup["id"], "status": "AVAILABLE"}])
        plan = _post(self.operator, "/api/plans", {"branch": branch, "incident_id": opened["id"]}, status=201)["plan"]
        self.assertEqual(plan["decision"], "NO_SAFE_RECOVERY_POINT")
        self.assertEqual([point["backup_id"] for point in plan["details"]["candidates"]], [backup["id"]])

    def test_defer_and_review_are_persisted_without_creating_backup_bytes(self):
        interval = timedelta(minutes=30)
        self.assertIsNone(self.service.backup("mumbai", "scheduler", scheduled_interval=interval))
        self.sample("chennai", at=utc_now() - timedelta(hours=2))
        _post(self.operator, "/api/backups", {"branch": "chennai"}, status=409)
        decisions = self.service.backup_decisions()
        self.assertEqual({item["outcome"] for item in decisions}, {"DEFERRED", "REVIEW"})
        self.assertEqual(self.service.db.rows("SELECT id FROM backups"), [])
        self.assertEqual(list(self.service.runtime.objects.iterdir()), [])

    def test_profile_and_advisory_branch_evidence_are_persisted(self):
        branch = "mumbai"
        _post(self.operator, "/api/backups", {"branch": branch}, status=201)
        self.sample(branch, files={"status": "OBSERVED", "severity": "MEDIUM", "explanations": ["Recorded synthetic example."]})
        opened = _register_incident(self.operator, branch, "corruption", utc_now())
        body = {"branch": branch, "incident_id": opened["id"]}
        _post(self.operator, "/api/plans", body | {"profile": "unknown"}, status=400)
        plan = _post(self.operator, "/api/plans", body | {"profile": "cost"}, status=201)["plan"]
        self.assertEqual(plan["details"]["ranking_assumptions"]["profile"], "cost")
        self.assertEqual(plan["details"]["detection_evidence"]["file_severity"], "MEDIUM")
        self.assertEqual(plan["details"]["incident_context"]["kind"], "corruption")
        self.assertEqual(plan["details"]["candidates"][0]["eligible"], True)
        self.assertIsNotNone(plan["details"]["ranking_explanation"])
        _post(self.operator, f'/api/plans/{plan["id"]}/restore', status=409, key="no-approval-example")

    def test_uploaded_cyber_batch_keeps_scope_and_unverified_provenance(self):
        data = b"requests,bytes\n" + b"1,51\n" * 12
        with self.operator.session_transaction() as session:
            headers = {"X-CSRF-Token": session["csrf_token"]}
        with BytesIO(data) as samples:
            response = self.operator.post("/api/risk/csv",
                                          data={"branch": "pune", "cyber_csv": (samples, "samples.csv")}, headers=headers)
            self.assertEqual(response.status_code, 400)
        with BytesIO(data) as samples:
            response = self.operator.post("/api/risk/csv",
                                          data={"branch": "mumbai", "cyber_csv": (samples, "samples.csv")}, headers=headers)
            self.assertEqual(response.status_code, 200)
        observed = self.service.cyber_evidence("mumbai")
        self.assertEqual(observed["scope"], "Uploaded batch, in-sample diagnostic")
        self.assertNotIn("verified", observed)
        self.assertEqual(self.service.cyber_evidence("delhi")["status"], "MISSING")
        with patch("clouddr.workflow.utc_now", return_value=utc_now() + timedelta(hours=2)):
            self.assertEqual(self.service.cyber_evidence("mumbai")["status"], "STALE")

    def test_published_research_and_decisions_require_auth_and_get_is_read_only(self):
        _post(self.operator, "/api/backups", {"branch": "mumbai"}, status=201)
        self.assertEqual(self.app.test_client().get("/api/state").status_code, 401)
        viewer = _session(self.app, "demoviewer", self.password)
        counts = self.service.db.one("SELECT COUNT(*) AS n FROM audit")
        data = viewer.get("/api/state").json
        self.assertEqual(len(data["backup_decisions"]), 1)
        self.assertIn("hybrid", data["evaluation_phase3"]["scores"])
        self.assertIn("safety_only", data["recovery_evaluation"]["policies"])
        self.assertEqual(counts, self.service.db.one("SELECT COUNT(*) AS n FROM audit"))
        _post(viewer, "/api/backups", {"branch": "mumbai"}, status=403)


class AcademicDemonstrationTests(unittest.TestCase):
    # Host pressure is covered by the Backup Agent tests. This rehearsal exercises file and recovery decisions.
    @patch("clouddr.telemetry._system", return_value=HEALTHY_TEST_HOST)
    def test_all_six_isolated_scenarios_and_mandatory_approval(self, _system):
        result = rehearse()
        self.assertEqual(len(result["scenarios"]), 6)
        self.assertEqual(sum(item["restored"] for item in result["scenarios"]), 3)
        self.assertTrue(all(not item["unsafe_shadow_restore_executed"] for item in result["scenarios"]))
        self.assertEqual(result["scenarios"][0]["backup_outcome"], "RETAINED")
        self.assertTrue(result["scenarios"][0]["selected_expected_earlier"])


class HostedFileModelTests(unittest.TestCase):
    @patch("clouddr.telemetry._system", return_value=HEALTHY_TEST_HOST)
    def test_hosted_model_is_loaded_once_and_both_agents_record_its_advisory_evidence(self, _system):
        with tempfile.TemporaryDirectory() as directory, patch("clouddr.experiment.fit_runtime_detector") as fit:
            fit.return_value.score.return_value = {"type": "Isolation Forest", "scope": "synthetic-normal calibration",
                                                  "score": .74, "threshold": .59, "flagged": True}
            app = create_app({"DATA_DIR": Path(directory) / "hosted", "SECRET_KEY": secrets.token_bytes(32),
                              "MODE": "local", "FILE_MODEL": "synthetic", "STORE": "local", "TESTING": True})
            service = app.extensions["clouddr"]
            generate_fixtures(service.runtime.sources)
            password = secrets.token_urlsafe(25)
            with service.db.write() as conn:
                conn.execute("INSERT INTO users VALUES (?,?,?)", ("hostoperator", generate_password_hash(password), "operator"))
            actor = _session(app, "hostoperator", password)
            sample = {"branch": "chennai"}
            _post(actor, "/api/monitor", sample, status=201)
            observed = _post(actor, "/api/monitor", sample, status=201)["telemetry"]["details"]["files"]
            self.assertTrue(observed["model"]["flagged"])
            self.assertEqual(observed["severity"], "MEDIUM")
            # Model-only evidence is advisory. Corroborated signals may hold a backup.
            backup = _post(actor, "/api/backups", sample, status=201)["backup"]
            with patch("clouddr.intelligence.rules_for", return_value={"strong": False, "moderate": True, "signals": []}):
                _post(actor, "/api/monitor", sample, status=201)
            _post(actor, "/api/backups", sample, status=409)
            decision = service.backup_decisions()[0]["decision"]
            self.assertEqual(decision["provenance"]["model_status"], "SYNTHETIC_CALIBRATION")
            self.assertEqual(decision["evidence"]["file_model_score"], .74)
            fit.assert_called_once()
            score_count = fit.return_value.score.call_count
            incident = _register_incident(actor, "chennai", "corruption", utc_now())
            plan = _post(actor, "/api/plans", sample | {"incident_id": incident["id"]}, status=201)["plan"]
            self.assertEqual(plan["selected_backup_id"], backup["id"])
            self.assertEqual(plan["details"]["detection_evidence"]["model"]["threshold"], .59)
            self.assertEqual(fit.return_value.score.call_count, score_count)
            self.assertIsNone(plan["approval"])
            _post(actor, f'/api/plans/{plan["id"]}/restore', status=409, key="hosted-model-guard")
