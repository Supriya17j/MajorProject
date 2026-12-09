import json
import unittest
from datetime import datetime, timedelta, timezone

from clouddr.backup_agent import (
    CREATE_NORMAL_BACKUP,
    DEFER_BACKUP,
    REQUEST_REVIEW,
    RETAIN_SUSPICIOUS_BACKUP,
    decide_backup,
)


NOW = datetime(2026, 12, 2, 13, 0, tzinfo=timezone.utc)


def earlier(minutes):
    return (NOW - timedelta(minutes=minutes)).isoformat()


def observed(*, minutes=3, files=None, system=None, cyber=None, risk_level="LOW"):
    return {
        "branch": "mumbai", "source": "local-psutil+branch-files", "observed_at": earlier(minutes),
        "details": {
            "files": {"status": "OBSERVED", "risk_score": 12, **(files or {})},
            "system": {"source": "local-psutil", "cpu_percent": 10, "memory_percent": 45,
                       "disk_percent": 40, **(system or {})},
            "cyber": cyber or {"status": "MISSING"}, "risk_level": risk_level,
        },
    }


def point(minutes, *, status="AVAILABLE", estimated_restore_seconds=None):
    return {"branch": "mumbai", "id": "test-point", "status": status, "captured_at": earlier(minutes),
            "estimated_restore_seconds": estimated_restore_seconds}


class BackupAgentTests(unittest.TestCase):
    def decision(self, *, telemetry=None, latest_backup=None, open_incident=None, **settings):
        answer = decide_backup(now=NOW, telemetry=telemetry, latest_backup=latest_backup,
                               open_incident=open_incident, **settings)
        self.assertEqual(answer["allowed"], answer["action"] == CREATE_NORMAL_BACKUP)
        self.assertEqual(answer["reason"], answer["reasons"][0])
        self.assertTrue(answer["version"])
        json.dumps(answer, allow_nan=False)
        return answer

    def test_only_explicit_initial_capture_can_proceed_without_telemetry(self):
        explicit = self.decision()
        self.assertEqual(explicit["action"], CREATE_NORMAL_BACKUP)
        self.assertEqual(explicit["provenance"]["telemetry"], "MISSING")
        self.assertIn("supervised capture", explicit["reasons"][1])
        scheduled = self.decision(schedule_minutes=30)
        self.assertEqual(scheduled["action"], DEFER_BACKUP)

    def test_schedule_and_rpo_both_affect_freshness(self):
        normal = observed()
        fresh = self.decision(telemetry=normal, latest_backup=point(20), schedule_minutes=60, rpo_minutes=30)
        due = self.decision(telemetry=normal, latest_backup=point(30), schedule_minutes=60, rpo_minutes=30)
        self.assertEqual(fresh["action"], DEFER_BACKUP)
        self.assertEqual(due["action"], CREATE_NORMAL_BACKUP)
        self.assertEqual(due["evidence"]["due_after_minutes"], 30)
        self.assertTrue(due["evidence"]["backup_due"])

    def test_quarantined_backup_is_never_a_fresh_verified_point(self):
        decision = self.decision(telemetry=observed(), latest_backup=point(2, status="QUARANTINED"), schedule_minutes=60)
        self.assertEqual(decision["action"], CREATE_NORMAL_BACKUP)
        self.assertIsNone(decision["evidence"]["latest_verified_backup_id"])

    def test_rto_escalates_and_is_not_presented_as_measured_runtime(self):
        decision = self.decision(telemetry=observed(), latest_backup=point(20, estimated_restore_seconds=420),
                                 schedule_minutes=30, rto_seconds=300)
        self.assertEqual(decision["action"], REQUEST_REVIEW)
        self.assertEqual(decision["evidence"]["latest_estimated_restore_seconds"], 420)

    def test_stale_and_future_observations_do_not_authorize_a_new_backup(self):
        for age, status in ((61, "STALE"), (-1, "INVALID")):
            with self.subTest(age=age):
                explicit = self.decision(telemetry=observed(minutes=age))
                scheduled = self.decision(telemetry=observed(minutes=age), schedule_minutes=30)
                self.assertEqual(explicit["action"], REQUEST_REVIEW)
                self.assertEqual(scheduled["action"], DEFER_BACKUP)
                self.assertEqual(explicit["provenance"]["telemetry"], status)

    def test_existing_reported_high_branch_file_risk_is_held(self):
        decision = self.decision(telemetry=observed(files={"risk_score": 75}, risk_level="MEDIUM"))
        self.assertEqual(decision["action"], REQUEST_REVIEW)
        self.assertFalse(decision["evidence"]["file_rules_strong"])

    def test_ordinary_cpu_spike_or_advisory_model_flag_alone_is_not_compromise(self):
        telemetry = observed(files={"model": {"flagged": True, "scope": "synthetic-demo-only"}},
                             system={"cpu_percent": 96}, risk_level="HIGH")
        explicit = self.decision(telemetry=telemetry)
        scheduled = self.decision(telemetry=telemetry, latest_backup=point(40), schedule_minutes=30)
        self.assertEqual(explicit["action"], CREATE_NORMAL_BACKUP)
        self.assertEqual(scheduled["action"], DEFER_BACKUP)
        self.assertEqual(explicit["provenance"]["model_scope"], "synthetic-demo-only")

    def test_high_load_with_missing_or_old_backup_requests_review(self):
        decision = self.decision(telemetry=observed(system={"cpu_percent": 97}),
                                 latest_backup=point(250), schedule_minutes=30)
        self.assertEqual(decision["action"], REQUEST_REVIEW)
        self.assertTrue(decision["evidence"]["backup_due"])

    def test_hybrid_moderate_evidence_requires_review_not_isolation(self):
        evaluation = observed(files={"rules": {"moderate": True}, "model": {"flagged": True}})
        self.assertEqual(self.decision(telemetry=evaluation)["action"], REQUEST_REVIEW)

    def test_recent_cyber_or_open_cyber_incident_can_corroborate_strong_file_evidence(self):
        strong_files = {"rules": {"strong": True}, "risk_score": 90}
        incident = {"id": "inc-1", "kind": "cyber", "branch": "mumbai", "status": "OPEN", "simulated": True}
        recent_cyber = {"status": "OBSERVED", "risk_level": "HIGH", "observed_at": earlier(4), "verified": True}
        case_inputs = ({"telemetry": observed(files=strong_files), "open_incident": incident},
                       {"telemetry": observed(files=strong_files, cyber=recent_cyber)})
        for arguments in case_inputs:
            with self.subTest(arguments=arguments):
                result = self.decision(**arguments)
                self.assertEqual(result["action"], RETAIN_SUSPICIOUS_BACKUP)
                self.assertFalse(result["allowed"])
                self.assertIn("excluded", result["reasons"][-1])
        self.assertEqual(self.decision(**case_inputs[0])["provenance"]["incident_simulated"], True)

    def test_stale_corroboration_cannot_authorize_retention(self):
        old_alert = {"status": "OBSERVED", "risk_level": "HIGH", "observed_at": earlier(61), "verified": True}
        assessment = observed(files={"rules": {"strong": True}}, cyber=old_alert)
        result = self.decision(telemetry=assessment)
        self.assertEqual(result["action"], REQUEST_REVIEW)
        self.assertEqual(result["provenance"]["cyber"], "STALE_OR_INVALID")

    def test_fresh_unverified_csv_can_request_review_but_cannot_authorize_retention(self):
        upload = {"status": "OBSERVED", "risk_level": "HIGH", "source": "operator-uploaded-csv",
                  "provenance": "in-sample and unverified"}
        assessment = observed(files={"rules": {"strong": True}}, cyber=upload)
        result = self.decision(telemetry=assessment)
        self.assertEqual(result["action"], REQUEST_REVIEW)
        self.assertEqual(result["provenance"]["cyber_source"], "operator-uploaded-csv")

    def test_fresh_cyber_does_not_freshen_the_file_observation(self):
        cyber = {"status": "OBSERVED", "risk_level": "CRITICAL", "observed_at": earlier(2), "verified": True}
        result = self.decision(telemetry=observed(minutes=75, files={"rules": {"strong": True}}, cyber=cyber))
        self.assertEqual(result["action"], REQUEST_REVIEW)
        self.assertEqual(result["provenance"]["telemetry"], "STALE")
        self.assertEqual(result["provenance"]["cyber"], "OBSERVED")

    def test_ordinary_incident_or_foreign_branch_cannot_produce_eligible_backup(self):
        for branch in ("mumbai", "delhi"):
            with self.subTest(branch=branch):
                incident = {"id": "inc-2", "kind": "accidental_loss", "branch": branch, "status": "OPEN"}
                result = self.decision(telemetry=observed(), open_incident=incident)
                self.assertEqual(result["action"], REQUEST_REVIEW)

    def test_disk_pressure_prevents_even_investigation_capture(self):
        result = self.decision(telemetry=observed(files={"rules": {"strong": True}}, system={"disk_percent": 99}),
                               open_incident={"kind": "cyber"})
        self.assertEqual(result["action"], REQUEST_REVIEW)


if __name__ == "__main__":
    unittest.main()
