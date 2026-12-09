import unittest

from clouddr.policy import (
    ACTIONABLE_DECISIONS,
    AGENT_NAMES,
    DECISIONS,
    EXECUTION_AGENT,
    VERIFICATION_AGENT,
    latest_backup_baseline,
    parse_utc,
    ranking_preferences,
    recommend,
)


def incident(**overrides):
    return {
        "id": "incident-1",
        "branch": "mumbai",
        "kind": "accidental_loss",
        "status": "open",
        "earliest_at": "2026-12-02T12:00:00Z",
        "latest_at": "2026-12-02T12:00:00Z",
        **overrides,
    }


def point(identifier="b1", captured="2026-12-02T11:30:00Z", **overrides):
    return {
        "id": identifier,
        "branch": "mumbai",
        "captured_at": captured,
        "size": 1024,
        "verified": True,
        "eligible_state": "AVAILABLE",
        **overrides,
    }


def roles(**overrides):
    return dict.fromkeys(AGENT_NAMES, "TRUSTED") | overrides


class RecoveryDecisionTests(unittest.TestCase):
    def test_all_eight_decisions_and_approval_contract(self):
        compromised = roles(**{EXECUTION_AGENT: "COMPROMISED"})
        no_capacity = roles(**{EXECUTION_AGENT: "COMPROMISED", VERIFICATION_AGENT: "UNAVAILABLE"})
        cases = {
            "SAFE_TO_RECOVER": ([point()], {}),
            "RECOVER_WITH_TRUSTED_AGENT": ([point()], {"agent_states": compromised, "fallback_verified": True}),
            "REQUIRE_HUMAN_APPROVAL": ([point()], {"agent_states": roles(**{EXECUTION_AGENT: "CAUTION"})}),
            "SYSTEM_NOT_RECOVERY_READY": ([point()], {"target_ready": False}),
            "NO_SAFE_RECOVERY_POINT": ([point(verified=False)], {}),
            "EMERGENCY_CONTAINMENT": ([point()], {"agent_states": no_capacity}),
            "ISOLATE_COMPROMISED_AGENT": ([point()], {"agent_states": compromised}),
            "SELECT_ALTERNATIVE_RECOVERY_POINT": ([point(), point("b2", "2026-12-02T11:45:00Z", verified=False)], {}),
        }
        self.assertEqual(set(cases), DECISIONS)
        for decision, (candidates, options) in cases.items():
            with self.subTest(decision=decision):
                plan = recommend("mumbai", incident(), candidates, **options)
                self.assertEqual(plan["decision"], decision)
                self.assertEqual(plan["requires_approval"], decision in ACTIONABLE_DECISIONS)
                self.assertEqual(bool(plan["selected_backup_id"]), decision in ACTIONABLE_DECISIONS)
                self.assertEqual(plan["incident_id"], "incident-1")
                self.assertTrue(plan["reason"])
                self.assertTrue(plan["policy_version"])

    def test_utc_uncertainty_and_conservative_cyber_margin(self):
        report = incident(kind="cyber", latest_at="2026-12-02T12:25:00+00:00")
        candidates = [
            point("older-clean", "2026-12-02T11:49:59+00:00"),
            point("on-boundary", "2026-12-02T11:50:00Z"),
            point("uncertain", "2026-12-02T12:15:00Z"),
            point("elsewhere", "2026-12-02T11:40:00Z", branch="delhi"),
            point("naive", "2026-12-02T11:42:00"),
        ]
        plan = recommend("mumbai", report, candidates)
        self.assertEqual(plan["cutoff_at"], "2026-12-02T11:50:00+00:00")
        self.assertEqual(plan["latest_backup_baseline_id"], "uncertain")
        self.assertEqual(plan["selected_backup_id"], "older-clean")
        self.assertEqual(plan["decision"], "SELECT_ALTERNATIVE_RECOVERY_POINT")
        self.assertEqual({row["backup_id"] for row in plan["candidates"] if row["eligible"]}, {"older-clean"})
        chosen = plan["candidates"][0]
        self.assertEqual(chosen["estimated_rpo_minutes"], 10.017)
        self.assertEqual(chosen["estimated_rpo_upper_minutes"], 35.017)

    def test_uncertainty_and_high_risk_are_explicit_review(self):
        uncertain = recommend("mumbai", incident(latest_at="2026-12-02T12:30:00Z"), [point()])
        critical = incident(risk_level="critical")
        high_trust = recommend("mumbai", critical, [point()])
        low_trust = recommend("mumbai", critical, [point()], agent_states=roles(**{EXECUTION_AGENT: "LOW_TRUST"}))
        self.assertEqual(uncertain["decision"], "REQUIRE_HUMAN_APPROVAL")
        self.assertEqual(high_trust["decision"], "RECOVER_WITH_TRUSTED_AGENT")
        self.assertTrue(high_trust["requires_approval"])
        self.assertEqual(low_trust["decision"], "REQUIRE_HUMAN_APPROVAL")

    def test_readiness_score_is_advisory_to_hard_eligibility(self):
        intact = recommend("mumbai", incident(), [point()])["candidates"][0]
        self.assertEqual(intact["readiness"]["band"], "READY")
        self.assertEqual(intact["readiness"]["score"], 100)
        self.assertTrue(intact["readiness"]["advisory"])
        failed = recommend("mumbai", incident(), [point(verified=False)])["candidates"][0]
        self.assertFalse(failed["eligible"])
        self.assertEqual(failed["readiness"]["band"], "NOT_READY")
        self.assertNotIn("ranking_score", failed)

    def test_integrity_catalog_and_suspicion_override_cost(self):
        candidates = [
            point("good", size=1024**2),
            point("bad-integrity", "2026-12-02T11:59:00Z", verified=False, size=1),
            point("quarantined", size=2, eligible_state="QUARANTINED"),
            point("suspicious", size=3, suspicious=True),
        ]
        plan = recommend("mumbai", incident(), candidates)
        self.assertEqual(plan["selected_backup_id"], "good")
        self.assertEqual(latest_backup_baseline("mumbai", candidates), "bad-integrity")
        self.assertEqual(plan["candidates"][0]["backup_id"], "good")
        for candidate in plan["candidates"][1:]:
            self.assertFalse(candidate["eligible"])
            self.assertNotIn("ranking_score", candidate)

    def test_cost_aware_ranking_changes_choice_between_safe_candidates(self):
        latest = point("large-remote", "2026-12-02T11:59:00Z", size=100 * 1024**3, storage="s3")
        alternative = point("small-local", "2026-12-02T11:58:00Z")
        plan = recommend("mumbai", incident(), [latest, alternative])
        self.assertEqual(plan["decision"], "SELECT_ALTERNATIVE_RECOVERY_POINT")
        self.assertEqual(plan["selected_backup_id"], "small-local")
        self.assertEqual(plan["latest_backup_baseline_id"], "large-remote")
        self.assertTrue(all(row["eligible"] for row in plan["candidates"]))
        self.assertLess(plan["candidates"][0]["ranking_score"], plan["candidates"][1]["ranking_score"])
        self.assertEqual(plan["safety_only_backup_id"], "large-remote")
        self.assertIn("small-local", plan["ranking_explanation"])

    def test_preferences_change_only_the_rank_of_eligible_candidates(self):
        dirty = point("unsafe-newest", "2026-12-02T11:59:00Z", verified=False)
        recent = point("recent-remote", "2026-12-02T11:58:00Z", size=2 * 1024**3, storage="s3", file_count=25)
        cheap = point("cheap-local", "2026-12-02T11:45:00Z")
        points = [dirty, recent, cheap]
        fresh = recommend("mumbai", incident(), points, preferences="freshness")
        low_cost = recommend("mumbai", incident(), points, preferences="cost")
        self.assertEqual(fresh["selected_backup_id"], "recent-remote")
        self.assertEqual(low_cost["selected_backup_id"], "cheap-local")
        self.assertEqual(low_cost["safety_only_backup_id"], "recent-remote")
        self.assertEqual(fresh["latest_backup_baseline_id"], "unsafe-newest")
        self.assertEqual(fresh["ranking_assumptions"]["profile"], "freshness")
        recent_evidence = fresh["candidates"][0]
        self.assertEqual(recent_evidence["estimated_remote_get_requests"], 26)
        self.assertFalse(recent_evidence["estimated_remote_get_requests_assume_file_count"])
        self.assertAlmostEqual(sum(recent_evidence["estimated_cost_components_usd"].values()),
                               recent_evidence["estimated_cost_usd"], places=8)
        self.assertAlmostEqual(sum(recent_evidence["ranking_score_components"].values()),
                               recent_evidence["ranking_score"], places=8)
        for plan in (fresh, low_cost):
            bad_evidence = next(row for row in plan["candidates"] if row["backup_id"] == "unsafe-newest")
            self.assertFalse(bad_evidence["eligible"])
            self.assertNotIn("estimated_cost_usd", bad_evidence)
            self.assertNotIn("rank", bad_evidence)

    def test_custom_preferences_are_validated_and_bound_in_evidence(self):
        custom = {"profile": "speed", "objectives": {"rpo_minutes": 15, "rto_seconds": 3},
                  "weights": {"rpo": 0.5, "rto": 0.5, "cost": 0}}
        plan = recommend("mumbai", incident(), [point()], preferences=custom)
        self.assertEqual(plan["ranking_assumptions"]["objectives"], custom["objectives"])
        self.assertEqual(plan["candidates"][0]["readiness"]["components"]["rpo"], 0)
        self.assertEqual(plan["candidates"][0]["readiness"]["components"]["rto"], 0)
        self.assertTrue(plan["requires_approval"])
        for invalid in ("missing", {"approved": True}, {"weights": {"rpo": 2, "rto": 0, "cost": 0}},
                        {"weights": {"rpo": True, "rto": 0, "cost": 0}},
                        {"normalization": {"rpo_minutes": 240, "rto_seconds": 300, "cost_usd": float("nan")}},
                        {"objectives": {"rpo_minutes": 240, "rto_seconds": 0}}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                ranking_preferences(invalid)

    def test_compromised_execution_without_verified_fallback_never_ranks(self):
        evidence = roles(**{EXECUTION_AGENT: "COMPROMISED"})
        plan = recommend("mumbai", incident(), [point()], agent_states=evidence, preferences="cost")
        self.assertEqual(plan["decision"], "ISOLATE_COMPROMISED_AGENT")
        self.assertIsNone(plan["safety_only_backup_id"])
        self.assertFalse(plan["candidates"][0]["eligible"])
        self.assertNotIn("ranking_score", plan["candidates"][0])

    def test_unready_system_and_dependency_have_no_ranked_candidates(self):
        for options in ({"target_ready": False}, {"dependency_ready": False}):
            with self.subTest(options=options):
                plan = recommend("mumbai", incident(), [point()], **options)
                self.assertEqual(plan["decision"], "SYSTEM_NOT_RECOVERY_READY")
                self.assertFalse(plan["candidates"][0]["eligible"])
                self.assertNotIn("ranking_score", plan["candidates"][0])

    def test_duplicate_id_and_missing_or_invalid_incident_fail_closed(self):
        ambiguous = [point(), point(captured="2026-12-02T11:45:00Z")]
        self.assertEqual(recommend("mumbai", incident(), ambiguous)["decision"], "NO_SAFE_RECOVERY_POINT")
        for report in (
            None, incident(branch="delhi"), incident(status="resolved"),
            incident(latest_at="2026-12-02T11:00:00Z"),
            incident(earliest_at="2026-12-02T12:00:00+01:00"),
            incident(earliest_at="2026-12-02T12:00:00"),
        ):
            with self.subTest(report=report):
                plan = recommend("mumbai", report, [point()])
                self.assertEqual(plan["decision"], "NO_SAFE_RECOVERY_POINT")
                self.assertIsNone(plan["selected_backup_id"])
                self.assertFalse(plan["candidates"][0]["eligible"])

    def test_cutoff_applies_at_exact_instant_for_accidental_loss(self):
        plan = recommend("mumbai", incident(), [point(captured="2026-12-02T12:00:00Z")])
        self.assertEqual(plan["decision"], "NO_SAFE_RECOVERY_POINT")
        self.assertIn("cutoff", plan["candidates"][0]["reasons"][0])

    def test_utc_parser_rejects_unknown_and_nonzero_offsets(self):
        for value in ("2026-12-02T11:30:00-00:00", "2026-12-02T11:30:00+03:00", "2026-12-02"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    parse_utc(value)
        self.assertEqual(parse_utc("2026-12-02T11:30:00+00:00"), parse_utc("2026-12-02T11:30:00Z"))


if __name__ == "__main__":
    unittest.main()
