import json
from pathlib import Path
import unittest

from clouddr.policy_experiment import evaluate_recovery_policies


class PolicyExperimentTests(unittest.TestCase):
    def test_policy_comparison_scores_predeclared_cases_without_restoring(self):
        result = evaluate_recovery_policies()
        latest, safest, intelligent = (result["policies"][name] for name in (
            "latest_backup", "safety_only", "intelligent",
        ))
        self.assertEqual((latest["cases"], latest["correct"], latest["unsafe_proposals"]), (8, 3, 5))
        self.assertEqual((safest["correct"], safest["unsafe_proposals"]), (8, 0))
        self.assertEqual((intelligent["correct"], intelligent["unsafe_proposals"]), (8, 0))
        self.assertEqual(safest["objective_breakdown_explained_cases"], 0)
        self.assertEqual(intelligent["objective_breakdown_explained_cases"], 5)
        self.assertIsNone(intelligent["observed_restore_seconds"])
        for case in result["scenarios"]:
            unsafe = case["proposals"]["latest_backup"]
            if unsafe["unsafe_proposal"]:
                self.assertIsNone(unsafe["eligible_proposal_estimates"])
        matched = result["matched_eligible_selection_comparison"]
        self.assertEqual(len(matched["scenario_ids"]), 3)
        self.assertLess(matched["intelligent"]["estimated_cost_usd"], matched["safety_only"]["estimated_cost_usd"])
        self.assertGreater(matched["intelligent"]["estimated_data_loss_minutes"],
                           matched["safety_only"]["estimated_data_loss_minutes"])

    def test_published_artifact_matches_reproducible_comparison(self):
        artifact = Path(__file__).parents[1] / "clouddr" / "evidence" / "phase3-policy.json"
        self.assertEqual(json.loads(artifact.read_text()), evaluate_recovery_policies())
