"""Compare three decision policies using fixed local, synthetic catalog records."""

import json
from statistics import mean

from .policy import AGENT_NAMES, EXECUTION_AGENT, POLICY_VERSION, recommend

EXPERIMENT_VERSION = "phase3-catalog-v1"
_METRICS = {
    "estimated_duration_seconds": "estimated_rto_seconds",
    "estimated_data_loss_minutes": "estimated_rpo_minutes",
    "estimated_upper_data_loss_minutes": "estimated_rpo_upper_minutes",
    "estimated_cost_usd": "estimated_cost_usd",
}
_POLICIES = ("latest_backup", "safety_only", "intelligent")


def _point(identifier, capture_time, *, branch="mumbai", mib=16, storage="local", **changes):
    return {
        "id": identifier, "branch": branch, "size": mib * 1024**2, "storage": storage,
        "captured_at": f"2026-10-01T{capture_time}:00Z", "verified": True,
        "eligible_state": "AVAILABLE", "file_count": 8, **changes,
    }


def _case(identifier, kind, points, reference, reference_reason, *, options=None, uncertainty="12:00"):
    return {
        "id": identifier,
        "incident": {
            "id": identifier, "kind": kind, "branch": "mumbai", "status": "OPEN",
            "earliest_at": "2026-10-01T12:00:00Z", "latest_at": f"2026-10-01T{uncertainty}:00Z",
        },
        "points": points, "reference_acceptable_ids": reference,
        "reference_reason": reference_reason, "options": options or {},
    }


def _scenarios():
    """Reference sets are specified from scenario facts, independent of recommendations."""
    return (
        _case(
            "suspicious-file-activity", "cyber",
            [_point("clean-before-window", "11:45"), _point("inside-protective-window", "11:53"),
             _point("suspicious-post-incident", "12:02", suspicious=True)],
            ["clean-before-window"], "Only the clean copy predates the ten-minute protective window.",
            uncertainty="12:08",
        ),
        _case(
            "accidental-deletion", "accidental_loss",
            [_point("pre-deletion-fresh", "11:58"), _point("pre-deletion-older", "11:40")],
            ["pre-deletion-fresh", "pre-deletion-older"],
            "Both copies are verified and precede the deletion.",
        ),
        _case(
            "corrupt-backup", "corruption",
            [_point("verified-before-corruption", "11:40"),
             _point("failed-readback", "11:58", verified=False)],
            ["verified-before-corruption"], "The most recent copy failed the mandatory readback check.",
        ),
        _case(
            "recovery-environment-failed", "environment_failure", [_point("best-file-copy", "11:55")], [],
            "The target environment is unavailable, so no copy may be proposed.",
            options={"target_ready": False},
        ),
        _case(
            "execution-role-compromised", "accidental_loss", [_point("pre-incident-copy", "11:56")], [],
            "The execution role is compromised and there is no verified fallback.",
            options={"agent_states": dict.fromkeys(AGENT_NAMES, "TRUSTED") | {EXECUTION_AGENT: "COMPROMISED"}},
        ),
        _case(
            "no-eligible-point", "accidental_loss",
            [_point("quarantined-copy", "11:40", eligible_state="QUARANTINED"),
             _point("exact-incident-boundary", "12:00")], [],
            "The quarantined copy is excluded and time eligibility ends strictly before the incident.",
        ),
        _case(
            "two-eligible-cost-tradeoff", "accidental_loss",
            [_point("large-recent-remote", "11:58", mib=25 * 1024, storage="s3"),
             _point("small-older-local", "11:47", mib=12)],
            ["large-recent-remote", "small-older-local"],
            "Both copies passed the safety gates. Their cost, duration and data loss estimates differ.",
        ),
        _case(
            "branch-isolation", "accidental_loss",
            [_point("same-branch-good", "11:41"), _point("different-branch-newer", "11:57", branch="pune")],
            ["same-branch-good"], "The newer copy belongs to a different branch.",
        ),
    )


def _proposal(identifier, reason, gate_evidence, objective_evidence, reference, estimates):
    correct = identifier in reference if reference else identifier is None
    return {
        "proposed_backup_id": identifier,
        "reference_correct": correct,
        "unsafe_proposal": identifier is not None and identifier not in reference,
        "reason": reason,
        "gate_evidence_explained": gate_evidence,
        "objective_breakdown_explained": objective_evidence,
        "eligible_proposal_estimates": estimates.get(identifier) if identifier in reference else None,
        "observed_restore_seconds": None,
    }


def _evaluate(case):
    result = recommend(case["incident"]["branch"], case["incident"], case["points"], **case["options"])
    candidates = {row["backup_id"]: row for row in result["candidates"]}
    reference = case["reference_acceptable_ids"]
    estimates = {
        identifier: {metric: row[field] for metric, field in _METRICS.items()}
        for identifier, row in candidates.items() if row["eligible"]
    }
    latest = result["latest_backup_baseline_id"]
    safety_only = result["safety_only_backup_id"]
    safest_reason = (
        f"Newest point that passed mandatory gates: {safety_only}. "
        + " ".join(candidates[safety_only]["reasons"])
        if safety_only else result["reason"]
    )
    chosen = result["selected_backup_id"]
    blocked_with_evidence = bool(result["reason"] and any(row["reasons"] for row in candidates.values()))
    return {
        **case,
        "decision": result["decision"],
        "audited_candidates": result["candidates"],
        "proposals": {
            "latest_backup": _proposal(
                latest, "Newest timestamp in this branch." if latest else "There are no catalog timestamps for this branch.",
                False, False, reference, estimates,
            ),
            "safety_only": _proposal(
                safety_only, safest_reason,
                bool(candidates[safety_only]["reasons"]) if safety_only else blocked_with_evidence,
                False, reference, estimates,
            ),
            "intelligent": _proposal(
                chosen, result["reason"] + " " + result["ranking_explanation"],
                bool(candidates[chosen]["reasons"]) if chosen else blocked_with_evidence,
                bool(chosen and candidates[chosen].get("ranking_score_components")), reference, estimates,
            ),
        },
    }


def _estimate_means(proposals):
    rows = [p["eligible_proposal_estimates"] for p in proposals if p["eligible_proposal_estimates"] is not None]
    return {
        "eligible_estimate_sample_count": len(rows),
        **{metric: round(mean(row[metric] for row in rows), 9) if rows else None for metric in _METRICS},
    }


def _summarize(proposals):
    correct = sum(proposal["reference_correct"] for proposal in proposals)
    selections = sum(proposal["proposed_backup_id"] is not None for proposal in proposals)
    unsafe = sum(proposal["unsafe_proposal"] for proposal in proposals)
    return {
        "cases": len(proposals),
        "correct": correct,
        "selection_accuracy": round(correct / len(proposals), 6),
        "selections": selections,
        "eligible_selections": selections - unsafe,
        "abstentions": len(proposals) - selections,
        "unsafe_proposals": unsafe,
        "gate_evidence_explained_cases": sum(proposal["gate_evidence_explained"] for proposal in proposals),
        "objective_breakdown_explained_cases": sum(proposal["objective_breakdown_explained"] for proposal in proposals),
        "observed_restore_seconds": None,
        **_estimate_means(proposals),
    }


def evaluate_recovery_policies():
    scenarios = [_evaluate(case) for case in _scenarios()]
    comparable = [
        row for row in scenarios
        if all(proposal["eligible_proposal_estimates"] is not None for proposal in row["proposals"].values())
    ]
    return {
        "experiment_version": EXPERIMENT_VERSION,
        "policy_version": POLICY_VERSION,
        "protocol": {
            "input": "Fixed synthetic catalog records and incident facts, without AWS calls or restore execution.",
            "latest_backup": "Choose newest timestamp within the incident branch, without eligibility checks.",
            "safety_only": "Apply the same mandatory gates and choose the newest eligible point.",
            "intelligent": "Apply the same mandatory gates and minimize the balanced normalized weighted penalty.",
            "selection_accuracy": "A proposal in the prespecified acceptable set is correct. For an empty set, abstention is correct.",
            "unsafe_proposal": "A nonempty proposal absent from the prespecified acceptable set.",
            "estimated_values": "Arithmetic means over correctly proposed safe points, with a second like-for-like comparison."
                                " Duration is modeled transfer time and startup, with no actual execution.",
            "explainability": "Count cases with a reason tied to the safety gate; separately count eligible choices with"
                              " an objective breakdown. This is a structural rubric, not a human usability score.",
            "observed_duration": "Unavailable in this decision-only comparison. No baseline policy executed a restore.",
        },
        "policies": {
            policy: _summarize([row["proposals"][policy] for row in scenarios]) for policy in _POLICIES
        },
        "matched_eligible_selection_comparison": {
            "scenario_ids": [row["id"] for row in comparable],
            **{policy: _estimate_means([row["proposals"][policy] for row in comparable]) for policy in _POLICIES},
        },
        "ranking_assumptions": recommend(
            scenarios[0]["incident"]["branch"], scenarios[0]["incident"], scenarios[0]["points"],
        )["ranking_assumptions"],
        "scenarios": scenarios,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_recovery_policies(), indent=2, sort_keys=True, allow_nan=False))
