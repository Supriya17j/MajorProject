"""Pure, versioned recovery decisions. Execution requires an approved plan."""

from collections import Counter
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import math

POLICY_VERSION = "1.2.0"
AGENT_NAMES = (
    "Monitoring Agent",
    "Threat Detection Agent",
    "Recovery Assessment Agent",
    "Recovery Point Selection Agent",
    "Recovery Execution Agent",
    "Recovery Verification Agent",
)
EXECUTION_AGENT = "Recovery Execution Agent"
VERIFICATION_AGENT = "Recovery Verification Agent"
TRUST_STATES = {"TRUSTED", "CAUTION", "LOW_TRUST", "DEGRADED", "UNAVAILABLE", "COMPROMISED"}
CYBER_KINDS = {"cyber", "ransomware", "cyber_compromise"}
ACTIONABLE_DECISIONS = frozenset({
    "SAFE_TO_RECOVER",
    "RECOVER_WITH_TRUSTED_AGENT",
    "REQUIRE_HUMAN_APPROVAL",
    "SELECT_ALTERNATIVE_RECOVERY_POINT",
})
DECISIONS = ACTIONABLE_DECISIONS | frozenset({
    "SYSTEM_NOT_RECOVERY_READY",
    "NO_SAFE_RECOVERY_POINT",
    "ISOLATE_COMPROMISED_AGENT",
    "EMERGENCY_CONTAINMENT",
})
_PROFILES = {
    "balanced": {"rpo": 0.70, "rto": 0.20, "cost": 0.10},
    "freshness": {"rpo": 1.0, "rto": 0.0, "cost": 0.0},
    "speed": {"rpo": 0.15, "rto": 0.75, "cost": 0.10},
    "cost": {"rpo": 0.15, "rto": 0.15, "cost": 0.70},
}
_NORMALIZATION = {"rpo_minutes": 240, "rto_seconds": 300, "cost_usd": 0.10}
_OBJECTIVES = {"rpo_minutes": 240, "rto_seconds": 300}
_RATE_ASSUMPTIONS = {
    "purpose": "Illustrative USD estimates for relative comparison. Rates are not provider quotes or actual charges.",
    "estimated_duration_includes": "Startup and byte transfer; excludes approval time and business service restart",
    "estimated_data_loss_includes": "Age at both ends of the incident interval; the upper estimate is used for ranking",
    "estimated_cost_includes": "One modeled recovery read. Excludes separate assessment, staging and revalidation reads.",
    "startup_seconds": 5,
    "rate_assumptions": {
        "local": {
            "mib_per_second": 25, "io_usd_per_gib": 0.01, "retrieval_usd_per_gib": 0,
            "transfer_usd_per_gib": 0, "get_usd_per_1000_requests": 0, "compute_usd_per_hour": 0.02,
        },
        "remote": {
            "mib_per_second": 10, "io_usd_per_gib": 0, "retrieval_usd_per_gib": 0.03,
            "transfer_usd_per_gib": 0.06, "get_usd_per_1000_requests": 0.004, "compute_usd_per_hour": 0.03,
        },
    },
}


def _validated_values(value, defaults, *, low, high):
    if not isinstance(value, Mapping) or value.keys() != defaults.keys():
        raise ValueError(f"Supply exactly these ranking keys: {', '.join(defaults)}")
    if any(type(number) not in {int, float} or not low <= number <= high for number in value.values()):
        raise ValueError(f"Ranking values must be finite numbers from {low} to {high}.")
    return dict(value)


def ranking_preferences(preferences=None):
    """Validate deployment-side preferences without changing any eligibility gate."""
    if preferences is None or isinstance(preferences, str):
        preferences = {"profile": "balanced" if preferences is None else preferences}
    if not isinstance(preferences, Mapping) or preferences.keys() - {"profile", "weights", "normalization", "objectives"}:
        raise ValueError("Recovery preferences contain unsupported settings.")
    profile = preferences.get("profile", "balanced")
    if not isinstance(profile, str) or profile not in _PROFILES:
        raise ValueError("Recovery profile must be balanced, freshness, speed or cost.")
    weights = _validated_values(preferences.get("weights", _PROFILES[profile]), _PROFILES[profile], low=0, high=1)
    if not math.isclose(sum(weights.values()), 1.0, rel_tol=0, abs_tol=1e-9):
        raise ValueError("Recovery ranking weights must add up to one.")
    normalization = _validated_values(
        preferences.get("normalization", _NORMALIZATION), _NORMALIZATION, low=1e-6, high=1_000_000,
    )
    objectives = _validated_values(
        preferences.get("objectives", _OBJECTIVES), _OBJECTIVES, low=1e-6, high=1_000_000,
    )
    return {"profile": profile, "weights": weights, "normalization": normalization, "objectives": objectives}


def parse_utc(value):
    """Parse an explicit UTC instant, without assigning a zone to naïve input."""
    if not isinstance(value, str) or "T" not in value or not value.endswith(("Z", "+00:00")):
        raise ValueError("Use an ISO 8601 UTC timestamp.")
    try:
        instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Use an ISO 8601 UTC timestamp.") from exc
    if instant.utcoffset() != timedelta(0):
        raise ValueError("The timestamp must use UTC.")
    return instant.astimezone(timezone.utc)


def latest_backup_baseline(branch, candidates):
    """Shadow comparison: select by timestamp and branch alone; never restore."""
    timed = []
    for candidate in candidates:
        if not isinstance(candidate, Mapping):
            continue
        identifier = candidate.get("id")
        if candidate.get("branch") != branch or not isinstance(identifier, str) or not identifier:
            continue
        try:
            captured = parse_utc(candidate.get("captured_at"))
        except (ValueError, OverflowError):
            continue
        timed.append((captured, identifier))
    return max(timed)[1] if timed else None


def _trust_states(agent_states):
    if agent_states is None:
        return dict.fromkeys(AGENT_NAMES, "TRUSTED")
    if not isinstance(agent_states, Mapping):
        return dict.fromkeys(AGENT_NAMES, "UNAVAILABLE")
    states = {}
    for role in AGENT_NAMES:
        record = agent_states.get(role, "UNAVAILABLE")
        raw_state = record.get("state") if isinstance(record, Mapping) else record
        states[role] = raw_state if isinstance(raw_state, str) and raw_state in TRUST_STATES else "UNAVAILABLE"
    return states


def _candidate_evidence(branch, candidate, cutoff, duplicate_ids, readiness_error):
    identifier = candidate.get("id")
    result = {
        "backup_id": identifier,
        "captured_at": candidate.get("captured_at"),
        "eligible": False,
        "reasons": [],
    }
    reasons = result["reasons"]
    if not isinstance(identifier, str) or not identifier or identifier in duplicate_ids:
        reasons.append("Missing or ambiguous backup identity.")
    if candidate.get("branch") != branch:
        reasons.append("Backup belongs to a different branch.")
    if candidate.get("eligible_state") != "AVAILABLE":
        reasons.append("Backup is outside the published available catalog.")
    if candidate.get("verified") is not True:
        reasons.append("Mandatory integrity and readability verification is missing or failed.")
    if candidate.get("suspicious", False) is not False:
        reasons.append("Backup has unresolved suspicious evidence.")
    if type(candidate.get("size")) is not int or not 0 <= candidate["size"] < 2**63:
        reasons.append("Backup size is not a non-negative byte count.")
    captured = None
    try:
        captured = parse_utc(candidate.get("captured_at"))
    except (ValueError, OverflowError):
        reasons.append("Backup has no valid UTC capture timestamp.")
    if cutoff is None:
        reasons.append("There is no valid incident safety cutoff.")
    elif captured and captured >= cutoff:
        reasons.append("Backup is at or after the conservative incident cutoff.")
    if readiness_error:
        reasons.append(readiness_error)
    result["eligible"] = not reasons
    return result, captured


def _estimate(candidate, captured, earliest, latest, preferences):
    local = candidate.get("storage", "local") == "local"
    rate = _RATE_ASSUMPTIONS["rate_assumptions"]["local" if local else "remote"]
    size = candidate["size"]
    gib = size / 1024**3
    rto = _RATE_ASSUMPTIONS["startup_seconds"] + size / 1024**2 / rate["mib_per_second"]
    rpo = (earliest - captured).total_seconds() / 60
    rpo_upper = (latest - captured).total_seconds() / 60
    count = candidate.get("file_count")
    count_assumed = type(count) is not int or not 1 <= count <= 1_000_000
    requests = 0 if local else (1 if count_assumed else count) + 1
    cost_components = {
        "local_io": gib * rate["io_usd_per_gib"],
        "retrieval": gib * rate["retrieval_usd_per_gib"],
        "transfer": gib * rate["transfer_usd_per_gib"],
        "get_requests": requests / 1000 * rate["get_usd_per_1000_requests"],
        "compute": rto / 3600 * rate["compute_usd_per_hour"],
    }
    cost = sum(cost_components.values())

    weights = preferences["weights"]
    normalization = preferences["normalization"]
    components = {
        "freshness": weights["rpo"] * rpo_upper / normalization["rpo_minutes"],
        "duration": weights["rto"] * rto / normalization["rto_seconds"],
        "cost": weights["cost"] * cost / normalization["cost_usd"],
    }
    return {
        "estimated_cost_usd": round(cost, 9),
        "estimated_cost_components_usd": {key: round(value, 9) for key, value in cost_components.items()},
        "estimated_remote_get_requests": requests,
        "estimated_remote_get_requests_assume_file_count": not local and count_assumed,
        "estimated_rto_seconds": round(rto, 3),
        "estimated_rpo_minutes": round(rpo, 3),
        "estimated_rpo_upper_minutes": round(rpo_upper, 3),
        "ranking_score": round(sum(components.values()), 9),
        "ranking_score_components": {key: round(value, 9) for key, value in components.items()},
    }


def _readiness(evidence, candidate, captured, cutoff, target_ready, dependency_ready, controller_ready, objectives):
    components = {
        "integrity": 20 if candidate.get("verified") is True else 0,
        "safety": 25 if captured and cutoff and captured < cutoff and not candidate.get("suspicious") else 0,
        "rpo": 10 if evidence.get("estimated_rpo_upper_minutes", float("inf")) <= objectives["rpo_minutes"] else 0,
        "rto": 10 if evidence.get("estimated_rto_seconds", float("inf")) <= objectives["rto_seconds"] else 0,
        "dependencies": 15 if dependency_ready is True else 0,
        "environment": 15 if target_ready is True else 0,
        "controller": 5 if controller_ready else 0,
    }
    score = sum(components.values())
    band = ("NOT_READY" if not evidence["eligible"] else "READY" if score >= 80
            else "PARTIALLY_READY" if score >= 60 else "RISKY" if score >= 40 else "NOT_READY")
    return {"score": score, "band": band, "components": components, "advisory": True}


def _incident_bounds(branch, incident, protection_window_minutes):
    if incident.get("branch") != branch or incident.get("status", "").lower() != "open" or not incident.get("id"):
        raise ValueError("An open incident for this branch is required.")
    earliest = parse_utc(incident.get("earliest_at"))
    latest = parse_utc(incident.get("latest_at"))
    if latest < earliest:
        raise ValueError("The incident's uncertainty interval is out of order.")
    if type(protection_window_minutes) is not int or not 0 <= protection_window_minutes <= 1440:
        raise ValueError("The protective interval must be an integer between zero and 1,440 minutes.")
    window = protection_window_minutes if str(incident.get("kind", "")).lower() in CYBER_KINDS else 0
    return earliest, latest, earliest - timedelta(minutes=window)


def recommend(
    branch,
    incident,
    candidates,
    *,
    target_ready=True,
    dependency_ready=True,
    agent_states=None,
    fallback_verified=False,
    protection_window_minutes=10,
    preferences=None,
):
    """Return an executable plan only after all safety gates, plus shadow choices."""
    preferences = ranking_preferences(preferences)
    incident = incident if isinstance(incident, Mapping) else {}
    candidates = [candidate if isinstance(candidate, Mapping) else {} for candidate in candidates]
    latest_id = latest_backup_baseline(branch, candidates)
    states = _trust_states(agent_states)
    execution = states[EXECUTION_AGENT]
    verification = states[VERIFICATION_AGENT]
    risk = str(incident.get("risk_level", "")).upper()
    readiness_error = ""
    if target_ready is not True or dependency_ready is not True:
        readiness_error = "The recovery target or a required dependency failed readiness checks."
    elif verification in {"COMPROMISED", "UNAVAILABLE"}:
        readiness_error = "The recovery verification role is unavailable or compromised."
    authority_error = ""
    if execution in {"COMPROMISED", "UNAVAILABLE"}:
        if verification != "TRUSTED":
            authority_error = "There is no trusted execution or recovery verification role available."
        elif fallback_verified is not True:
            authority_error = "The execution role cannot act and no trusted fallback has been validated."
    rejects = []
    ranked = []
    cutoff = None
    incident_error = ""
    try:
        earliest, latest, cutoff = _incident_bounds(branch, incident, protection_window_minutes)
    except (ValueError, AttributeError, OverflowError) as exc:
        incident_error = str(exc) if isinstance(exc, ValueError) else "The incident has an invalid uncertainty interval."

    backup_counts = Counter(point.get("id") for point in candidates if isinstance(point.get("id"), str))
    duplicate_ids = {identifier for identifier, count in backup_counts.items() if count > 1}
    for point in candidates:
        evidence, captured = _candidate_evidence(branch, point, cutoff, duplicate_ids, readiness_error or authority_error)
        if evidence["eligible"]:
            evidence["reasons"].append("Published, verified and earlier than the incident safety cutoff.")
            evidence.update(_estimate(point, captured, earliest, latest, preferences))
            ranked.append((evidence, captured))
        else:
            rejects.append(evidence)
        evidence["readiness"] = _readiness(
            evidence, point, captured, cutoff, target_ready, dependency_ready,
            execution in {"TRUSTED", "CAUTION"} or (fallback_verified is True and verification == "TRUSTED"),
            preferences["objectives"],
        )
    ranked.sort(key=lambda item: (item[0]["ranking_score"], -item[1].timestamp(), item[0]["backup_id"]))
    ranked_evidence = [evidence for evidence, _ in ranked]
    for rank, evidence in enumerate(ranked_evidence, 1):
        evidence["rank"] = rank
    selected = ranked_evidence[0] if ranked_evidence else None
    safety_only = max(ranked, key=lambda item: (item[1], item[0]["backup_id"]))[0] if ranked else None
    ranking_explanation = "No candidate was ranked because mandatory checks did not pass."
    if selected and len(ranked_evidence) > 1:
        next_best = ranked_evidence[1]
        if selected["ranking_score"] == next_best["ranking_score"]:
            ranking_explanation = (
                f"{selected['backup_id']} and {next_best['backup_id']} have the same weighted score."
                " The tie was resolved by fresher UTC capture time, then backup ID."
            )
        else:
            ranking_explanation = (
                f"{selected['backup_id']} scored {selected['ranking_score']:.9g} compared with "
                f"{next_best['backup_id']} at {next_best['ranking_score']:.9g}. Lower weighted scores are preferred."
                " The candidate details show how freshness, duration and cost affected each score."
            )
    elif selected:
        ranking_explanation = f"{selected['backup_id']} was the only point that passed every mandatory check."

    uses_verified_fallback = False
    if target_ready is not True or dependency_ready is not True:
        decision = "SYSTEM_NOT_RECOVERY_READY"
        reason = readiness_error
    elif incident_error:
        decision = "NO_SAFE_RECOVERY_POINT"
        reason = incident_error
    elif execution in {"COMPROMISED", "UNAVAILABLE"} and verification != "TRUSTED":
        decision = "EMERGENCY_CONTAINMENT"
        reason = "There is no trusted execution or recovery verification role available."
    elif execution == "COMPROMISED" and fallback_verified is not True:
        decision = "ISOLATE_COMPROMISED_AGENT"
        reason = "Isolate the compromised execution role and verify a trusted fallback before creating an executable plan."
    elif execution == "UNAVAILABLE" and fallback_verified is not True:
        decision = "EMERGENCY_CONTAINMENT"
        reason = "There is no validated fallback for the unavailable execution role."
    elif verification in {"COMPROMISED", "UNAVAILABLE"}:
        decision = "SYSTEM_NOT_RECOVERY_READY"
        reason = readiness_error
    elif selected is None:
        decision = "NO_SAFE_RECOVERY_POINT"
        reason = "No published, verified backup predates the conservative incident cutoff."
    elif execution in {"COMPROMISED", "UNAVAILABLE"}:
        decision = "RECOVER_WITH_TRUSTED_AGENT"
        reason = "A verified fallback for the execution role can act after human approval."
        uses_verified_fallback = True
    elif selected["backup_id"] != latest_id:
        decision = "SELECT_ALTERNATIVE_RECOVERY_POINT"
        reason = "The latest-only candidate was rejected or ranked below another verified eligible point."
    elif risk in {"HIGH", "CRITICAL"} and execution == verification == "TRUSTED" and latest == earliest:
        decision = "RECOVER_WITH_TRUSTED_AGENT"
        reason = "High risk requires a trusted execution and verification path, with exact-plan human approval."
    elif execution != "TRUSTED" or verification != "TRUSTED" or latest > earliest or risk in {"HIGH", "CRITICAL"}:
        decision = "REQUIRE_HUMAN_APPROVAL"
        reason = "Incident uncertainty, high risk or a degraded logical role requires explicit operator review."
    else:
        decision = "SAFE_TO_RECOVER"
        reason = "The selected backup passed the mandatory checks. Restoration still requires explicit human approval."

    actionable = decision in ACTIONABLE_DECISIONS
    return {
        "decision": decision,
        "reason": reason,
        "selected_backup_id": selected["backup_id"] if actionable else None,
        "requires_approval": actionable,
        "candidates": ranked_evidence + rejects,
        "policy_version": POLICY_VERSION,
        "incident_id": incident.get("id"),
        "branch": branch,
        "cutoff_at": cutoff.isoformat() if cutoff else None,
        "latest_backup_baseline_id": latest_id,
        "safety_only_backup_id": safety_only["backup_id"] if safety_only else None,
        "ranking_explanation": ranking_explanation,
        "execution_role": EXECUTION_AGENT if actionable else None,
        "uses_verified_fallback": uses_verified_fallback,
        "agent_states": states,
        "ranking_assumptions": {**deepcopy(_RATE_ASSUMPTIONS), **preferences},
    }
