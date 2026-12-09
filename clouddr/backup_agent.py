"""Explainable backup advice. The workflow owns all filesystem and storage effects."""

from collections.abc import Mapping
from datetime import datetime, timedelta
from math import isfinite

from .db import parse_utc


CREATE_NORMAL_BACKUP = "CREATE_NORMAL_BACKUP"
DEFER_BACKUP = "DEFER_BACKUP"
REQUEST_REVIEW = "REQUEST_REVIEW"
RETAIN_SUSPICIOUS_BACKUP = "RETAIN_SUSPICIOUS_BACKUP"
VERSION = "backup-agent-1.0"
MAX_OBSERVATION_AGE_MINUTES = 60
CYBER_INCIDENT_KINDS = {"cyber", "cyber_compromise", "ransomware"}


def _record(value):
    return value if isinstance(value, Mapping) else {}


def _number(value):
    if type(value) not in (int, float):
        return None
    return value if abs(value) <= 10**12 and isfinite(value) else None


def _at(value):
    if isinstance(value, datetime):
        if value.utcoffset() != timedelta(0):
            raise ValueError("The Backup Agent requires a UTC clock")
        return value
    return parse_utc(value)


def _age_minutes(now, observed_at):
    try:
        age = (now - _at(observed_at)).total_seconds() / 60
    except (OverflowError, ValueError):
        return None
    return age if age >= 0 else None


def _freshness(now, observation):
    if observation is None:
        return "MISSING", None
    age = _age_minutes(now, _record(observation).get("observed_at"))
    if age is None:
        return "INVALID", None
    return ("STALE" if age > MAX_OBSERVATION_AGE_MINUTES else "FRESH"), age


def _round_minutes(minutes):
    return round(minutes, 3) if minutes is not None else None


def decide_backup(*, now, telemetry, latest_backup, open_incident,
                  schedule_minutes=None, rpo_minutes=240, rto_seconds=300):
    """Choose an action using only supplied branch facts and an explicit UTC clock.

    Only CREATE_NORMAL_BACKUP permits the recovery-catalog capture path. A caller
    implementing forensic retention must keep it separate from normal storage.
    """
    now = _at(now)
    objectives = (rpo_minutes, rto_seconds) if schedule_minutes is None else (rpo_minutes, rto_seconds, schedule_minutes)
    if any(_number(value) is None or value <= 0 for value in objectives):
        raise ValueError("Backup objectives and scheduling intervals must be positive numbers")

    row = _record(telemetry)
    details = _record(row.get("details"))
    files = _record(details.get("files"))
    system = _record(details.get("system"))
    cyber = _record(details.get("cyber"))
    point = _record(latest_backup)
    incident = _record(open_incident)
    incident_active = bool(incident) and incident.get("status", "OPEN") != "CLOSED"
    scheduled = schedule_minutes is not None
    due_after = min(rpo_minutes, schedule_minutes) if scheduled else rpo_minutes

    telemetry_status, telemetry_age = _freshness(now, telemetry)
    files_status = files.get("status", "MISSING")
    file_score = _number(files.get("risk_score"))
    file_strong = _record(files.get("rules")).get("strong") is True
    file_moderate = _record(files.get("rules")).get("moderate") is True
    model_flag = _record(files.get("model")).get("flagged") is True
    cyber_score = _number(cyber.get("risk_score"))
    cyber_level = cyber.get("risk_level")
    cyber_high = cyber_level in ("HIGH", "CRITICAL") or (cyber_score is not None and cyber_score >= 75)
    cyber_age = _age_minutes(now, cyber.get("observed_at")) if "observed_at" in cyber else telemetry_age
    cyber_status = cyber.get("status", "MISSING")
    cyber_fresh = cyber_status == "OBSERVED" and cyber_age is not None and cyber_age <= MAX_OBSERVATION_AGE_MINUTES
    if cyber_status == "OBSERVED" and not cyber_fresh:
        cyber_status = "STALE_OR_INVALID"
    corroborated_cyber = cyber_high and cyber_fresh and cyber.get("verified") is True
    cpu = _number(system.get("cpu_percent"))
    memory = _number(system.get("memory_percent"))
    disk = _number(system.get("disk_percent"))
    host_observed = system.get("status") not in ("UNAVAILABLE", "MISSING", "STALE") and any(
        value is not None for value in (cpu, memory, disk, _number(system.get("risk_score")))
    )
    host_limited = (disk is not None and disk >= 95) or (memory is not None and memory >= 97)
    host_busy = (cpu is not None and cpu >= 90) or (memory is not None and memory >= 90)
    point_age = _age_minutes(now, point.get("captured_at")) if point.get("status") == "AVAILABLE" else None
    restore_estimate = _number(point.get("estimated_restore_seconds")) if point_age is not None else None
    due = point_age is None or point_age >= due_after

    provenance = {
        "telemetry": telemetry_status,
        "source": row.get("source"),
        "files": files_status,
        "system": "OBSERVED" if host_observed else system.get("status", "MISSING"),
        "cyber": cyber_status,
        "cyber_source": cyber.get("source"),
        "cyber_provenance": cyber.get("provenance"),
        "incident_simulated": bool(incident.get("simulated")) if incident_active else None,
        "file_provenance": files.get("provenance"),
        "file_input_scope": files.get("input_provenance"),
        "model_scope": _record(files.get("model")).get("scope"),
        "model_status": _record(files.get("provenance")).get("model"),
        "model_version": files.get("version"),
    }
    evidence = {
        "request": "SCHEDULED" if scheduled else "EXPLICIT",
        "latest_verified_backup_id": point.get("id") if point_age is not None else None,
        "backup_age_minutes": _round_minutes(point_age),
        "due_after_minutes": due_after,
        "backup_due": due,
        "telemetry_age_minutes": _round_minutes(telemetry_age),
        "incident_id": incident.get("id") if incident_active else None,
        "incident_kind": incident.get("kind") if incident_active else None,
        "rpo_objective_minutes": rpo_minutes,
        "rto_objective_seconds": rto_seconds,
        "latest_estimated_restore_seconds": restore_estimate,
        "file_risk_score": file_score,
        "file_rules_strong": file_strong,
        "file_rules_moderate": file_moderate,
        "file_model_flagged": model_flag,
        "file_model_score": _number(_record(files.get("model")).get("score")),
        "file_model_threshold": _number(_record(files.get("model")).get("threshold")),
        "cyber_level": cyber_level,
        "cyber_verified": corroborated_cyber,
        "cpu_percent": cpu,
        "memory_percent": memory,
        "disk_percent": disk,
    }

    def finish(action, reason, *support):
        return {"action": action, "allowed": action == CREATE_NORMAL_BACKUP,
                "reason": reason, "reasons": [reason, *support],
                "evidence": evidence, "provenance": provenance, "version": VERSION}

    branch_sources = {item["branch"] for item in (row, point, incident)
                      if isinstance(item.get("branch"), str) and item["branch"]}
    if len(branch_sources) > 1:
        return finish(REQUEST_REVIEW, "Backup evidence belongs to different branches")

    if telemetry_status == "FRESH" and files_status == "OBSERVED" and file_strong:
        branch_cyber_incident = incident_active and incident.get("kind") in CYBER_INCIDENT_KINDS
        if (branch_cyber_incident or corroborated_cyber) and not host_limited:
            return finish(RETAIN_SUSPICIOUS_BACKUP, "Retain an isolated investigation copy only",
                          "Multiple file indicators are supported by an open incident or independently verified cyber evidence",
                          "The copy is excluded from the recovery catalog")
        return finish(REQUEST_REVIEW, "Multiple measured file indicators require operator review")

    if incident_active:
        return finish(REQUEST_REVIEW, "Backup capture is paused during an open branch incident")

    if telemetry_status == "MISSING":
        if scheduled:
            return finish(DEFER_BACKUP, "Collect a fresh file and system observation before scheduling backups")
        return finish(CREATE_NORMAL_BACKUP, "Explicit baseline capture requires storage verification",
                      "Branch telemetry is missing. This is a supervised capture")

    legacy_high = file_score is not None and file_score >= 50
    unexplained_high = details.get("risk_level") in ("HIGH", "CRITICAL") and (
        not host_observed or _record(details.get("weather")).get("status") == "OBSERVED"
    )
    if telemetry_status == "FRESH" and files_status == "OBSERVED" and file_moderate and model_flag:
        return finish(REQUEST_REVIEW, "Measured file changes and an advisory model alert warrant review",
                      "The model does not establish malicious activity")
    if legacy_high or file_strong or cyber_high or unexplained_high:
        return finish(REQUEST_REVIEW, "Recent or unresolved high-risk indicators require operator review")
    if telemetry_status != "FRESH":
        return finish(DEFER_BACKUP if scheduled else REQUEST_REVIEW,
                      "Collect a new branch observation because current evidence is stale or invalid")
    if files_status != "OBSERVED":
        if not scheduled and files_status == "WARMING_UP" and not host_limited:
            return finish(CREATE_NORMAL_BACKUP, "Explicit baseline capture requires storage verification",
                          "An initial file observation exists. Change-rate evidence is still warming up")
        return finish(DEFER_BACKUP if scheduled else REQUEST_REVIEW,
                      "A usable comparison of branch file observations is required")
    if host_limited:
        return finish(REQUEST_REVIEW, "Measured memory or storage pressure needs operator review")
    if restore_estimate is not None and restore_estimate > rto_seconds:
        return finish(REQUEST_REVIEW, "The latest verified point exceeds the estimated restore duration objective")
    if scheduled and not host_observed:
        return finish(DEFER_BACKUP, "Scheduled capture needs usable system health data")
    if scheduled and not due:
        return finish(DEFER_BACKUP, "The latest verified backup is within the schedule and recovery objective")
    if scheduled and host_busy:
        if point_age is None or point_age >= rpo_minutes:
            return finish(REQUEST_REVIEW, "Host load is high while the verified point is missing or outside the recovery objective")
        return finish(DEFER_BACKUP, "Wait for host load to ease while the verified point is within the recovery objective")

    return finish(CREATE_NORMAL_BACKUP, "Publish a verified branch backup",
                  "Available file and cyber evidence did not trigger a review or isolation hold")
