"""Repeatable Phase 3 rehearsal with private synthetic data and real Flask handlers."""
from datetime import timedelta
from pathlib import Path
import re
import secrets
import tempfile
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from .db import timestamp, utc_now
from .fixtures import generate_fixtures
from .learning import scan_files
from .web import create_app


def _session(app, username, password):
    client = app.test_client()
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    if not token:
        raise RuntimeError("Missing demo sign-in token")
    response = client.post("/login", data={"username": username, "password": password, "csrf_token": token[1]})
    if response.status_code != 302:
        raise RuntimeError("Demo sign-in failed")
    return client


def _post(client, endpoint, body=None, *, status, key=None):
    with client.session_transaction() as session:
        headers = {"X-CSRF-Token": session["csrf_token"]}
    if key:
        headers["Idempotency-Key"] = key
    response = client.post(endpoint, json=body or {}, headers=headers)
    if response.status_code != status:
        raise RuntimeError(f"{endpoint} returned {response.status_code}, expected {status}: {response.json}")
    return response.json


def _register_incident(operator, branch, kind, instant):
    at = timestamp(instant)
    return _post(operator, "/api/incidents", {
        "branch": branch, "kind": kind, "earliest_at": at, "latest_at": at,
    }, status=201)["incident"]


def _capture(operator, branch, now):
    with patch("clouddr.workflow.timestamp", return_value=timestamp(now)):
        return _post(operator, "/api/backups", {"branch": branch}, status=201)["backup"]


def _prove_restore(operator, approver, runtime, plan, source_before_restore, expected_bytes):
    endpoint = f'/api/plans/{plan["id"]}'
    key = secrets.token_hex(16)
    _post(operator, endpoint + "/restore", status=409, key=key)
    stage = _post(operator, endpoint + "/stage", status=200)["plan"]
    if stage["state"] != "STAGED" or not (runtime.staging / plan["id"]).is_dir():
        raise RuntimeError("Staging did not verify a private copy")
    if list(runtime.restored.iterdir()):
        raise RuntimeError("Staging created a final restore target")
    _post(operator, endpoint + "/approve", status=403)
    approved = _post(approver, endpoint + "/approve", status=200)["plan"]
    if approved["approval"]["actor"] == stage["stage_actor"]:
        raise RuntimeError("Stager and approver matched")
    restored = _post(operator, endpoint + "/restore", status=200, key=key)["plan"]
    target = runtime.restored / restored["target"]
    if scan_files(target) != expected_bytes or scan_files(runtime.sources / plan["branch"]) != source_before_restore:
        raise RuntimeError("Restored bytes or source isolation did not verify")
    report = restored["report"]
    if restored["state"] != "RESTORED" or not report["hash_verified"]:
        raise RuntimeError("Final restore was not verified")
    dashboard_plans = operator.get("/api/state").json["plans"]
    dashboard = next(item for item in dashboard_plans if item["id"] == plan["id"])
    if dashboard["state"] != "RESTORED" or dashboard["report"] != report:
        raise RuntimeError("Dashboard and verified recovery report differ")
    return report


def _ransomware_like_fixture(source):
    """Add paired inert note fixtures in a disposable scenario only."""
    directory = source / "training-notes"
    directory.mkdir()
    for index in range(16):
        # CSV bytes are also valid UTF-8 notes, letting the after snapshot remain safely readable.
        (directory / f"sample-{index:02}.txt").write_text(f"name,count\npractice item {index},{index + 1}\n")
    return directory


def _exercise(root, scenario):
    app = create_app({"DATA_DIR": root, "MODE": "demo", "STORE": "local",
                      "TESTING": True, "SECRET_KEY": secrets.token_bytes(32),
                      "REQUIRE_HTTPS": False, "SESSION_COOKIE_SECURE": False})
    service = app.extensions["clouddr"]
    runtime = service.runtime
    generate_fixtures(runtime.sources)
    admin_password, approver_password = (secrets.token_urlsafe(24) for _ in range(2))
    with service.db.write() as connection:
        connection.executemany("INSERT INTO users VALUES (?,?,?)",
                               [("demoadministrator", generate_password_hash(admin_password), "admin"),
                                ("demoapprover", generate_password_hash(approver_password), "approver")])
    operator = _session(app, "demoadministrator", admin_password)
    approver = _session(app, "demoapprover", approver_password)
    if operator.get("/api/state").json["user"]["role"] != "admin":
        raise RuntimeError("Administrator authentication did not verify")
    branch = "mumbai"
    source = runtime.sources / branch
    instant = utc_now()
    cutoff_time = instant - timedelta(minutes=1)
    result = {"scenario": scenario, "branch": branch, "clock": "synthetic capture and incident times",
              "authenticated_administrator": True, "unsafe_shadow_restore_executed": False}
    expected = scan_files(source)
    capture = latest = None
    if scenario == "ransomware_like":
        # This synthetic branch variant has no prior CSV, so its new suffix is observable.
        (source / "records" / "inventory.csv").unlink()
        files = _ransomware_like_fixture(source)
        expected = scan_files(source)
        capture = _capture(operator, branch, instant - timedelta(minutes=21))
        latest = _capture(operator, branch, instant - timedelta(minutes=4))
        _post(operator, "/api/monitor", {"branch": branch}, status=201)
        for index in range(13):
            (files / f"sample-{index:02}.txt").rename(files / f"sample-{index:02}.csv")
        observation = _post(operator, "/api/monitor", {"branch": branch}, status=201)["telemetry"]
        result["file_assessment"] = observation["details"]["files"]
        incident = _register_incident(operator, branch, "cyber", cutoff_time)
        retained = _post(operator, "/api/backups", {"branch": branch}, status=202)
        if retained["backup"] is not None or retained["decision"]["outcome"] != "RETAINED":
            raise RuntimeError("Investigative capture entered the ordinary catalog")
        result["backup_outcome"] = retained["decision"]["outcome"]
    elif scenario == "no_eligible_point":
        # A verified backup of another branch still cannot serve this incident.
        _capture(operator, "chennai", instant - timedelta(minutes=3))
        incident = _register_incident(operator, branch, "accidental_loss", cutoff_time)
    else:
        capture = _capture(operator, branch, instant - timedelta(minutes=3))
        kind = scenario
        if scenario == "accidental_loss":
            (source / "README.txt").unlink()
        elif scenario == "corruption":
            (source / "README.txt").write_text("Harmless altered demonstration content.\n")
        elif scenario == "compromised_logical_agent":
            service.attest_agent("Recovery Execution Agent", "COMPROMISED", "disposable-demo-owner", score=12)
            kind = "accidental_loss"
        incident = _register_incident(operator, branch, kind, cutoff_time)

    plan = _post(operator, "/api/plans", {"branch": branch, "incident_id": incident["id"], "profile": "cost"},
                 status=201)["plan"]
    state = operator.get("/api/state").json
    displayed_plan = next(item for item in state["plans"] if item["id"] == plan["id"])
    if displayed_plan != plan:
        raise RuntimeError("Dashboard data differs from the persisted plan")
    if scenario == "ransomware_like":
        rendered = next(item for item in state["telemetry"] if item["branch"] == branch)
        if rendered["details"]["files"] != result["file_assessment"] or rendered["details"]["files"]["severity"] != "HIGH":
            raise RuntimeError("Dashboard anomaly differs from the observed file evidence")
    if capture:
        ledger = next(item for item in state["backup_decisions"] if item["backup_id"] == capture["id"])
        if ledger["action"] != "CREATE_NORMAL_BACKUP" or ledger["outcome"] != "PUBLISHED":
            raise RuntimeError("The backup decision and published file backup differ")
        result["verified_backup_action"] = ledger["action"]
    result.update({
        "decision": plan["decision"], "reason": plan["reason"], "incident_kind": incident["kind"],
        "compared_candidates": len(plan["details"]["candidates"]),
        "selected_expected_earlier": bool(latest and capture and plan["selected_backup_id"] == capture["id"]),
        "ranking_profile": plan["details"]["ranking_assumptions"]["profile"],
        "candidate_evidence": plan["details"]["candidates"],
        "restored": False,
    })
    expected_decision = {
        "ransomware_like": "SELECT_ALTERNATIVE_RECOVERY_POINT", "accidental_loss": "SAFE_TO_RECOVER",
        "corruption": "SAFE_TO_RECOVER", "environment_failure": "SYSTEM_NOT_RECOVERY_READY",
        "compromised_logical_agent": "ISOLATE_COMPROMISED_AGENT", "no_eligible_point": "NO_SAFE_RECOVERY_POINT",
    }[scenario]
    if plan["decision"] != expected_decision:
        raise RuntimeError(f"{scenario} produced {plan['decision']}, expected {expected_decision}")
    if plan["state"] == "BLOCKED":
        _post(operator, f'/api/plans/{plan["id"]}/stage', status=409)
        _post(operator, f'/api/plans/{plan["id"]}/restore', status=409, key=secrets.token_hex(16))
        if list(runtime.restored.iterdir()):
            raise RuntimeError("A blocked scenario produced final output")
    else:
        source_before = scan_files(source)
        report = _prove_restore(operator, approver, runtime, plan, source_before, expected)
        result.update({"restored": True, "files": report["files"], "bytes": report["bytes"],
                       "stage_seconds": report["stage_seconds"], "restore_seconds": report["restore_seconds"],
                       "rpo_minutes": report["rpo_minutes"], "hash_verified": report["hash_verified"],
                       "estimated_rto_seconds": report["estimated_rto_seconds"],
                       "estimated_cost_usd": report["estimated_cost_usd"],
                       "rto_target_seconds": report["rto_target_seconds"],
                       "rpo_target_minutes": report["rpo_target_minutes"],
                       "separate_approval_verified": True})
    return result


def rehearse():
    """Exercise all six scenarios at once, with no persistent or cloud data."""
    scenarios = ("ransomware_like", "accidental_loss", "corruption", "environment_failure",
                 "compromised_logical_agent", "no_eligible_point")
    with tempfile.TemporaryDirectory(prefix="clouddr-phase3-rehearsal-") as root:
        results = [_exercise(Path(root) / name, name) for name in scenarios]
    return {"scope": "Disposable demo runtimes, real local files and Flask handlers", "scenarios": results}
