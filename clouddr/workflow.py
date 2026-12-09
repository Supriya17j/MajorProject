"""The only recovery executor. An exact staged plan needs two authenticated people."""
from datetime import timedelta
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import time
from uuid import uuid4

from .backup_agent import decide_backup
from .db import decode, encode, parse_utc, timestamp, utc_now
from .fixtures import BRANCHES
from .policy import ACTIONABLE_DECISIONS, AGENT_NAMES, POLICY_VERSION, TRUST_STATES, ranking_preferences, recommend
from .storage import LocalStore, StorageError, create_backup, manifest_digest, stage_backup, verify_tree


KINDS = {
    "cyber", "accidental_loss", "corruption", "dependency_failure",
    "environment_failure", "natural_disaster",
}
APPROVAL_TTL = timedelta(minutes=15)


class Refusal(Exception):
    def __init__(self, message, status=409):
        super().__init__(message)
        self.status = status


def require_branch(branch):
    if not isinstance(branch, str) or branch not in BRANCHES:
        raise Refusal("Select a known branch", 400)
    return branch


def new_id():
    return uuid4().hex


def document(row, fields):
    if row is None:
        return None
    for key in fields:
        row[key] = decode(row[key])
    return row


def audit_detail(plan, **extra):
    return {
        "branch": plan["branch"], "incident_id": plan["incident_id"],
        "backup_id": plan["selected_backup_id"], "policy_version": plan["policy_version"],
        **extra,
    }


def plan_digest(plan):
    bound = {key: plan[key] for key in (
        "id", "branch", "incident_id", "incident_revision", "selected_backup_id",
        "selected_digest", "target", "policy_version", "details",
    )}
    return hashlib.sha256(encode(bound).encode()).hexdigest()


class Workflow:
    def __init__(self, db, runtime, store, provider, profile=None):
        self.db = db
        self.runtime = runtime
        self.store = store
        self.provider = provider
        self.recovery_preferences = ranking_preferences(profile)
        self.file_detector = None
        self.file_model_status = "NOT_CONFIGURED"

    def _store_for(self, branch):
        return self.store.for_branch(require_branch(branch)) if self.provider == "s3" else self.store

    @staticmethod
    def _manifest_record(branch, captured_at, manifest):
        return encode({"branch": branch, "captured_at": captured_at, "manifest": manifest}).encode()

    def _verify_remote_manifest(self, store, backup, manifest):
        if self.provider == "s3":
            version = self.db.one("SELECT value FROM metadata WHERE key=?", (f'object_manifest:{backup["id"]}',))
            if not version:
                raise StorageError("A versioned catalog manifest is missing")
            store.verify_manifest(backup["id"], version["value"],
                                  self._manifest_record(backup["branch"], backup["captured_at"], manifest))

    def _backup_record(self, backup_id):
        return self.db.one("SELECT id,branch,captured_at,size,status,provider FROM backups WHERE id=?", (backup_id,))

    @staticmethod
    def _public_backup_decision(row):
        if row:
            row.pop("request_key", None)
            row.pop("source_event", None)
            document(row, ("decision",))
        return row

    def backup_decisions(self):
        return [self._public_backup_decision(row) for row in self.db.rows(
            "SELECT * FROM backup_decisions ORDER BY created_at DESC LIMIT 40"
        )]

    def _backup_result(self, row, scheduled):
        if row["outcome"] == "PUBLISHED":
            return self._backup_record(row["backup_id"])
        if row["outcome"] in {"RETAINED", "ALREADY_RETAINED"}:
            return {"outcome": row["outcome"], "decision": self._public_backup_decision(row)}
        if row["outcome"] == "FAILED":
            raise Refusal("Backup capture or verification failed", 422)
        if scheduled:
            return None
        raise Refusal(decode(row["decision"])["reason"])

    def _write_backup_decision(self, conn, entry, outcome, *, backup_id=None):
        conn.execute(
            """INSERT INTO backup_decisions(id,branch,actor,created_at,request_key,source_event,action,outcome,backup_id,decision)
                               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (entry["id"], entry["branch"], entry["actor"], entry["created_at"], entry["request_key"],
             entry["source_event"], entry["decision"]["action"], outcome, backup_id, encode(entry["decision"])),
        )
        self.db.audit(conn, entry["actor"], "BACKUP_AGENT_DECIDED", entry["id"], {
            "branch": entry["branch"], "action": entry["decision"]["action"], "outcome": outcome,
            "reason": entry["decision"]["reason"], "backup_id": backup_id,
        })
        if outcome == "REVIEW":
            self.db.audit(conn, entry["actor"], "BACKUP_HELD_FOR_REVIEW", entry["branch"],
                          {"decision_id": entry["id"]})

    def _backup_inputs(self, branch):
        observation = self._telemetry_row(branch)
        latest = self.db.one(
            """SELECT id,branch,captured_at,status,size,provider FROM backups
               WHERE branch=? AND status='AVAILABLE' ORDER BY captured_at DESC,id LIMIT 1""", (branch,)
        )
        if latest:
            mib_per_second = 25 if latest["provider"] == "local" else 10
            latest["estimated_restore_seconds"] = 5 + latest["size"] / 1024**2 / mib_per_second
        incident = self.db.one("SELECT id,branch,kind,status,simulated FROM incidents WHERE branch=? AND status='OPEN'", (branch,))
        return observation, latest, incident

    def _backup_policy(self, observation, latest, incident, schedule):
        objectives = self.recovery_preferences["objectives"]
        return decide_backup(
            now=utc_now(), telemetry=observation, latest_backup=latest, open_incident=incident,
            schedule_minutes=schedule.total_seconds() / 60 if schedule is not None else None,
            rpo_minutes=objectives["rpo_minutes"], rto_seconds=objectives["rto_seconds"],
        )

    def backup_advice(self, branch):
        require_branch(branch)
        return self._backup_policy(*self._backup_inputs(branch), timedelta(minutes=60))

    def backup(self, branch, actor, *, scheduled_interval=None, idempotency_key=None):
        require_branch(branch)
        with self.runtime.exclusive():
            if idempotency_key:
                previous = self.db.one("SELECT * FROM backup_decisions WHERE actor=? AND request_key=?",
                                       (actor, idempotency_key))
                if not previous:
                    legacy = self.db.one("SELECT value FROM metadata WHERE key=?",
                                         (f"backup:{actor}:{idempotency_key}",))
                    if legacy:
                        record = self._backup_record(legacy["value"])
                        if record["branch"] != branch:
                            raise Refusal("The backup request key is already in use")
                        return record
                else:
                    if previous["branch"] != branch:
                        raise Refusal("The backup request key is already in use")
                    return self._backup_result(previous, scheduled_interval is not None)

            observed, latest, incident = self._backup_inputs(branch)
            decision = self._backup_policy(observed, latest, incident, scheduled_interval)
            event = encode([observed.get("id") if observed else None, observed.get("cyber_id") if observed else None,
                            incident["id"] if incident else None])
            entry = {"id": new_id(), "branch": branch, "actor": actor, "created_at": timestamp(),
                     "request_key": idempotency_key, "source_event": event, "decision": decision}
            action = decision["action"]
            if action == "CREATE_NORMAL_BACKUP":
                self._capture_backup(entry)
            elif action == "RETAIN_SUSPICIOUS_BACKUP":
                self._retain_evidence(entry)
            else:
                with self.db.write() as conn:
                    self._write_backup_decision(conn, entry, "REVIEW" if action == "REQUEST_REVIEW" else "DEFERRED")
            row = self.db.one("SELECT * FROM backup_decisions WHERE id=?", (entry["id"],))
            return self._backup_result(row, scheduled_interval is not None)

    def _capture_backup(self, entry):
        branch, actor, captured = entry["branch"], entry["actor"], entry["created_at"]
        backup_id = new_id()
        started = time.perf_counter()
        manifest_version = None
        try:
            store = self._store_for(branch)
            manifest = create_backup(store, backup_id, self.runtime.sources / branch)
            if self.provider == "s3":
                manifest_version = store.publish_manifest(backup_id, self._manifest_record(branch, captured, manifest))
        except (StorageError, OSError, ValueError):
            with self.db.write() as conn:
                self._write_backup_decision(conn, entry, "FAILED")
                self.db.audit(conn, actor, "BACKUP_FAILED", backup_id, {"branch": branch})
            return
        with self.db.write() as conn:
            conn.execute("INSERT INTO backups VALUES (?,?,?,?,?,?,?,?)", (
                backup_id, branch, captured, manifest["size"], encode(manifest),
                manifest_digest(manifest), self.provider, "AVAILABLE",
            ))
            if manifest_version:
                conn.execute("INSERT INTO metadata VALUES (?,?)", (f"object_manifest:{backup_id}", manifest_version))
            self._write_backup_decision(conn, entry, "PUBLISHED", backup_id=backup_id)
            self.db.audit(conn, actor, "BACKUP_PUBLISHED", backup_id, {
                "branch": branch, "provider": self.provider, "files": len(manifest["files"]),
                "seconds": round(time.perf_counter() - started, 3), "decision_id": entry["id"],
            })

    def _retain_evidence(self, entry):
        prior = self.db.one(
            """SELECT id FROM backup_decisions WHERE branch=? AND source_event=? AND outcome='RETAINED'""",
            (entry["branch"], entry["source_event"]),
        )
        if prior:
            with self.db.write() as conn:
                self._write_backup_decision(conn, entry, "ALREADY_RETAINED")
            return
        evidence_id = new_id()
        try:
            manifest = create_backup(LocalStore(self.runtime.investigative), evidence_id,
                                     self.runtime.sources / entry["branch"])
        except (StorageError, OSError, ValueError):
            with self.db.write() as conn:
                self._write_backup_decision(conn, entry, "FAILED")
            return
        with self.db.write() as conn:
            self._write_backup_decision(conn, entry, "RETAINED")
            conn.execute("INSERT INTO investigative_captures VALUES (?,?,?,?,?)",
                         (evidence_id, entry["id"], manifest["size"], encode(manifest), manifest_digest(manifest)))
            self.db.audit(conn, entry["actor"], "INVESTIGATIVE_CAPTURE_RETAINED", entry["id"], {
                "branch": entry["branch"], "bytes": manifest["size"], "eligible_for_recovery": False,
            })

    def cyber_evidence(self, branch):
        row = self.db.one("SELECT id,observed_at,details FROM cyber_observations WHERE branch=? ORDER BY id DESC LIMIT 1",
                          (branch,))
        if not row:
            return {"status": "MISSING", "source": "operator-uploaded-csv"}
        data = decode(row["details"])
        age = utc_now() - parse_utc(row["observed_at"])
        return {**data, "id": row["id"], "observed_at": row["observed_at"], "source": "operator-uploaded-csv",
                "status": "OBSERVED" if timedelta() <= age <= timedelta(hours=1) else "STALE"}

    def _telemetry_row(self, branch):
        row = self.db.one("SELECT id,branch,observed_at,source,details FROM telemetry WHERE branch=? ORDER BY id DESC LIMIT 1", (branch,))
        cyber = self.cyber_evidence(branch)
        if row:
            row["details"] = decode(row["details"])
            row["details"]["cyber"] = cyber
            row["cyber_id"] = cyber.get("id")
        elif cyber.get("id"):
            row = {"id": None, "branch": branch, "cyber_id": cyber["id"], "observed_at": cyber["observed_at"],
                   "source": cyber["source"], "details": {"cyber": cyber}}
        return row

    @staticmethod
    def _high_risk(details):
        files = details.get("files", {})
        file_risk = files.get("risk_score")
        return (details.get("risk_level") in {"HIGH", "CRITICAL"} or files.get("severity") == "HIGH"
                or (file_risk is not None and file_risk >= 50))

    @staticmethod
    def incident_bounds(earliest_at, latest_at):
        try:
            earliest, latest = parse_utc(earliest_at), parse_utc(latest_at)
        except ValueError as error:
            raise Refusal(str(error), 400) from None
        if earliest > latest or latest > utc_now():
            raise Refusal("The earliest incident time must precede the latest, and neither may be in the future", 400)
        return timestamp(earliest), timestamp(latest)

    def incident(self, branch, kind, earliest_at, latest_at, actor, *, synthetic_practice=False):
        require_branch(branch)
        if not isinstance(kind, str) or kind not in KINDS:
            raise Refusal("Select a supported incident type", 400)
        earliest, latest = self.incident_bounds(earliest_at, latest_at)
        incident_id = new_id()
        with self.runtime.exclusive(), self.db.write() as conn:
            exists = conn.execute("SELECT id FROM incidents WHERE branch=? AND status='OPEN'", (branch,)).fetchone()
            if exists:
                raise Refusal("This branch already has an open incident")
            conn.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?)", (
                incident_id, branch, kind, earliest, latest, "OPEN", 1,
                int(self.runtime.mode == "demo" or synthetic_practice), timestamp(),
            ))
            self.db.audit(conn, actor, "INCIDENT_OPENED", incident_id, {"branch": branch, "kind": kind})
        return self.db.one("SELECT * FROM incidents WHERE id=?", (incident_id,))

    def update_incident(self, incident_id, actor, *, close=False, earliest_at=None, latest_at=None):
        bounds = None if close else self.incident_bounds(earliest_at, latest_at)
        with self.runtime.exclusive(), self.db.write() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if row is None or row["status"] != "OPEN":
                raise Refusal("Open incident not found", 404)
            if close:
                conn.execute("UPDATE incidents SET status='CLOSED',revision=revision+1 WHERE id=?", (incident_id,))
            else:
                conn.execute("UPDATE incidents SET earliest_at=?,latest_at=?,revision=revision+1 WHERE id=?",
                             (*bounds, incident_id))
            conn.execute("UPDATE plans SET state='STALE',approval=NULL WHERE incident_id=? AND state IN ('PLANNED','STAGED','APPROVED')",
                         (incident_id,))
            self.db.audit(conn, actor, "INCIDENT_CLOSED" if close else "INCIDENT_REVISED", incident_id,
                          {"branch": row["branch"], "revision": row["revision"] + 1})
        return self.db.one("SELECT * FROM incidents WHERE id=?", (incident_id,))

    def get_plan(self, plan_id):
        row = self.db.one("SELECT * FROM plans WHERE id=?", (plan_id,))
        if row is None:
            raise Refusal("Recovery plan not found", 404)
        return self.public_plan(row)

    def agent_evidence(self):
        record = self.db.one("SELECT value FROM metadata WHERE key='agent_evidence'")
        return decode(record["value"]) if record else {
            "states": dict.fromkeys(AGENT_NAMES, "TRUSTED"), "scores": {}, "fallback_verified": False,
        }

    def attest_agent(self, name, state, actor, *, score=None, fallback_verified=None):
        if name not in AGENT_NAMES or state not in TRUST_STATES:
            raise Refusal("Choose a logical agent and supported trust state", 400)
        if score is not None:
            if type(score) is not int or not 0 <= score <= 100:
                raise Refusal("Trust score must be an integer from 0 to 100", 400)
            derived = "TRUSTED" if score >= 80 else "CAUTION" if score >= 60 else "LOW_TRUST" if score >= 30 else "COMPROMISED"
            if derived != state:
                raise Refusal("The attested score does not match the trust band", 400)
        if fallback_verified is not None and name != "Recovery Verification Agent":
            raise Refusal("Only the verification role can be associated with a fallback attestation", 400)
        with self.runtime.exclusive():
            evidence = self.agent_evidence()
            evidence["states"][name] = state
            scores = evidence.setdefault("scores", {})
            if score is None:
                scores.pop(name, None)
            else:
                scores[name] = score
            if fallback_verified is not None:
                evidence["fallback_verified"] = bool(fallback_verified) and state == "TRUSTED"
            elif name == "Recovery Verification Agent" and state != "TRUSTED":
                evidence["fallback_verified"] = False
            with self.db.write() as conn:
                conn.execute("""INSERT INTO metadata VALUES ('agent_evidence',?)
                                ON CONFLICT(key) DO UPDATE SET value=excluded.value""", (encode(evidence),))
                conn.execute("UPDATE plans SET state='STALE',approval=NULL WHERE state IN ('PLANNED','STAGED','APPROVED')")
                self.db.audit(conn, actor, "LOGICAL_AGENT_EVIDENCE_UPDATED", name,
                              {"state": state, "score": score, "fallback_verified": evidence["fallback_verified"]})
        return evidence

    @staticmethod
    def public_plan(row):
        row.pop("restore_key", None)
        return document(row, ("details", "approval", "report"))

    def _environment(self, incident, size=0):
        space = shutil.disk_usage(self.runtime.root).free
        return space >= 64 * 1024 * 1024 + size and incident["kind"] != "environment_failure"

    def _candidates(self, branch, actor):
        rows = self.db.rows("SELECT * FROM backups WHERE branch=? ORDER BY captured_at DESC,id", (branch,))
        store = self._store_for(branch)
        for row in rows:
            manifest = None
            if row["status"] == "AVAILABLE":
                with tempfile.TemporaryDirectory(dir=self.runtime.pending, prefix="assessment-") as temp:
                    try:
                        manifest = decode(row["manifest"])
                        if row["digest"] != manifest_digest(manifest):
                            raise StorageError("Catalog digest mismatch")
                        self._verify_remote_manifest(store, row, manifest)
                        stage_backup(store, row["id"], manifest, Path(temp))
                    except (StorageError, OSError, ValueError):
                        self._quarantine(row["id"], actor, "Assessment readback failed")
                        row["status"] = "QUARANTINED"
            yield {
                "id": row["id"], "captured_at": row["captured_at"], "branch": row["branch"],
                "size": row["size"], "storage": row["provider"], "verified": row["status"] == "AVAILABLE",
                "eligible_state": row["status"],
                "file_count": len(manifest["files"]) if row["status"] == "AVAILABLE" and manifest else None,
            }

    def assess(self, branch, incident_id, actor, *, profile=None):
        require_branch(branch)
        try:
            preferences = (self.recovery_preferences
                           if profile is None or profile == self.recovery_preferences["profile"]
                           else ranking_preferences(profile))
        except ValueError:
            raise Refusal("Choose a supported recovery preference", 400) from None
        with self.runtime.exclusive():
            incident = self.db.one("SELECT * FROM incidents WHERE id=? AND branch=? AND status='OPEN'", (incident_id, branch))
            if incident is None:
                raise Refusal("The branch has no matching open incident", 404)
            observed = self._telemetry_row(branch)
            detection_evidence = {"status": "MISSING", "source": None, "advisory": True}
            if observed:
                age = utc_now() - parse_utc(observed["observed_at"])
                data = observed["details"]
                fresh = timedelta() <= age <= timedelta(hours=1)
                files, cyber = data.get("files", {}), data.get("cyber", {})
                model = files.get("model") or {}
                file_rules = files.get("rules", {})
                model_only = model.get("flagged") is True and not (file_rules.get("moderate") or file_rules.get("strong"))
                if fresh and self._high_risk(data):
                    incident["risk_level"] = "HIGH"
                elif fresh and ((files.get("severity") == "MEDIUM" and not model_only) or
                                (cyber.get("status") == "OBSERVED" and cyber.get("risk_level") in {"HIGH", "CRITICAL"})):
                    incident["risk_level"] = "HIGH"
                elif fresh:
                    incident["risk_level"] = data.get("risk_level")
                detection_evidence = {
                    "status": "OBSERVED" if fresh else "STALE", "source": observed["source"],
                    "observed_at": observed["observed_at"], "telemetry_id": observed.get("id"),
                    "file_status": files.get("status", "MISSING"),
                    "file_severity": files.get("severity", "UNKNOWN"),
                    "model_status": files.get("provenance", {}).get("model", "NOT_CONFIGURED") if fresh else "STALE",
                    "model_version": files.get("version"),
                    "model": model or None,
                    "cyber_status": cyber.get("status", "MISSING"), "cyber_id": cyber.get("id"),
                    "examples": list(files.get("explanations", ()))[:6], "advisory": True,
                }
            agent_evidence = self.agent_evidence()
            candidates = list(self._candidates(branch, actor))
            decision = recommend(branch, incident, candidates,
                                 target_ready=self._environment(incident, max((r["size"] for r in candidates), default=0)),
                                 dependency_ready=incident["kind"] != "dependency_failure",
                                 agent_states=agent_evidence["states"], fallback_verified=agent_evidence["fallback_verified"],
                                 preferences=preferences)
            decision["agent_scores"] = agent_evidence.get("scores", {})
            decision["detection_evidence"] = detection_evidence
            decision["incident_context"] = {
                name: incident[name] for name in ("id", "branch", "kind", "earliest_at", "latest_at", "simulated", "revision")
            }
            picked = decision["selected_backup_id"]
            digest = self.db.one("SELECT digest FROM backups WHERE id=?", (picked,))["digest"] if picked else None
            plan_id = new_id()
            target = f"{branch}/{plan_id}"
            with self.db.write() as conn:
                conn.execute(
                    """INSERT INTO plans(id,branch,incident_id,incident_revision,decision,reason,
                        selected_backup_id,selected_digest,state,policy_version,details,created_at,created_by,target)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (plan_id, branch, incident_id, incident["revision"], decision["decision"],
                     decision["reason"], picked, digest, "PLANNED" if picked else "BLOCKED",
                     decision["policy_version"], encode(decision), timestamp(), actor, target),
                )
                self.db.audit(conn, actor, "RECOVERY_DECIDED", plan_id, {
                    "branch": branch, "incident_id": incident_id, "backup_id": picked,
                    "decision": decision["decision"], "policy_version": decision["policy_version"],
                })
        return self.get_plan(plan_id)

    def _quarantine(self, backup_id, actor, reason):
        with self.db.write() as conn:
            conn.execute("UPDATE backups SET status='QUARANTINED' WHERE id=?", (backup_id,))
            conn.execute("""UPDATE plans SET state='STALE',approval=NULL WHERE selected_backup_id=?
                             AND state IN ('PLANNED','STAGED','APPROVED')""", (backup_id,))
            self.db.audit(conn, actor, "BACKUP_QUARANTINED", backup_id, {"reason": reason})

    def _bound_candidate(self, plan, actor):
        incident = self.db.one("SELECT * FROM incidents WHERE id=?", (plan["incident_id"],))
        backup = self.db.one("SELECT * FROM backups WHERE id=? AND branch=?", (plan["selected_backup_id"], plan["branch"]))
        if not (
            incident and incident["status"] == "OPEN" and incident["revision"] == plan["incident_revision"]
            and backup and backup["status"] == "AVAILABLE" and backup["digest"] == plan["selected_digest"]
            and backup["provider"] == self.provider and plan["policy_version"] == POLICY_VERSION
            and plan["target"] == f'{plan["branch"]}/{plan["id"]}'
            and plan["decision"] in ACTIONABLE_DECISIONS
            and plan["details"].get("decision") == plan["decision"]
            and plan["details"].get("selected_backup_id") == plan["selected_backup_id"]
            and plan["details"].get("requires_approval")
        ):
            with self.db.write() as conn:
                conn.execute("UPDATE plans SET state='STALE',approval=NULL WHERE id=?", (plan["id"],))
                self.db.audit(conn, actor, "PLAN_INVALIDATED", plan["id"], audit_detail(plan))
            raise Refusal("The incident or backup changed. Create a fresh assessment")
        if not self._environment(incident, backup["size"]) or incident["kind"] == "dependency_failure":
            raise Refusal("Recovery target or dependency is not ready")
        try:
            manifest = decode(backup["manifest"])
            if manifest_digest(manifest) != plan["selected_digest"]:
                raise StorageError("Catalog digest mismatch")
            self._verify_remote_manifest(self._store_for(plan["branch"]), backup, manifest)
        except (StorageError, OSError, ValueError):
            self._quarantine(backup["id"], actor, "Manifest changed")
            raise Refusal("Backup verification failed. Reassess for an earlier point", 422) from None
        return incident, manifest

    def stage(self, plan_id, actor):
        with self.runtime.exclusive():
            plan = self.get_plan(plan_id)
            if plan["state"] in {"STAGED", "APPROVED", "RESTORED"}:
                return plan
            if plan["state"] != "PLANNED":
                raise Refusal("This plan cannot be staged")
            _, manifest = self._bound_candidate(plan, actor)
            destination = self.runtime.staging / plan_id
            if destination.exists():
                shutil.rmtree(destination)
            start = time.perf_counter()
            try:
                stage_backup(self._store_for(plan["branch"]), plan["selected_backup_id"], manifest, destination)
            except (StorageError, OSError, ValueError):
                self._quarantine(plan["selected_backup_id"], actor, "Staged restore validation failed")
                raise Refusal("Staging failed. Reassess for an earlier eligible point", 422) from None
            with self.db.write() as conn:
                conn.execute("UPDATE plans SET state='STAGED',stage_actor=?,stage_seconds=? WHERE id=?",
                             (actor, time.perf_counter() - start, plan_id))
                self.db.audit(conn, actor, "RECOVERY_STAGED", plan_id, audit_detail(plan))
        return self.get_plan(plan_id)

    def approve(self, plan_id, actor):
        with self.runtime.exclusive():
            plan = self.get_plan(plan_id)
            if plan["state"] not in {"STAGED", "APPROVED"}:
                raise Refusal("Only a verified staged plan can be approved")
            if plan["stage_actor"] == actor:
                raise Refusal("A different authenticated approver is required", 403)
            _, manifest = self._bound_candidate(plan, actor)
            if plan["approval"] and parse_utc(plan["approval"]["expires_at"]) > utc_now():
                if plan["approval"]["actor"] != actor:
                    raise Refusal("An active approval is already recorded")
                return plan
            try:
                verify_tree(manifest, self.runtime.staging / plan_id)
            except (StorageError, OSError, ValueError):
                with self.db.write() as conn:
                    conn.execute("UPDATE plans SET state='STALE',approval=NULL WHERE id=?", (plan_id,))
                    self.db.audit(conn, actor, "STAGED_COPY_REJECTED", plan_id, audit_detail(plan))
                raise Refusal("The staged copy changed. Create a fresh assessment") from None
            approval = {"actor": actor, "plan_digest": plan_digest(plan), "recorded_at": timestamp(),
                        "expires_at": timestamp(utc_now() + APPROVAL_TTL)}
            with self.db.write() as conn:
                conn.execute("UPDATE plans SET state='APPROVED',approval=? WHERE id=?", (encode(approval), plan_id))
                self.db.audit(conn, actor, "RECOVERY_APPROVED", plan_id, audit_detail(plan, **approval))
        return self.get_plan(plan_id)

    def _paths(self, plan):
        branch_directory = self.runtime.restored / require_branch(plan["branch"])
        if branch_directory.is_symlink():
            raise Refusal("The recovery directory is unavailable")
        return self.runtime.pending / plan["id"], branch_directory / plan["id"]

    @staticmethod
    def _sync_directory(path):
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _finish(self, plan, incident, manifest, seconds, *, crash_reconciled=False):
        completed_at = timestamp()
        estimate = next(item for item in plan["details"]["candidates"] if item["backup_id"] == plan["selected_backup_id"])
        report = {
            "status": "RESTORED", "backup_id": plan["selected_backup_id"], "target": plan["target"],
            "files": len(manifest["files"]), "bytes": manifest["size"], "hash_verified": True,
            "stage_seconds": round(plan["stage_seconds"], 3), "restore_seconds": seconds,
            "incident_elapsed_seconds": None if crash_reconciled else round(
                (parse_utc(completed_at) - parse_utc(incident["earliest_at"])).total_seconds(), 3
            ),
            "rpo_minutes": estimate["estimated_rpo_minutes"],
            "rpo_upper_minutes": estimate["estimated_rpo_upper_minutes"],
            "estimated_rto_seconds": estimate["estimated_rto_seconds"],
            "estimated_cost_usd": estimate["estimated_cost_usd"],
            "estimated_cost_components_usd": estimate.get("estimated_cost_components_usd"),
            "ranking_profile": plan["details"].get("ranking_assumptions", {}).get("profile", "balanced"),
            "rpo_basis": "Age of the selected point at the conservative incident time and latest incident time",
            "rto_target_seconds": plan["details"].get("ranking_assumptions", {}).get("objectives", {}).get("rto_seconds", 300),
            "rpo_target_minutes": plan["details"].get("ranking_assumptions", {}).get("objectives", {}).get("rpo_minutes", 240),
            "completed_at": completed_at, "crash_reconciled": crash_reconciled,
        }
        with self.db.write() as conn:
            conn.execute("UPDATE plans SET state='RESTORED',report=? WHERE id=?", (encode(report), plan["id"]))
            self.db.audit(conn, plan["restore_actor"], "RECOVERY_VERIFIED", plan["id"], audit_detail(plan, **report))

    def _fail_restore(self, plan, reason):
        report = {"status": "FAILED", "reason": reason, "completed_at": timestamp(), "target": plan["target"]}
        with self.db.write() as conn:
            conn.execute("UPDATE plans SET state='FAILED',approval=NULL,report=? WHERE id=?", (encode(report), plan["id"]))
            self.db.audit(conn, plan["restore_actor"], "RECOVERY_FAILED", plan["id"], audit_detail(plan, **report))

    def restore(self, plan_id, actor, key):
        with self.runtime.exclusive():
            internal = self.db.one("SELECT * FROM plans WHERE id=?", (plan_id,))
            if internal is None:
                raise Refusal("Recovery plan not found", 404)
            prior_key = internal.get("restore_key")
            plan = self.public_plan(internal)
            if prior_key and prior_key == key and plan["restore_actor"] == actor:
                if plan["state"] == "FAILED":
                    raise Refusal("This restore attempt failed. Create a fresh assessment", 422)
                return plan
            if plan["state"] != "APPROVED":
                raise Refusal("A current exact-plan approval is required")
            approval = plan["approval"]
            if not approval or approval["plan_digest"] != plan_digest(plan):
                raise Refusal("A current exact-plan approval is required")
            if parse_utc(approval["expires_at"]) <= utc_now():
                raise Refusal("Approval expired. Ask a different Approver to review and renew this exact plan, then refresh before restoring.")
            if approval["actor"] == actor:
                raise Refusal("An approver cannot execute the approved plan", 403)
            incident, manifest = self._bound_candidate(plan, actor)
            pending, target = self._paths(plan)
            if pending.exists() or target.exists():
                raise Refusal("A restore target already exists. Reconciliation is required")
            with self.db.write() as conn:
                conn.execute("UPDATE plans SET state='RESTORING',restore_key=?,restore_actor=?,started_at=? WHERE id=?",
                             (key, actor, timestamp(), plan_id))
                self.db.audit(conn, actor, "RECOVERY_STARTED", plan_id, audit_detail(plan, target=plan["target"]))
            plan["restore_actor"] = actor
            start = time.perf_counter()
            try:
                stage_backup(self._store_for(plan["branch"]), plan["selected_backup_id"], manifest, pending)
                if utc_now() >= parse_utc(approval["expires_at"]):
                    raise StorageError("Approval expired during independent verification")
                target.parent.mkdir(parents=False, exist_ok=True, mode=0o700)
                if target.parent.is_symlink() or target.exists():
                    raise StorageError("Restore target is unavailable")
                os.rename(pending, target)
                self._sync_directory(target.parent)
                self._sync_directory(pending.parent)
                verify_tree(manifest, target)
            except (StorageError, OSError, ValueError):
                for path in (pending, target):
                    if path.is_dir() and not path.is_symlink():
                        shutil.rmtree(path)
                self._fail_restore(plan, "Final validation or publication failed")
                raise Refusal("Final validation or publication failed. Create a fresh assessment", 422) from None
            self._finish(plan, incident, manifest, round(time.perf_counter() - start, 3))
        return self.get_plan(plan_id)

    def reconcile(self):
        with self.runtime.exclusive():
            for row in self.db.rows("SELECT * FROM plans WHERE state='RESTORING'"):
                plan = self.public_plan(row)
                pending, target = self._paths(plan)
                if pending.is_dir() and not pending.is_symlink():
                    shutil.rmtree(pending)
                backup = self.db.one("SELECT manifest FROM backups WHERE id=?", (plan["selected_backup_id"],))
                incident = self.db.one("SELECT * FROM incidents WHERE id=?", (plan["incident_id"],))
                try:
                    if target.is_symlink() or not target.is_dir() or not backup or not incident:
                        raise StorageError("A completed target was not published")
                    manifest = decode(backup["manifest"])
                    if manifest_digest(manifest) != plan["selected_digest"]:
                        raise StorageError("Manifest digest changed")
                    verify_tree(manifest, target)
                except (StorageError, OSError, ValueError):
                    if target.is_dir() and not target.is_symlink():
                        shutil.rmtree(target)
                    self._fail_restore(plan, "Interrupted restore did not publish a verified target")
                else:
                    self._finish(plan, incident, manifest, None, crash_reconciled=True)
