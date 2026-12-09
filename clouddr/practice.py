"""A bounded, isolated classroom runtime using the ordinary recovery workflow."""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import tempfile

from .db import Database, decode, encode, parse_utc, timestamp, utc_now
from .intelligence import _matched_removals_and_additions
from .runtime import Runtime, private_directory
from .storage import LocalStore, StorageError, manifest_digest
from .telemetry import collect
from .workflow import Refusal, Workflow, new_id


BRANCH = "hyderabad"  # Only inside an isolated practice runtime and provider prefix.
SEED_COUNT = 32
MAX_RUNS = 8
MAX_CUSTOM_FILES = 8
MAX_FILE_BYTES = 2048
OLDER_MIN_AGE = timedelta(minutes=11)
NEWER_MAX_AGE = timedelta(minutes=9)
FRESH = timedelta(minutes=5)
RUN_ID = re.compile(r"[0-9a-f]{32}")
CUSTOM_NAME = re.compile(r"student-[a-z0-9][a-z0-9-]{0,23}\.txt")
FILE_NAME = re.compile(r"(?:note-\d{2}|reviewed-\d{2}|student-[a-z0-9][a-z0-9-]{0,23})\.txt", re.ASCII)
ACTION_LIMITS = {"edit": 30, "collect": 18, "backup": 8, "pattern": 4, "incident": 4,
                 "assess": 4, "stage": 5, "approve": 5, "restore": 5, "compare": 30}


def regular_text(root, name):
    if not FILE_NAME.fullmatch(name):
        raise Refusal("Use a practice text file name", 400)
    try:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_FILE_BYTES:
                raise Refusal("Cannot read this practice file safely", 422)
            data = handle.read(MAX_FILE_BYTES + 1)
        if len(data) != info.st_size:
            raise Refusal("The practice file changed during read", 409)
        return {"name": name, "size": len(data), "sha256": sha256(data).hexdigest(),
                "modified_at": timestamp(datetime.fromtimestamp(info.st_mtime, timezone.utc)),
                "content": data.decode("utf-8")}
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError):
        raise Refusal("Cannot read this practice file safely", 422) from None
    finally:
        os.close(directory)


def write_note(root, name, data):
    with tempfile.NamedTemporaryFile(dir=root.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temporary, root / name)
        finally:
            temporary.unlink(missing_ok=True)


def note(index):
    return f"Synthetic routine reporting entry {index}\n"


class PracticeHub:
    def __init__(self, main):
        self.main = main
        self.runtime = Runtime(main.runtime.root / "practice-lab", main.runtime.mode)
        self.runs = private_directory(self.runtime.root / "runs")
        self.active = {}
        for directory in self.runs.iterdir():
            if not RUN_ID.fullmatch(directory.name) or directory.is_symlink() or not directory.is_dir():
                continue
            self._open(directory.name).service.reconcile()

    def list_runs(self):
        return sorted([run.info for run in self.active.copy().values()], key=lambda run: run["created_at"], reverse=True)

    def _workflow(self, runtime, run_id):
        base = self.main.store
        if self.main.provider == "s3":
            store = base.for_branch("practice-lab").for_branch(run_id)
            identity = f"{store.bucket}/{store.prefix}"
        else:
            store, identity = LocalStore(runtime.objects), "local"
        service = Workflow(Database(runtime.root / "catalog.sqlite3"), runtime, store, self.main.provider, "cost")
        service.file_detector = self.main.file_detector
        service.file_model_status = self.main.file_model_status
        return service, identity

    def create(self, actor):
        with self.runtime.exclusive():
            if len(self.list_runs()) >= MAX_RUNS:
                raise Refusal("All practice runs are retained. Open an existing run or contact the lab owner.", 429)
            run_id = new_id()
            # An unfinished seed is never exposed as a run. Only the final rename publishes it.
            with tempfile.TemporaryDirectory(dir=self.runs, prefix=".prepare-") as working:
                runtime = Runtime(Path(working) / "run", self.runtime.mode)
                service, identity = self._workflow(runtime, run_id)
                service.db.initialize(runtime.mode, service.provider, identity)
                source = private_directory(runtime.sources / BRANCH)
                with runtime.exclusive():
                    for index in range(SEED_COUNT):
                        write_note(source, f"note-{index:02d}.txt", note(index).encode())
                info = {"id": run_id, "created_at": timestamp(), "actor": actor}
                with service.db.write() as conn:
                    conn.execute("INSERT INTO metadata VALUES ('practice_run',?)", (encode(info),))
                    service.db.audit(conn, actor, "PRACTICE_CREATED", run_id, {"files": SEED_COUNT})
                runtime.root.rename(self.runs / run_id)
            self._open(run_id)
        return info

    def _open(self, run_id):
        runtime = Runtime(self.runs / run_id, self.runtime.mode)
        service, _ = self._workflow(runtime, run_id)
        row = service.db.one("SELECT value FROM metadata WHERE key='practice_run'")
        run = PracticeRun(service, self.runtime, decode(row["value"]))
        self.active[run_id] = run
        return run

    def open(self, run_id):
        if run_id not in self.active:
            raise Refusal("Practice run not found", 404)
        return self.active[run_id]


class PracticeRun:
    def __init__(self, service, hub, info):
        self.service = service
        self.db = service.db
        self.runtime = service.runtime
        self.source = self.runtime.sources / BRANCH
        self.info = info
        self.hub = hub

    def _value(self, name):
        row = self.db.one("SELECT value FROM metadata WHERE key=?", (name,))
        return row["value"] if row else None

    @contextmanager
    def action(self, name, actor):
        # Serialize complete lab actions, including their checks, before entering the core writer lock.
        # The hub itself is a Runtime; use its lock for all lab actions so lock ordering stays fixed.
        with self.hub.exclusive():
            operation = "PRACTICE_" + name.upper()
            used = self.db.one("SELECT COUNT(*) AS used FROM audit WHERE action=?", (operation,))
            if used["used"] >= ACTION_LIMITS[name]:
                raise Refusal("This practice action has reached its per-run limit", 429)
            if self._value("practice_onset") and not self._value("practice_pattern_done") and name != "pattern":
                raise Refusal("Finish applying the interrupted practice pattern first")
            with self.db.write() as conn:
                self.db.audit(conn, actor, operation, self.info["id"])
            yield

    def _backups(self):
        return self.db.rows("SELECT id,captured_at,provider,status,size FROM backups ORDER BY captured_at,id")

    def _observation(self):
        onset = self._value("practice_onset")
        if onset:
            return self.db.one("SELECT * FROM telemetry WHERE observed_at>=? ORDER BY id LIMIT 1", (onset,))
        return self.db.one("SELECT * FROM telemetry ORDER BY id DESC LIMIT 1")

    def _changes(self, current):
        if not current or not current["snapshot"]:
            return None
        previous = self.db.one("SELECT snapshot FROM telemetry WHERE id<? AND snapshot!='null' ORDER BY id DESC LIMIT 1",
                               (current["id"],))
        old, new = decode(previous["snapshot"]) if previous else None, decode(current["snapshot"])
        if old is None or new is None:
            return None
        removed, added = old.keys() - new.keys(), new.keys() - old.keys()
        renamed = sorted(_matched_removals_and_additions(old, new, removed, added))
        return {"edited": sorted(name for name in old.keys() & new.keys() if old[name]["sha256"] != new[name]["sha256"]),
                "renamed": renamed, "removed": sorted(removed - {a for a, _ in renamed}),
                "added": sorted(added - {b for _, b in renamed})}

    def state(self):
        with self.runtime.exclusive():
            observed = self._observation()
            details = decode(observed["details"]) if observed else None
            backups = self._backups()
            onset = self._value("practice_onset")
            plans = self.db.rows("SELECT * FROM plans ORDER BY created_at DESC,id DESC")
            return {"run": self.info,
                    "files": [regular_text(self.source, file.name) for file in sorted(self.source.iterdir())],
                    "backups": backups, "onset": onset, "pattern_done": bool(self._value("practice_pattern_done")),
                    "next_backup_at": timestamp(parse_utc(backups[0]["captured_at"]) + OLDER_MIN_AGE) if backups and not onset else None,
                    "newer_expires_at": timestamp(parse_utc(backups[-1]["captured_at"]) + NEWER_MAX_AGE) if len(backups) >= 2 and not onset else None,
                    "detection": {"observed_at": observed["observed_at"], "risk_level": details["risk_level"],
                                  "files": details["files"], "changes": self._changes(observed)} if observed else None,
                    "alert": self.db.one("SELECT ts,detail FROM audit WHERE action='RISK_OBSERVED' ORDER BY id DESC LIMIT 1"),
                    "decisions": self.service.backup_decisions(), "incident": self.db.one("SELECT * FROM incidents"),
                    "plans": [self.service.public_plan(row) for row in plans], "server_at": timestamp()}

    def edit(self, name, content, expected):
        if not isinstance(name, str) or not CUSTOM_NAME.fullmatch(name):
            raise Refusal("Use student-name.txt with lowercase letters, digits or hyphens", 400)
        if not isinstance(content, str) or not all(char.isprintable() or char in "\n\t\r" for char in content):
            raise Refusal("Use plain text only", 400)
        data = content.encode("utf-8")
        if not data or len(data) > MAX_FILE_BYTES:
            raise Refusal("Enter between 1 and 2048 bytes of plain text", 413)
        if self._value("practice_onset"):
            raise Refusal("The source is frozen for this completed or active incident. Start another run to edit.")
        with self.runtime.exclusive():
            before = regular_text(self.source, name)
            if expected != (before["sha256"] if before else None):
                raise Refusal("This file changed or already exists. Open the current version and try again.")
            if not before and sum(bool(CUSTOM_NAME.fullmatch(p.name)) for p in self.source.iterdir()) >= MAX_CUSTOM_FILES:
                raise Refusal("The practice file count limit has been reached", 429)
            write_note(self.source, name, data)

    def scan(self, actor):
        if self._value("practice_onset") and self._observation():
            raise Refusal("The first post-change reading is already saved for this run")
        return collect(self.service, BRANCH, actor, synthetic_practice=True)

    def backup(self, actor, key):
        if self.db.one("SELECT 1 FROM incidents"):
            raise Refusal("The incident is recorded. Continue to recovery assessment.")
        backups = self._backups()
        observed = self._observation()
        now = utc_now()
        if not observed or now - parse_utc(observed["observed_at"]) > FRESH:
            raise Refusal("Collect a fresh practice scan before requesting a backup")
        if self.db.one("SELECT 1 FROM backup_decisions WHERE actor=? AND request_key=?", (actor, key)):
            return self.service.backup(BRANCH, actor, idempotency_key=key)
        if not self._value("practice_onset") and backups:
            if now < parse_utc(backups[0]["captured_at"]) + OLDER_MIN_AGE:
                raise Refusal("Wait until the earlier backup is 11 minutes old before making the newer backup")
            if len(backups) >= 2 and now - parse_utc(backups[-1]["captured_at"]) < NEWER_MAX_AGE:
                raise Refusal("A recent backup is already available. Apply the harmless change pattern next.")
        if len(backups) >= 4:
            raise Refusal("This run has reached its backup limit", 429)
        return self.service.backup(BRANCH, actor, idempotency_key=key)

    def pattern(self, actor):
        onset = self._value("practice_onset")
        if self._value("practice_pattern_done"):
            return {"onset": onset}
        with self.runtime.exclusive():
            if not onset:
                backups = self._backups()
                now = utc_now()
                observed = self._observation()
                if (len(backups) < 2 or now - parse_utc(backups[-1]["captured_at"]) >= NEWER_MAX_AGE
                        or now - parse_utc(backups[0]["captured_at"]) < OLDER_MIN_AGE):
                    raise Refusal("Use an earlier backup at least 11 minutes old and a newer backup under 9 minutes old")
                if not observed or now - parse_utc(observed["observed_at"]) > FRESH or not decode(observed["snapshot"]):
                    raise Refusal("Collect a fresh baseline scan first")
                if scan_hashes(self.source) != {name: item["sha256"] for name, item in decode(observed["snapshot"]).items()}:
                    raise Refusal("Files changed since the baseline scan. Collect telemetry again before applying the pattern.")
                onset = timestamp()
                with self.db.write() as conn:
                    conn.execute("INSERT INTO metadata VALUES ('practice_onset',?)", (onset,))
                    self.db.audit(conn, actor, "PRACTICE_PATTERN_STARTED", self.info["id"], {"onset": onset})
            # Resume safely after an interrupted write, keeping the original real onset.
            for index in range(11):
                name = f"note-{index:02d}.txt"
                original = note(index)
                changed = original + f"Harmless rehearsal text {index}\n" * 35
                current = regular_text(self.source, name)
                if current and current["content"] == original:
                    write_note(self.source, name, changed.encode())
                elif not current or current["content"] != changed:
                    raise Refusal("The generated practice file is not in its expected state")
            for index in range(11, 22):
                old, new = f"note-{index:02d}.txt", f"reviewed-{index:02d}.txt"
                old_file, new_file = regular_text(self.source, old), regular_text(self.source, new)
                if old_file and old_file["content"] == note(index) and not new_file:
                    (self.source / old).rename(self.source / new)
                elif old_file or not new_file or new_file["content"] != note(index):
                    raise Refusal("The generated practice file is not in its expected state")
            with self.db.write() as conn:
                conn.execute("INSERT INTO metadata VALUES ('practice_pattern_done',?)", (timestamp(),))
        return {"onset": onset}

    def incident(self, actor):
        existing = self.db.one("SELECT * FROM incidents")
        if existing:
            return existing
        onset = self._value("practice_onset")
        if not onset or not self._observation():
            raise Refusal("Apply the practice pattern and collect the post-change scan first")
        return self.service.incident(BRANCH, "cyber", onset, onset, actor, synthetic_practice=True)

    def assess(self, actor):
        incident = self.db.one("SELECT id FROM incidents WHERE status='OPEN'")
        if not incident:
            raise Refusal("Record the practice incident first")
        if self.db.one("SELECT 1 FROM plans WHERE state IN ('PLANNED','STAGED','APPROVED','RESTORING','RESTORED')"):
            raise Refusal("Continue the existing practice plan")
        return self.service.assess(BRANCH, incident["id"], actor, profile="cost")

    def _manifest(self, backup_id):
        row = self.db.one("SELECT * FROM backups WHERE id=? AND branch=?", (backup_id, BRANCH))
        if not row:
            raise Refusal("Practice backup not found", 404)
        manifest = decode(row.pop("manifest"))
        if manifest_digest(manifest) != row["digest"]:
            raise Refusal("The practice manifest did not pass verification", 422)
        return row, manifest

    def manifest(self, backup_id):
        row, manifest = self._manifest(backup_id)
        version = self._value("object_manifest:" + backup_id)
        store = self.service._store_for(BRANCH)
        remote = row["provider"] == "s3"
        return {"backup": row, "manifest": manifest, "version": version,
                "object_prefix": f"{store.prefix}/{backup_id}/" if remote else None,
                "manifest_key": f"{store.prefix}/_manifests/{backup_id}/manifest.json" if remote else None,
                "verified_at_publication": row["status"] == "AVAILABLE" and (bool(version) or not remote)}

    def compare(self, name, backup_id, plan_id):
        if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
            raise Refusal("Use a practice text file name", 400)
        with self.runtime.exclusive():
            result = {"source": regular_text(self.source, name), "backup": None, "stage": None, "restored": None}
            if not backup_id:
                return result
            row, manifest = self._manifest(backup_id)
            if row["status"] != "AVAILABLE":
                raise Refusal("The selected practice backup is unavailable", 422)
            record = next((file for file in manifest["files"] if file["path"] == name), None)
            plan = self.service.get_plan(plan_id) if plan_id else None
            if plan and (plan["branch"] != BRANCH or plan["selected_backup_id"] != backup_id
                         or plan["target"] != f"{BRANCH}/{plan_id}"):
                raise Refusal("Choose the backup selected by this practice plan", 400)
            if not record:
                return result
            if record["size"] > MAX_FILE_BYTES:
                raise Refusal("The practice file exceeds the preview limit", 422)
            store = self.service._store_for(BRANCH)
            try:
                self.service._verify_remote_manifest(store, row, manifest)
                with tempfile.TemporaryDirectory(dir=self.runtime.root, prefix=".read-") as directory:
                    store.get(backup_id, name, record["version"], Path(directory) / name)
                    result["backup"] = verified_preview(Path(directory), name, record)
            except StorageError:
                raise Refusal("Exact-version practice readback failed", 422) from None
            if plan and plan["state"] in {"STAGED", "APPROVED", "RESTORED"}:
                result["stage"] = verified_preview(self.runtime.staging / plan_id, name, record)
            if plan and plan["state"] == "RESTORED":
                result["restored"] = verified_preview(self.runtime.restored / BRANCH / plan_id, name, record)
            return result


def scan_hashes(source):
    return {path.name: regular_text(source, path.name)["sha256"] for path in source.iterdir()}


def verified_preview(directory, name, record):
    preview = regular_text(directory, name)
    if not preview or preview["sha256"] != record["sha256"] or preview["size"] != record["size"]:
        raise Refusal("Practice file did not match the backup manifest", 422)
    return dict(preview, verified=True, version=record["version"])
