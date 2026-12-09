"""Authenticated HTTP boundary. Dashboard requests only read persisted snapshots."""
from datetime import timedelta
from hashlib import sha256
import hmac
import os
from pathlib import Path
import re
import secrets

from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from .db import Database, decode, encode, parse_utc, timestamp, utc_now
from .fixtures import BRANCHES
from .policy import AGENT_NAMES
from .runtime import Runtime
from .storage import LocalStore, S3Store
from .workflow import Refusal, Workflow, require_branch

OPERATORS = {"operator", "admin"}
APPROVERS = {"approver", "admin"}
ROLES = {"viewer", *OPERATORS, *APPROVERS}
USERNAME = re.compile(r"[a-z][a-z0-9_.-]{1,63}")
IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9_-]{8,80}")
PAGE_NAMES = {"/": "dashboard", "/risk-analysis": "risk", "/ai-detection": "ai",
              "/recovery": "recovery", "/recovery-results": "results"}
EVALUATION_PATH = Path(__file__).with_name("evidence") / "synthetic-file-evaluation.json"
PHASE3_MODEL_PATH = EVALUATION_PATH.with_name("phase3-model.json")
PHASE3_POLICY_PATH = EVALUATION_PATH.with_name("phase3-policy.json")
RECOVERY_PROFILES = ("balanced", "freshness", "speed", "cost")
OVERVIEW_TELEMETRY_SAMPLES = 16


def overview_history(db):
    counts = {branch: 0 for branch in BRANCHES}
    for row in db.rows("SELECT branch,COUNT(*) AS count FROM backups GROUP BY branch"):
        if row["branch"] in counts:
            counts[row["branch"]] = row["count"]

    # Each subquery uses the existing branch and id index to read a bounded slice.
    branch_select = """SELECT id,branch,observed_at,details FROM (
        SELECT id,branch,observed_at,details FROM telemetry WHERE branch=? ORDER BY id DESC LIMIT ?
    )"""
    params = tuple(value for branch in BRANCHES for value in (branch, OVERVIEW_TELEMETRY_SAMPLES))
    history = {branch: [] for branch in BRANCHES}
    query = " UNION ALL ".join([branch_select] * len(BRANCHES)) + " ORDER BY branch,id DESC"
    for row in db.rows(query, params):
        system = decode(row["details"]).get("system") or {}
        history[row["branch"]].append({
            "observed_at": row["observed_at"],
            **{metric: system.get(metric) for metric in ("cpu_percent", "memory_percent", "disk_percent")},
        })
    return {"backup_counts": counts, "telemetry": history, "telemetry_limit": OVERVIEW_TELEMETRY_SAMPLES}


def create_app(settings=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATA_DIR=os.getenv("CLOUDDR_DATA_DIR", "runtime"),
        MODE=os.getenv("CLOUDDR_MODE", "local"),
        STORE=os.getenv("CLOUDDR_STORE", "local"),
        S3_BUCKET=os.getenv("CLOUDDR_S3_BUCKET", ""),
        S3_PREFIX=os.getenv("CLOUDDR_S3_PREFIX", "clouddr"),
        RECOVERY_PROFILE=os.getenv("CLOUDDR_RECOVERY_PROFILE", "balanced"),
        FILE_MODEL=os.getenv("CLOUDDR_FILE_MODEL", "auto"),
        PRACTICE_ENABLED=os.getenv("CLOUDDR_PRACTICE_ENABLED", "0") == "1",
        PRACTICE_USERS=frozenset(name.strip() for name in os.getenv("CLOUDDR_PRACTICE_USERS", "").split(",") if name.strip()),
        TRUSTED_HOSTS=[name.strip() for name in os.getenv("CLOUDDR_HOSTS", "localhost,127.0.0.1").split(",") if name.strip()],
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.getenv("CLOUDDR_SECURE_COOKIE", "0") == "1",
        REQUIRE_HTTPS=os.getenv("CLOUDDR_REQUIRE_HTTPS", "0") == "1",
        SESSION_REFRESH_EACH_REQUEST=False,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
        MAX_CONTENT_LENGTH=1024 * 1024,
        MAX_FORM_MEMORY_SIZE=128 * 1024,
    )
    if settings:
        app.config.update(settings)
    if app.config["REQUIRE_HTTPS"] and not app.config["SESSION_COOKIE_SECURE"]:
        raise ValueError("HTTPS deployment requires secure session cookies")
    if app.config["FILE_MODEL"] not in ("auto", "off", "synthetic"):
        raise ValueError("Choose auto, off, or synthetic for CLOUDDR_FILE_MODEL")
    runtime = Runtime(app.config["DATA_DIR"], app.config["MODE"])
    key_file = runtime.root / "session.key"
    if not app.secret_key:
        if not key_file.is_file() or key_file.is_symlink():
            raise RuntimeError("Initialize this runtime with python -m clouddr init")
        if os.name == "posix" and (key_file.stat().st_mode & 0o077 or key_file.stat().st_uid != os.getuid()):
            raise RuntimeError("The runtime session key must belong to the service user and be private")
        app.secret_key = key_file.read_bytes()
        if len(app.secret_key) < 32:
            raise RuntimeError("The runtime session key is too short")

    provider = app.config["STORE"]
    if provider == "local":
        store, store_identity = LocalStore(runtime.objects), "local"
    elif provider == "s3" and runtime.mode != "demo" and app.config["S3_BUCKET"]:
        client = app.config.get("S3_CLIENT")
        if client is None:
            import boto3
            from botocore.config import Config
            client = boto3.client("s3", config=Config(connect_timeout=3, read_timeout=10,
                                                      retries={"mode": "standard", "max_attempts": 2}))
        store = S3Store(client, app.config["S3_BUCKET"], app.config["S3_PREFIX"])
        store_identity = f'{app.config["S3_BUCKET"]}/{app.config["S3_PREFIX"]}'
    else:
        raise ValueError("Choose local storage, or an explicitly configured versioned S3 bucket in local mode")

    db = Database(runtime.root / "catalog.sqlite3")
    db.initialize(runtime.mode, provider, store_identity)
    service = Workflow(db, runtime, store, provider, app.config["RECOVERY_PROFILE"])
    from .telemetry import configure_file_detector
    configure_file_detector(service, app.config["FILE_MODEL"], app.logger)
    service.reconcile()
    app.extensions["clouddr"] = service
    practice = None
    if app.config["PRACTICE_ENABLED"]:
        from .practice import PracticeHub
        if not app.config["PRACTICE_USERS"]:
            raise ValueError("Practice Files needs an explicit list of authorized application accounts")
        practice = PracticeHub(service)
    dummy_hash = generate_password_hash(secrets.token_hex(32))
    evaluation = decode(EVALUATION_PATH.read_text(encoding="utf-8"))
    model_evaluation = decode(PHASE3_MODEL_PATH.read_text(encoding="utf-8")) if PHASE3_MODEL_PATH.is_file() else None
    policy_evaluation = decode(PHASE3_POLICY_PATH.read_text(encoding="utf-8")) if PHASE3_POLICY_PATH.is_file() else None
    evaluation_summary = {"dataset": evaluation["dataset"], "heldout_windows": evaluation["heldout_count"],
                          "threshold": evaluation["threshold"], "confusion": evaluation["confusion"],
                          **{f"{name}_percent": round(score * 100, 2) for name, score in evaluation["metrics"].items()}}

    def csrf():
        return session.get("csrf_token")

    def new_csrf():
        session["csrf_token"] = secrets.token_urlsafe(32)
        return csrf()

    def session_digest():
        token = session.get("session_token")
        return sha256(token.encode()).hexdigest() if isinstance(token, str) else None

    def audit(actor, action, subject=None, detail=None):
        with db.write() as conn:
            db.audit(conn, actor, action, subject, detail)

    @app.before_request
    def check_request():
        if app.config["REQUIRE_HTTPS"] and not request.is_secure:
            return jsonify(error="HTTPS is required"), 400
        digest = session_digest()
        g.user = db.one("""SELECT users.username,users.role FROM sessions
                           JOIN users ON sessions.username=users.username
                           WHERE token_hash=? AND expires_at>?""", (digest, timestamp())) if digest else None
        api = request.path.startswith("/api/")
        if request.endpoint not in {"login", "static"} and not g.user:
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                audit("anonymous", "AUTHENTICATION_REQUIRED", detail={"endpoint": request.endpoint})
            if api:
                return jsonify(error="Your sign-in session expired or ended. Sign in again, reopen the same plan, and check its approval before retrying.",
                               code="AUTHENTICATION_REQUIRED"), 401
            return redirect(url_for("login", session="ended") if digest else url_for("login"))
        if request.method in {"GET", "HEAD", "OPTIONS"}:
            return None
        supplied = request.headers.get("X-CSRF-Token", "") if api else request.form.get("csrf_token", "")
        expected = csrf()
        if not expected or not isinstance(supplied, str) or not hmac.compare_digest(expected.encode(), supplied.encode()):
            audit(g.user["username"] if g.user else "anonymous", "CSRF_REJECTED", detail={
                "endpoint": request.endpoint,
                "reason": "missing" if not expected or not supplied else "mismatch",
            })
            if api:
                return jsonify(
                    error="This page’s security token is missing or no longer matches your sign-in. The action was blocked. "
                          "Reload this browser tab, sign in if prompted, then reopen the same plan and check its approval before trying again.",
                    code="INVALID_CSRF",
                ), 403
            return render_template("login.html", csrf_token=csrf() or new_csrf(),
                                   error="This form’s security token is no longer valid. Reload this browser tab before trying again."), 403
        return None

    @app.after_request
    def protect_response(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = ("default-src 'self'; object-src 'none'; base-uri 'none'; "
                                                       "frame-ancestors 'none'; form-action 'self'")
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        if app.config["SESSION_COOKIE_SECURE"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.errorhandler(Refusal)
    def refused(error):
        return jsonify(error=str(error)), error.status

    @app.errorhandler(HTTPException)
    def http_error(error):
        messages = {400: "Invalid request", 404: "Resource not found", 405: "Method not allowed",
                    413: "Upload exceeds the allowed size", 415: "Send a JSON request"}
        return jsonify(error=messages.get(error.code, "Request rejected")), error.code

    @app.errorhandler(Exception)
    def failed(error):
        if app.testing:
            raise error
        app.logger.error("Request failed: %s", type(error).__name__)
        return jsonify(error="Internal service error"), 500

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            if g.user:
                return redirect("/")
            message = ("Your sign-in session ended. Sign in again, then reopen your recovery plan and check its approval."
                       if request.args.get("session") == "ended" else None)
            return render_template("login.html", csrf_token=csrf() or new_csrf(), error=message)
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        valid_name = bool(USERNAME.fullmatch(username))
        label = username if valid_name else "invalid"
        recent = timestamp(utc_now() - timedelta(minutes=5))
        login_token = secrets.token_urlsafe(32)
        with db.write() as conn:
            conn.execute("DELETE FROM login_failures WHERE ts < ?", (recent,))
            failures = conn.execute("SELECT COUNT(*) n FROM login_failures WHERE username=?", (label,)).fetchone()["n"]
            user = (conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
                    if valid_name else None)
            permitted = failures < 8
            if not permitted:
                db.audit(conn, label, "LOGIN_THROTTLED")
            elif len(password) > 512 or not (check_password_hash(user["password_hash"] if user else dummy_hash, password) and user):
                conn.execute("INSERT INTO login_failures(username,ts) VALUES (?,?)", (label, timestamp()))
                db.audit(conn, label, "LOGIN_FAILED")
                permitted = False
            else:
                conn.execute("DELETE FROM login_failures WHERE username=?", (label,))
                conn.execute("DELETE FROM sessions WHERE expires_at<=? OR token_hash=?", (timestamp(), session_digest()))
                conn.execute("INSERT INTO sessions VALUES (?,?,?)",
                             (sha256(login_token.encode()).hexdigest(), username, timestamp(utc_now() + timedelta(hours=2))))
                db.audit(conn, label, "LOGIN_SUCCEEDED")
        if not permitted:
            return render_template("login.html", csrf_token=csrf(),
                                   error="Sign-in failed. Check your credentials or try again later."), 429 if failures >= 8 else 401
        session.clear()
        session["session_token"] = login_token
        session.permanent = True
        new_csrf()
        return redirect("/")

    @app.post("/logout")
    def logout():
        with db.write() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (session_digest(),))
            db.audit(conn, g.user["username"], "LOGOUT")
        session.clear()
        return redirect(url_for("login"))

    def can_practice():
        return practice is not None and g.user["role"] in OPERATORS | APPROVERS and g.user["username"] in app.config["PRACTICE_USERS"]

    def page():
        return render_template("console.html", page=PAGE_NAMES[request.path], user=g.user, csrf_token=csrf(),
                               practice_access=can_practice())

    for route, name in PAGE_NAMES.items():
        app.add_url_rule(route, f"page_{name}", page, methods=["GET"])

    def authorize(roles):
        if g.user["role"] not in roles:
            audit(g.user["username"], "AUTHORIZATION_REJECTED", detail={"operation": request.endpoint})
            raise Refusal("Insufficient permission", 403)
        return g.user["username"]

    def body(required=(), optional=()):
        if not request.is_json:
            raise Refusal("Send a JSON request", 415)
        data = request.get_json()
        if not isinstance(data, dict) or not set(required) <= data.keys() or data.keys() - set(required) - set(optional):
            raise Refusal("Invalid request fields", 400)
        return data

    def identifier(value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value):
            raise Refusal("Invalid resource identifier", 400)
        return value

    def key(required=False):
        value = request.headers.get("Idempotency-Key")
        if (value or required) and (not value or not IDEMPOTENCY_KEY.fullmatch(value)):
            raise Refusal("A valid request key is required", 400)
        return value

    @app.get("/api/state")
    def state():
        now = utc_now()
        samples = db.rows("""SELECT branch,observed_at,source,details FROM telemetry
                             WHERE id IN (SELECT MAX(id) FROM telemetry GROUP BY branch)
                             ORDER BY branch""")
        for row in samples:
            fresh = timedelta() <= now - parse_utc(row["observed_at"]) <= timedelta(hours=1)
            row["observed_status"] = "OBSERVED" if fresh else "STALE"
            row["details"] = decode(row["details"])
            row["details"]["cyber"] = service.cyber_evidence(row["branch"])
        logs = db.rows("SELECT ts,actor,action,subject,detail FROM audit ORDER BY id DESC LIMIT 30")
        plans = db.rows("SELECT * FROM plans ORDER BY created_at DESC LIMIT 35")
        raw_backups = db.rows("SELECT id,branch,captured_at,size,provider,status FROM backups ORDER BY captured_at DESC LIMIT 50")
        agents = service.agent_evidence()
        overview = {"overview": overview_history(db)} if request.args.get("view") == "overview" else {}
        return jsonify(
            branches=list(BRANCHES), user=g.user, demo_mode=runtime.mode == "demo", server_at=timestamp(now),
            backups=raw_backups, incidents=db.rows("SELECT * FROM incidents ORDER BY opened_at DESC LIMIT 50"),
            plans=[service.public_plan(p) for p in plans],
            telemetry=samples,
            backup_advice={b: service.backup_advice(b) for b in BRANCHES},
            backup_decisions=service.backup_decisions(),
            evaluation=evaluation_summary,
            evaluation_phase3=model_evaluation,
            recovery_evaluation=policy_evaluation,
            ranking_profiles=list(RECOVERY_PROFILES),
            default_ranking_profile=service.recovery_preferences["profile"],
            agents=[{"label": name, "status": agents["states"].get(name), "score": agents.get("scores", {}).get(name)}
                    for name in AGENT_NAMES],
            audit=[dict(row, detail=decode(row["detail"])) for row in logs],
            **overview,
        )

    @app.get("/api/plans/<plan_id>")
    def plan(plan_id):
        return jsonify(plan=service.get_plan(identifier(plan_id)))

    @app.get("/api/alerts")
    def alerts():
        rows = db.rows("""SELECT ts,actor,action,subject,detail FROM audit
                          WHERE action='RISK_OBSERVED' ORDER BY id DESC LIMIT 15""")
        blocked = db.rows("SELECT * FROM plans WHERE state='BLOCKED' ORDER BY created_at DESC LIMIT 15")
        return jsonify(alerts=[dict(row, detail=decode(row["detail"])) for row in rows],
                       blocked_plans=[service.public_plan(row) for row in blocked])

    @app.post("/api/monitor")
    def monitor():
        actor = authorize(OPERATORS)
        from .telemetry import collect
        return jsonify(telemetry=collect(service, require_branch(body(("branch",))["branch"]), actor)), 201

    @app.post("/api/risk/csv")
    def cyber_csv():
        actor = authorize(OPERATORS)
        from .telemetry import analyze_csv
        files = request.files.getlist("cyber_csv")
        if len(files) != 1:
            raise Refusal("Supply one telemetry CSV", 400)
        branch = require_branch(request.form["branch"]) if request.form.get("branch") else None
        result = analyze_csv(files[0].stream)
        with service.runtime.exclusive(), db.write() as conn:
            if branch:
                band = "HIGH" if result["anomaly_rate"] >= 35 else "MEDIUM" if result["anomaly_rate"] >= 15 else "LOW"
                conn.execute("INSERT INTO cyber_observations(branch,observed_at,actor,details) VALUES (?,?,?,?)",
                             (branch, timestamp(), actor, encode({**result, "risk_level": band,
                              "risk_score": result["anomaly_rate"],
                              "provenance": "operator-uploaded, in-sample signals; origin not independently verified"})))
            db.audit(conn, actor, "CSV_ANALYZED", branch, {"rows": result["records"], "anomalies": result["anomalies"]})
        return jsonify(analysis=result)

    @app.post("/api/backups")
    def backup():
        actor = authorize(OPERATORS)
        result = service.backup(body(("branch",))["branch"], actor, idempotency_key=key())
        if result.get("outcome") in {"RETAINED", "ALREADY_RETAINED"}:
            return jsonify(backup=None, decision=result["decision"]), 202
        return jsonify(backup=result), 201

    @app.post("/api/incidents")
    def incident():
        actor = authorize(OPERATORS)
        input_data = body(("branch", "kind", "earliest_at", "latest_at"))
        return jsonify(incident=service.incident(**input_data, actor=actor)), 201

    @app.post("/api/incidents/<incident_id>/revise")
    def revise_incident(incident_id):
        actor = authorize(OPERATORS)
        return jsonify(incident=service.update_incident(identifier(incident_id), actor, **body(("earliest_at", "latest_at"))))

    @app.post("/api/incidents/<incident_id>/close")
    def close_incident(incident_id):
        actor = authorize(OPERATORS)
        body()
        return jsonify(incident=service.update_incident(identifier(incident_id), actor, close=True))

    @app.post("/api/plans")
    def assess():
        actor = authorize(OPERATORS)
        payload = body(("branch", "incident_id"), ("profile",))
        profile = payload.get("profile")
        if "profile" in payload and (not isinstance(profile, str) or profile not in RECOVERY_PROFILES):
            raise Refusal("Choose a supported recovery preference", 400)
        return jsonify(plan=service.assess(payload["branch"], identifier(payload["incident_id"]), actor,
                                          profile=profile)), 201

    def action(plan_id, name, roles):
        actor = authorize(roles)
        body()
        plan_id = identifier(plan_id)
        try:
            if name == "restore":
                result = service.restore(plan_id, actor, key(required=True))
            else:
                result = getattr(service, name)(plan_id, actor)
        except Refusal as error:
            audit(actor, "RECOVERY_ACTION_REJECTED", plan_id,
                  {"operation": name, "status": error.status})
            raise
        return jsonify(plan=result)

    @app.post("/api/plans/<plan_id>/stage")
    def stage(plan_id):
        return action(plan_id, "stage", OPERATORS)

    @app.post("/api/plans/<plan_id>/approve")
    def approve(plan_id):
        return action(plan_id, "approve", APPROVERS)

    @app.post("/api/plans/<plan_id>/restore")
    def restore(plan_id):
        return action(plan_id, "restore", OPERATORS)

    def practice_access():
        if practice is None:
            raise Refusal("Practice Files is unavailable", 404)
        if not can_practice():
            raise Refusal("This account is not authorized for Practice Files", 403)

    @app.get("/practice")
    def practice_page():
        practice_access()
        return render_template("console.html", page="practice", user=g.user, csrf_token=csrf(), practice_access=True)

    @app.get("/api/practice")
    def practice_runs():
        practice_access()
        return jsonify(runs=practice.list_runs())

    @app.post("/api/practice")
    def practice_create():
        practice_access()
        request.max_content_length = 16 * 1024
        actor = authorize(OPERATORS)
        body()
        return jsonify(run=practice.create(actor)), 201

    @app.get("/api/practice/<run_id>")
    def practice_state(run_id):
        practice_access()
        return jsonify(practice.open(identifier(run_id)).state())

    @app.get("/api/practice/<run_id>/manifest/<backup_id>")
    def practice_manifest(run_id, backup_id):
        practice_access()
        return jsonify(practice.open(identifier(run_id)).manifest(identifier(backup_id)))

    @app.post("/api/practice/<run_id>/<operation>")
    def practice_action(run_id, operation):
        practice_access()
        request.max_content_length = 16 * 1024
        run = practice.open(identifier(run_id))
        action_roles = {"edit": OPERATORS, "collect": OPERATORS, "backup": OPERATORS, "pattern": OPERATORS,
                        "incident": OPERATORS, "assess": OPERATORS, "stage": OPERATORS, "restore": OPERATORS,
                        "approve": APPROVERS, "compare": OPERATORS | APPROVERS}
        if operation not in action_roles:
            raise Refusal("Practice action not found", 404)
        actor = authorize(action_roles[operation])
        if operation == "edit":
            payload = body(("name", "content", "expected"))
            with run.action(operation, actor):
                run.edit(**payload)
            return jsonify(saved=True)
        if operation == "compare":
            payload = body(("name", "backup_id", "plan_id"))
            for field in ("backup_id", "plan_id"):
                if payload[field] is not None:
                    identifier(payload[field])
            with run.action(operation, actor):
                return jsonify(run.compare(**payload))
        if operation in {"stage", "approve", "restore"}:
            plan_id = identifier(body(("plan_id",))["plan_id"])
            with run.action(operation, actor):
                if operation == "restore":
                    plan = run.service.restore(plan_id, actor, key(required=True))
                else:
                    plan = getattr(run.service, operation)(plan_id, actor)
            return jsonify(plan=plan)
        body()
        methods = {"collect": run.scan, "backup": run.backup, "pattern": run.pattern,
                   "incident": run.incident, "assess": run.assess}
        with run.action(operation, actor):
            outcome = run.backup(actor, key(required=True)) if operation == "backup" else methods[operation](actor)
        return jsonify(result=outcome)

    return app
