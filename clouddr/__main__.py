"""Operator commands invoked by the runtime owner or a job scheduler."""
import argparse
from datetime import timedelta
from getpass import getpass
import json
import os
import secrets

from werkzeug.security import generate_password_hash

from .fixtures import BRANCHES, generate_fixtures, generate_malformed_fixtures
from .policy import AGENT_NAMES, TRUST_STATES
from .runtime import Runtime
from .web import ROLES, USERNAME, create_app


def _initialize():
    mode = os.getenv("CLOUDDR_MODE", "local")
    runtime = Runtime(os.getenv("CLOUDDR_DATA_DIR", "runtime"), mode)
    path = runtime.root / "session.key"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "wb") as key_file:
            key_file.write(secrets.token_bytes(64))
            key_file.flush()
            os.fsync(key_file.fileno())
    return create_app()


def _user(service, username, role):
    if not USERNAME.fullmatch(username):
        raise SystemExit("Use a 2–64 character lowercase username")
    password = getpass("New password: ")
    if not 14 <= len(password) <= 512 or password != getpass("Confirm password: "):
        raise SystemExit("Passwords must match and contain 14–512 characters")
    with service.db.write() as conn:
        if conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise SystemExit("This username already exists")
        conn.execute("INSERT INTO users VALUES (?,?,?)", (username, generate_password_hash(password), role))
        service.db.audit(conn, "local-admin-cli", "USER_ADDED", username, {"role": role})


def main():
    parser = argparse.ArgumentParser(prog="python -m clouddr")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("init", help="Create a private runtime and its session key")
    user = sub.add_parser("add-user", help="Create a local account with an interactive password")
    user.add_argument("username")
    user.add_argument("role", choices=sorted(ROLES))
    sub.add_parser("seed-demo", help="Write valid fixtures and separate negative examples into an initialized demo runtime")
    monitor = sub.add_parser("collect", help="Collect telemetry with explicit scheduler execution")
    monitor.add_argument("branch", choices=[*BRANCHES, "all"])
    backup = sub.add_parser("scheduled-backup", help="Back up due branches with safe recent observations")
    backup.add_argument("--minimum-age-minutes", type=int, default=60)
    attest = sub.add_parser("attest-agent", help="Record administrator evidence for a logical role and invalidate prior approvals")
    attest.add_argument("name", choices=AGENT_NAMES)
    attest.add_argument("state", choices=sorted(TRUST_STATES))
    attest.add_argument("--score", type=int, help="Optional evidence-backed trust rating from 0 to 100")
    attest.add_argument("--fallback-verified", action=argparse.BooleanOptionalAction, default=None,
                        help="Record that the verification role reviewed a trusted fallback")
    sub.add_parser("evaluate-ai", help="Evaluate the seeded harmless train/calibration/holdout sets")
    sub.add_parser("evaluate-phase3", help="Measure the Phase 3 file detectors using independent synthetic splits")
    sub.add_parser("compare-recovery", help="Compare three recovery policies in shadow mode")
    sub.add_parser("demo-scenarios", help="Rehearse six scenarios with isolated local synthetic data")
    args = parser.parse_args()

    if args.action in {"evaluate-ai", "evaluate-phase3", "compare-recovery", "demo-scenarios"}:
        if args.action == "evaluate-ai":
            from .learning import evaluate_synthetic as run
        elif args.action == "evaluate-phase3":
            from .experiment import evaluate_phase3 as run
        elif args.action == "compare-recovery":
            from .policy_experiment import evaluate_recovery_policies as run
        else:
            from .demo import rehearse as run
        print(json.dumps(run(), indent=2, sort_keys=True))
        return
    app = _initialize() if args.action == "init" else create_app()
    service = app.extensions["clouddr"]
    if args.action == "init":
        print(f"Initialized {service.runtime.mode} mode")
    elif args.action == "add-user":
        _user(service, args.username, args.role)
    elif args.action == "seed-demo":
        if service.runtime.mode != "demo" or service.provider != "local":
            raise SystemExit("Fixture generation requires a dedicated local demo runtime")
        with service.runtime.exclusive():
            generate_fixtures(service.runtime.sources)
            generate_malformed_fixtures(service.runtime.root / "negative-fixtures")
            with service.db.write() as conn:
                service.db.audit(conn, "local-admin-cli", "DEMO_FIXTURES_GENERATED", detail={"branches": list(BRANCHES)})
        print(f"Generated synthetic files for {len(BRANCHES)} branches")
    elif args.action == "collect":
        from .telemetry import collect
        branches = BRANCHES if args.branch == "all" else (args.branch,)
        for branch in branches:
            print(json.dumps(collect(service, branch, "local-scheduler"), sort_keys=True))
    elif args.action == "attest-agent":
        from .workflow import Refusal
        try:
            evidence = service.attest_agent(args.name, args.state, "local-admin-cli",
                                            score=args.score,
                                            fallback_verified=args.fallback_verified)
        except Refusal as error:
            parser.error(str(error))
        print(json.dumps(evidence, sort_keys=True))
    else:
        from .workflow import Refusal
        if not 1 <= args.minimum_age_minutes <= 10080:
            parser.error("--minimum-age-minutes must be between 1 and 10080")
        for branch in BRANCHES:
            try:
                result = service.backup(branch, "local-scheduler", scheduled_interval=timedelta(minutes=args.minimum_age_minutes))
            except Refusal as error:
                print(json.dumps({"branch": branch, "status": "REFUSED", "reason": str(error)}))
            else:
                status = result.get("outcome", "PUBLISHED") if result else "NOT_DUE_OR_REVIEW"
                output = {"branch": branch, "backup": result if status == "PUBLISHED" else None, "status": status}
                if result and "decision" in result:
                    output["decision"] = result["decision"]
                print(json.dumps(output))


if __name__ == "__main__":
    main()
