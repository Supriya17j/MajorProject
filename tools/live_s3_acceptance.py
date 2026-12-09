"""Gated, synthetic-only S3 acceptance. Imports and default invocations make no AWS calls."""
import argparse
import base64
from dataclasses import dataclass
from datetime import timedelta
from getpass import getpass
import hashlib
import json
from pathlib import Path
import re
import secrets
import tempfile

from werkzeug.security import generate_password_hash

from clouddr.db import decode, utc_now
from clouddr.demo import _capture, _post, _register_incident, _session
from clouddr.fixtures import generate_fixtures
from clouddr.learning import scan_files
from clouddr.storage import manifest_digest, verify_tree
from clouddr.web import create_app


@dataclass(frozen=True)
class Scope:
    account: str
    bucket: str
    region: str
    prefix: str
    runtime_arn: str
    verifier_arn: str

    @property
    def owner(self):
        return {"Bucket": self.bucket, "ExpectedBucketOwner": self.account}


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute-live", action="store_true")
    for name in ("account", "bucket", "region", "workload-prefix", "run-id", "runtime-arn",
                 "verifier-arn", "verifier-profile", "authorization-ref"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--runtime-profile", help="Optional separately authorized short-lived workload profile")
    args = parser.parse_args(argv)
    checks = (
        (args.account, r"[0-9]{12}"),
        (args.bucket, r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"),
        (args.region, r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]"),
        (args.workload_prefix, r"[a-z0-9][a-z0-9-]{2,39}"),
        (args.run_id, r"[0-9a-f]{16}"),
        (args.authorization_ref, r"[A-Za-z0-9][A-Za-z0-9_.-]{2,79}"),
    )
    for value, pattern in checks:
        if not re.fullmatch(pattern, value):
            parser.error("Invalid account, bucket, region, prefix, run ID or authorization reference")
    arn_pattern = rf"arn:aws:sts::{args.account}:assumed-role/[A-Za-z0-9_+=,.@/-]+"
    if not all(re.fullmatch(arn_pattern, arn) for arn in (args.runtime_arn, args.verifier_arn)):
        parser.error("Supply exact short-lived assumed-role session ARNs in the approved account")
    if args.runtime_arn.rsplit("/", 1)[0] == args.verifier_arn.rsplit("/", 1)[0]:
        parser.error("Runtime and verifier need different authorized IAM roles")
    return args, Scope(args.account, args.bucket, args.region, f"{args.workload_prefix}/acceptance-{args.run_id}",
                       args.runtime_arn, args.verifier_arn)


def check_identity(sts, scope, expected):
    caller = sts.get_caller_identity()
    if caller["Account"] != scope.account or caller["Arn"] != expected:
        raise RuntimeError("AWS caller identity differs from the approved account or session ARN")
    return caller["Arn"]


def versions(s3, scope):
    result = s3.get_paginator("list_object_versions").paginate(
        **scope.owner, Prefix=scope.prefix + "/"
    )
    found = set()
    for page in result:
        if page.get("DeleteMarkers"):
            raise RuntimeError("Unexpected delete markers under the disposable prefix")
        for item in page.get("Versions", ()):
            if not item["Key"].startswith(scope.prefix + "/"):
                raise RuntimeError("Verifier listed an unexpected prefix")
            found.add((item["Key"], item["VersionId"]))
    return found


def bucket_preflight(s3, scope):
    region = s3.get_bucket_location(**scope.owner)["LocationConstraint"] or "us-east-1"
    if region != scope.region:
        raise RuntimeError("Approved bucket is in a different region")
    if s3.get_bucket_versioning(**scope.owner).get("Status") != "Enabled":
        raise RuntimeError("Versioning must be enabled")
    enc = s3.get_bucket_encryption(**scope.owner)["ServerSideEncryptionConfiguration"]["Rules"]
    if not enc or any(x.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") != "AES256" for x in enc):
        raise RuntimeError("Expected the approved SSE-S3 encryption configuration")
    block = s3.get_public_access_block(**scope.owner)["PublicAccessBlockConfiguration"]
    if not all(block.get(name) is True for name in (
        "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets",
    )):
        raise RuntimeError("All four public-access controls must be enabled")
    ownership = s3.get_bucket_ownership_controls(**scope.owner)["OwnershipControls"]["Rules"]
    if ownership != [{"ObjectOwnership": "BucketOwnerEnforced"}]:
        raise RuntimeError("Expected BucketOwnerEnforced ownership")
    if versions(s3, scope):
        raise RuntimeError("Acceptance prefix is not empty. Use a new approved run ID")


def independent_get(s3, scope, key, version, expected_sha, expected_length):
    if not key.startswith(scope.prefix + "/") or not version or version == "null":
        raise RuntimeError("Refusing an unbound independent read")
    obj = s3.get_object(**scope.owner, Key=key, VersionId=version, ChecksumMode="ENABLED")
    with obj["Body"] as body:
        data = body.read(expected_length + 1)
    observed = hashlib.sha256(data).hexdigest()
    checksum = base64.b64encode(bytes.fromhex(observed)).decode("ascii")
    if (obj.get("VersionId") != version or obj.get("ServerSideEncryption") != "AES256"
            or len(data) != expected_length or obj.get("ContentLength") != expected_length
            or observed != expected_sha or obj.get("ChecksumSHA256") != checksum):
        raise RuntimeError("Independent S3 version, checksum, length or encryption did not verify")
    return data


def independent_backup(s3, scope, service, backup):
    row = service.db.one("SELECT * FROM backups WHERE id=?", (backup["id"],))
    manifest = decode(row["manifest"])
    if manifest_digest(manifest) != row["digest"]:
        raise RuntimeError("Local catalog manifest digest does not verify")
    version = service.db.one("SELECT value FROM metadata WHERE key=?", (f'object_manifest:{row["id"]}',))["value"]
    expected = service._manifest_record(row["branch"], row["captured_at"], manifest)
    prefix = f'{scope.prefix}/{row["branch"]}'
    manifest_key = f'{prefix}/_manifests/{row["id"]}/manifest.json'
    raw = independent_get(s3, scope, manifest_key, version, hashlib.sha256(expected).hexdigest(), len(expected))
    remote = json.loads(raw)["manifest"]
    if remote != manifest or len(remote["files"]) < 2:
        raise RuntimeError("Versioned branch manifest or multi-file coverage did not verify")
    seen = {(manifest_key, version)}
    for f in remote["files"]:
        key = f'{prefix}/{row["id"]}/{f["path"]}'
        independent_get(s3, scope, key, f["version"], f["sha256"], f["size"])
        seen.add((key, f["version"]))
    return seen, remote


def exercise(scope, runtime_s3, verifier_s3, setup_passwords, obtain_approval):
    bucket_preflight(verifier_s3, scope)
    with tempfile.TemporaryDirectory(prefix="clouddr-live-s3-") as root:
        app = create_app({"DATA_DIR": Path(root) / "runtime", "MODE": "local", "STORE": "s3",
                          "S3_BUCKET": scope.bucket, "S3_PREFIX": scope.prefix, "S3_CLIENT": runtime_s3,
                          "SECRET_KEY": secrets.token_bytes(32), "TESTING": True,
                          "REQUIRE_HTTPS": False, "SESSION_COOKIE_SECURE": False})
        service = app.extensions["clouddr"]
        runtime = service.runtime
        generate_fixtures(runtime.sources)
        admin_password, approver_password = setup_passwords()
        if min(len(admin_password), len(approver_password)) < 14 or admin_password == approver_password:
            raise RuntimeError("Use distinct, disposable local passwords of at least 14 characters")
        with service.db.write() as conn:
            conn.executemany("INSERT INTO users VALUES (?,?,?)", [
                ("releaseadmin", generate_password_hash(admin_password), "admin"),
                ("releaseapprover", generate_password_hash(approver_password), "approver"),
            ])
        del approver_password
        operator = _session(app, "releaseadmin", admin_password)
        branch = "mumbai"
        before = scan_files(runtime.sources / branch)
        now = utc_now()
        earlier = _capture(operator, branch, now - timedelta(minutes=25))
        newest = _capture(operator, branch, now - timedelta(minutes=4))
        old_versions, manifest = independent_backup(verifier_s3, scope, service, earlier)
        new_versions, _ = independent_backup(verifier_s3, scope, service, newest)
        expected = old_versions | new_versions
        if versions(verifier_s3, scope) != expected or any(runtime.objects.iterdir()):
            raise RuntimeError("Version inventory differs from the independent manifest reads")

        invalid = runtime.sources / branch / "format-negative.txt"
        invalid.write_bytes(b"synthetic text\x00invalid for text storage")
        try:
            _post(operator, "/api/backups", {"branch": branch}, status=422)
        finally:
            invalid.unlink()
        if versions(verifier_s3, scope) != expected or len(service.db.rows("SELECT id FROM backups")) != 2:
            raise RuntimeError("Rejected source unexpectedly published a backup or cloud objects")

        incident = _register_incident(operator, branch, "cyber", now - timedelta(minutes=1))
        plan = _post(operator, "/api/plans", {"branch": branch, "incident_id": incident["id"], "profile": "cost"},
                     status=201)["plan"]
        rows = {item["backup_id"]: item for item in plan["details"]["candidates"]}
        if (plan["selected_backup_id"] != earlier["id"] or plan["decision"] != "SELECT_ALTERNATIVE_RECOVERY_POINT"
                or rows[newest["id"]]["eligible"]):
            raise RuntimeError("Unsafe timeline gate or earlier-point selection did not verify")

        endpoint = f'/api/plans/{plan["id"]}'
        key = secrets.token_hex(16)
        _post(operator, endpoint + "/restore", status=409, key=key)
        _post(operator, endpoint + "/stage", status=200)
        if any(runtime.restored.iterdir()):
            raise RuntimeError("Staging published a final target")
        _post(operator, endpoint + "/approve", status=403)
        confirmed_password = obtain_approval(plan)
        approver = _session(app, "releaseapprover", confirmed_password)
        del confirmed_password
        _post(approver, endpoint + "/approve", status=200)
        restored = _post(operator, endpoint + "/restore", status=200, key=key)["plan"]
        repeated = _post(operator, endpoint + "/restore", status=200, key=key)["plan"]
        if restored["report"] != repeated["report"]:
            raise RuntimeError("Recovery retry did not return the same execution")
        target = runtime.restored / restored["target"]
        verify_tree(manifest, target)
        if scan_files(target) != before or scan_files(runtime.sources / branch) != before:
            raise RuntimeError("Final bytes or source isolation did not verify")
        if versions(verifier_s3, scope) != expected:
            raise RuntimeError("Unexpected cloud writes during recovery")
        return {
            "scope": "synthetic branches, synthetic incident clock, independently versioned S3 reads",
            "bucket": scope.bucket, "prefix": scope.prefix, "versions_checked": sorted(expected),
            "earlier_backup_id": earlier["id"], "rejected_newest_backup_id": newest["id"],
            "rejection_reasons": rows[newest["id"]]["reasons"], "same_account_approval_denied": True,
            "before_approval_restore_denied": True, "invalid_source_rejected": True,
            "replay_verified": True, "report": restored["report"],
        }


def main():
    args, scope = arguments()
    if not args.execute_live:
        raise SystemExit("Offline only. No AWS calls were made. See LIVE_S3_ACCEPTANCE_TEST.md.")
    confirm = input(f"Authorized acceptance scope {scope.account}, {scope.bucket}/{scope.prefix}. Enter {args.authorization_ref}: ")
    if confirm != args.authorization_ref:
        raise SystemExit("Authorization reference confirmation did not match; no AWS calls made")
    import boto3
    from botocore.config import Config

    cfg = Config(connect_timeout=5, read_timeout=15, retries={"mode": "standard", "max_attempts": 2},
                 ignore_configured_endpoint_urls=True)
    runtime = boto3.Session(profile_name=args.runtime_profile, region_name=scope.region)
    verifier = boto3.Session(profile_name=args.verifier_profile, region_name=scope.region)
    caller = check_identity(runtime.client("sts", config=cfg), scope, scope.runtime_arn)
    reader = check_identity(verifier.client("sts", config=cfg), scope, scope.verifier_arn)

    def setup_passwords():
        return (getpass("Administrator: choose a disposable local password: "),
                getpass("Independent approver: privately choose another disposable local password: "))

    def approve(plan):
        challenge = f'APPROVE {plan["id"]}'
        print(f'Staged plan {plan["id"]}, branch {plan["branch"]}, '
              f'backup {plan["selected_backup_id"]}, target {plan["target"]}.')
        if input(f"Independent approver: verify the staged plan and type {challenge}: ") != challenge:
            raise RuntimeError("Independent approval confirmation failed")
        return getpass("Independent approver: enter the disposable local password: ")

    result = exercise(scope, runtime.client("s3", config=cfg), verifier.client("s3", config=cfg),
                      setup_passwords, approve)
    print(json.dumps({**result, "authorization_ref": args.authorization_ref, "runtime_caller": caller,
                      "verifier_caller": reader}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
