import hashlib
import io
import tempfile
import unittest
import zipfile
from copy import deepcopy
from pathlib import Path

from clouddr.fixtures import BRANCHES, generate_fixtures, generate_malformed_fixtures
from clouddr.storage import (
    LocalStore,
    S3Store,
    StorageError,
    create_backup,
    manifest_digest,
    stage_backup,
    verify_tree,
)


class MemoryS3:
    """Small client double. It makes no SDK or network calls."""

    def __init__(self):
        self.objects = {}
        self.reads = []
        self.list_call = None
        self.return_version = True
        self.flip_version = False
        self.fail_on_key = None

    def put_object(self, *, Bucket, Key, Body, ContentLength, IfNoneMatch, ChecksumAlgorithm, ChecksumSHA256):
        assert IfNoneMatch == "*" and ChecksumAlgorithm == "SHA256"
        if self.fail_on_key and Key.endswith(self.fail_on_key):
            raise OSError("fixture upload unavailable")
        address = (Bucket, Key)
        assert address not in self.objects
        content = Body.read()
        assert ContentLength == len(content)
        version = f"version-{len(self.objects) + 1}"
        self.objects[address] = (content, version, ChecksumSHA256)
        return {"VersionId": version if self.return_version else "null", "ChecksumSHA256": ChecksumSHA256}

    def get_object(self, *, Bucket, Key, VersionId, ChecksumMode):
        assert ChecksumMode == "ENABLED"
        self.reads.append((Key, VersionId))
        content, version, checksum = self.objects[(Bucket, Key)]
        assert version == VersionId
        return {
            "Body": io.BytesIO(content),
            "VersionId": "different-version" if self.flip_version else version,
            "ContentLength": len(content),
            "ChecksumSHA256": checksum,
        }

    def get_paginator(self, name):
        assert name == "list_object_versions"
        return self

    def paginate(self, *, Bucket, Prefix):
        self.list_call = (Bucket, Prefix)
        for (bucket, key), (_, version, _) in self.objects.items():
            if bucket == Bucket and key.startswith(Prefix):
                yield {"Versions": [{"Key": key, "VersionId": version}]}


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.source = self.root / "source"
        self.source.mkdir()
        for subdirectory, content in (("invoices", "First"), ("receipts", "Second")):
            path = self.source / subdirectory / "summary.txt"
            path.parent.mkdir()
            path.write_text(content, encoding="utf-8")
        self.store = LocalStore(self.root / "objects")

    def test_complete_local_backup_and_stage_preserve_nested_names(self):
        manifest = create_backup(self.store, "branch-001", self.source)
        files = [item["path"] for item in manifest["files"]]
        self.assertEqual(files, ["invoices/summary.txt", "receipts/summary.txt"])
        self.assertEqual(manifest["size"], 11)
        self.assertEqual(manifest["files"][0]["sha256"], hashlib.sha256(b"First").hexdigest())
        dest = self.root / "stage"
        dest.mkdir()

        stage_backup(self.store, "branch-001", manifest, dest)

        verify_tree(manifest, dest)
        self.assertEqual((dest / files[0]).read_bytes(), b"First")
        self.assertEqual((dest / files[1]).read_bytes(), b"Second")
        self.assertEqual(manifest_digest(dict(reversed(list(manifest.items())))), manifest_digest(manifest))

    def test_stage_and_final_checks_detect_changed_and_extra_files(self):
        manifest = create_backup(self.store, "branch-001", self.source)
        dest = self.root / "stage"
        stage_backup(self.store, "branch-001", manifest, dest)
        extra = dest / "unplanned.txt"
        extra.write_text("extra")
        with self.assertRaisesRegex(StorageError, "unexpected file"):
            verify_tree(manifest, dest)
        extra.unlink()
        (dest / "invoices" / "summary.txt").write_text("staged data was changed")
        with self.assertRaisesRegex(StorageError, "integrity verification"):
            verify_tree(manifest, dest)
        bad_object = self.store.root / "branch-001" / "receipts" / "summary.txt"
        bad_object.write_text("partial")
        fresh = self.root / "unused-stage"
        with self.assertRaisesRegex(StorageError, "object version does not match"):
            stage_backup(self.store, "branch-001", manifest, fresh)
        self.assertFalse(fresh.exists())

    def test_stage_leaves_existing_target_untouched(self):
        manifest = create_backup(self.store, "branch-001", self.source)
        destination = self.root / "stage"
        destination.mkdir()
        marker = destination / "existing.txt"
        marker.write_text("keep this file")
        with self.assertRaisesRegex(StorageError, "empty private directory"):
            stage_backup(self.store, "branch-001", manifest, destination)
        self.assertEqual(list(destination.iterdir()), [marker])
        self.assertEqual(marker.read_text(), "keep this file")

    def test_duplicate_and_ambiguous_manifest_paths_fail_before_stage(self):
        manifest = create_backup(self.store, "branch-001", self.source)
        for name in ("Invoices/other.txt", "invoices//other.txt", "invoices/summary.txt"):
            with self.subTest(name=name):
                changed_manifest = deepcopy(manifest)
                changed_manifest["files"][1]["path"] = name
                with self.assertRaises(StorageError):
                    stage_backup(self.store, "branch-001", changed_manifest, self.root / "stage")
        self.assertFalse((self.root / "stage").exists())

    def test_source_links_and_mislabeled_office_documents_fail(self):
        link = self.source / "extra.txt"
        link.symlink_to(self.source / "receipts" / "summary.txt")
        with self.assertRaises(StorageError):
            create_backup(self.store, "branch-001", self.source)
        link.unlink()
        (self.source / "fake.docx").write_text("This is plain text")
        with self.assertRaisesRegex(StorageError, "declared type"):
            create_backup(self.store, "branch-001", self.source)
        self.assertFalse(self.store.root.exists())

    def test_legitimate_zip_is_kept_as_opaque_document(self):
        with zipfile.ZipFile(self.source / "reports.zip", "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("2026/report.txt", "A benign compressed report")
        manifest = create_backup(self.store, "branch-001", self.source)
        stage = self.root / "stage"
        stage_backup(self.store, "branch-001", manifest, stage)
        self.assertTrue((stage / "reports.zip").is_file())
        self.assertFalse((stage / "2026").exists())

    def test_all_branch_fixtures_are_readable_and_negative_fixtures_are_isolated(self):
        fixtures = self.root / "synthetic"
        generate_fixtures(fixtures)
        malformed = self.root / "negative"
        generate_malformed_fixtures(malformed)
        for branch in BRANCHES:
            with self.subTest(branch=branch):
                manifest = create_backup(self.store, branch, fixtures / branch)
                self.assertEqual(len(manifest["files"]), 7)
                destination = self.root / "stage" / branch
                stage_backup(self.store, branch, manifest, destination)
                verify_tree(manifest, destination)
        with self.assertRaises(StorageError):
            create_backup(self.store, "negative", malformed)
        self.assertFalse((self.store.root / "negative").exists())

    def test_local_object_keys_cannot_be_reused(self):
        create_backup(self.store, "branch-001", self.source)
        changed = self.source / "invoices" / "summary.txt"
        changed.write_text("Changed source")
        with self.assertRaisesRegex(StorageError, "without overwriting"):
            self.store.put("branch-001", "invoices/summary.txt", changed)
        self.assertEqual((self.store.root / "branch-001" / "invoices" / "summary.txt").read_text(), "First")

    def test_s3_test_double_requires_exact_version_and_follows_all_pages(self):
        client = MemoryS3()
        store = S3Store(client, "isolated-test-bucket", "application/demo")
        self.assertFalse(client.objects)
        manifest = create_backup(store, "branch-001", self.source)
        expected = [
            ("application/demo/branch-001/invoices/summary.txt", "version-1"),
            ("application/demo/branch-001/receipts/summary.txt", "version-2"),
        ]
        self.assertEqual(client.reads, expected)
        self.assertEqual(list(store.list_versions("branch-001")), [
            ("invoices/summary.txt", "version-1"),
            ("receipts/summary.txt", "version-2"),
        ])
        self.assertEqual(client.list_call, ("isolated-test-bucket", "application/demo/branch-001/"))

        stage_backup(store, "branch-001", manifest, self.root / "stage")
        self.assertEqual(client.reads, expected * 2)
        verify_tree(manifest, self.root / "stage")

        client.flip_version = True
        with self.assertRaisesRegex(StorageError, "version does not match"):
            stage_backup(store, "branch-001", manifest, self.root / "failed-stage")
        self.assertFalse((self.root / "failed-stage").exists())

    def test_unversioned_or_incomplete_remote_backup_returns_no_manifest(self):
        client = MemoryS3()
        client.return_version = False
        with self.assertRaisesRegex(StorageError, "immutable version"):
            create_backup(S3Store(client, "isolated-test-bucket"), "branch-001", self.source)
        self.assertEqual(len(client.objects), 1)

        client = MemoryS3()
        client.fail_on_key = "receipts/summary.txt"
        with self.assertRaisesRegex(StorageError, "upload failed"):
            create_backup(S3Store(client, "isolated-test-bucket"), "branch-001", self.source)
        self.assertEqual(len(client.objects), 1)
