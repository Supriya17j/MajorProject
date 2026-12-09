"""Bounded, version-aware backup storage for inert branch documents."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Protocol

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_BACKUP_BYTES = 64 * 1024 * 1024
MAX_FILES = 512
MAX_ARCHIVE_EXPANDED_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 512
FILE_TYPES = {".txt", ".csv", ".json", ".pdf", ".docx", ".xlsx", ".zip"}
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10)
}
OOXML_REQUIRED = {
    ".docx": ("word/document.xml", "document"),
    ".xlsx": ("xl/workbook.xml", "workbook"),
}


class StorageError(ValueError):
    """A backup could not be stored or safely verified."""


class Store(Protocol):
    def put(self, backup_id: str, relative_path: str, source: Path) -> str: ...

    def get(self, backup_id: str, relative_path: str, version: str, destination: Path) -> None: ...


def _check_id(backup_id: str) -> str:
    if not isinstance(backup_id, str) or not SAFE_ID.fullmatch(backup_id):
        raise StorageError("Invalid backup identifier")
    return backup_id


def _path_parts(relative_path: str) -> tuple[str, ...]:
    if not isinstance(relative_path, str) or not relative_path:
        raise StorageError("File path is missing")
    if len(relative_path.encode("utf-8", errors="surrogatepass")) > 768 or unicodedata.normalize("NFC", relative_path) != relative_path:
        raise StorageError("File path exceeds limits or is not normalized")
    parts = tuple(relative_path.split("/"))
    if len(parts) > 24:
        raise StorageError("File path exceeds depth limit")
    for part in parts:
        if (
            part in ("", ".", "..")
            or len(part.encode("utf-8", errors="surrogatepass")) > 255
            or part.endswith((" ", "."))
            or any(c in '<>:"\\|?*%' or unicodedata.category(c).startswith("C") for c in part)
            or part.split(".", 1)[0].upper() in WINDOWS_RESERVED
        ):
            raise StorageError("File path contains an unsafe component")
    return parts


class _PathIndex:
    def __init__(self) -> None:
        self.files: set[str] = set()
        self.directories: dict[str, str] = {}

    def add(self, name: str, *, directory: bool = False) -> None:
        parts = _path_parts(name)
        directory_parts = parts if directory else parts[:-1]
        for index in range(1, len(directory_parts) + 1):
            spelling = "/".join(directory_parts[:index])
            canonical = spelling.casefold()
            previous = self.directories.setdefault(canonical, spelling)
            if canonical in self.files or spelling != previous:
                raise StorageError("Backup paths collide")
        if directory:
            return
        canonical = name.casefold()
        if canonical in self.files or canonical in self.directories:
            raise StorageError("Backup paths collide")
        self.files.add(canonical)


def _version(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 1024 or value == "null":
        raise StorageError("Object has no immutable version identifier")
    if not value.isascii() or not value.isprintable() or value.isspace():
        raise StorageError("Object has an invalid version identifier")
    return value


def _copy_limited(source: BinaryIO, destination: BinaryIO, limit: int = MAX_FILE_BYTES) -> tuple[int, str]:
    digest = hashlib.sha256()
    length = 0
    while chunk := source.read(64 * 1024):
        length += len(chunk)
        if length > limit:
            raise StorageError("File exceeds the configured size limit")
        digest.update(chunk)
        destination.write(chunk)
    return length, digest.hexdigest()


def _sha256_path(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    length = 0
    with _regular_source_open(path) as handle:
        while chunk := handle.read(64 * 1024):
            length += len(chunk)
            if length > MAX_FILE_BYTES:
                raise StorageError("File exceeds the configured size limit")
            digest.update(chunk)
    return length, digest.hexdigest()


def _archive_readable(data: bytes, suffix: str) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if not entries or len(entries) > MAX_ARCHIVE_MEMBERS:
            raise StorageError("Archive member count is outside limits")
        if sum(entry.file_size for entry in entries) > MAX_ARCHIVE_EXPANDED_BYTES:
            raise StorageError("Archive exceeds the expanded size limit")
        members = _PathIndex()
        original_names = set()
        for entry in entries:
            name = entry.orig_filename
            directory = entry.is_dir()
            if name in original_names or entry.filename != name:
                raise StorageError("Duplicate or ambiguous archive member")
            original_names.add(name)
            members.add(name[:-1] if directory else name, directory=directory)
            mode = stat.S_IFMT(entry.external_attr >> 16)
            if mode not in (0, stat.S_IFDIR if directory else stat.S_IFREG) or entry.flag_bits & 1:
                raise StorageError("Archive contains an encrypted or unsupported member")
            if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise StorageError("Archive uses an unsupported compression method")
            leaf = PurePosixPath(name).name.casefold()
            if leaf in {"vbaproject.bin", "vbadata.xml"}:
                raise StorageError("Macro-enabled documents are outside the supported file types")
        if archive.testzip() is not None:
            raise StorageError("Archive member checksum verification failed")
        if suffix in OOXML_REQUIRED:
            main_file, main_tag = OOXML_REQUIRED[suffix]
            required = {"[Content_Types].xml": "Types", "_rels/.rels": "Relationships", main_file: main_tag}
            for name, tag in required.items():
                if name not in original_names:
                    raise StorageError("Office document is missing a required part")
                value = archive.read(name).decode("utf-8-sig")
                if "\0" in value or "<!DOCTYPE" in value.upper() or "<!ENTITY" in value.upper():
                    raise StorageError("Document XML contains a prohibited declaration")
                if ET.fromstring(value).tag.split("}")[-1] != tag:
                    raise StorageError("Office document has an invalid part")


def _validate_file(path: Path, name: str, expected: tuple[int, str] | None = None) -> None:
    suffix = PurePosixPath(name).suffix.lower()
    if suffix not in FILE_TYPES:
        raise StorageError("File type is outside the backup allowlist")
    try:
        with _regular_source_open(path) as handle:
            value = handle.read(MAX_FILE_BYTES + 1)
        if len(value) > MAX_FILE_BYTES:
            raise StorageError("File exceeds the configured size limit")
        if expected is not None and (len(value), hashlib.sha256(value).hexdigest()) != expected:
            raise StorageError("Backup document integrity verification failed")
        if suffix in {".zip", ".docx", ".xlsx"}:
            _archive_readable(value, suffix)
            return
        if suffix == ".pdf":
            match = re.search(rb"startxref\s+(\d+)\s+%%EOF\s*\Z", value)
            if not value.startswith(b"%PDF-") or not match or len(match.group(1)) > 10:
                raise StorageError("PDF structure check failed")
            offset = int(match.group(1))
            if offset >= len(value) or not re.match(rb"(?:xref\s|\d+\s+\d+\s+obj\b)", value[offset:]):
                raise StorageError("PDF cross-reference structure is unreadable")
            return
        content = value.decode("utf-8-sig")
        if "\0" in content:
            raise StorageError("Text file contains a NUL character")
        if suffix == ".json":
            json.loads(content)
        if suffix == ".csv":
            rows = csv.reader(io.StringIO(content), strict=True)
            header = next(rows, [])
            if not header or any(len(row) != len(header) for row in rows if row):
                raise StorageError("CSV rows do not match the header")
    except (OSError, UnicodeError, csv.Error, json.JSONDecodeError, RecursionError,
            zipfile.BadZipFile, ET.ParseError, RuntimeError, NotImplementedError) as exc:
        raise StorageError("File cannot be read as its declared type") from exc


def _regular_source_open(path: str | Path, *, dir_fd: int | None = None) -> BinaryIO:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags, dir_fd=dir_fd)
    try:
        mode = os.fstat(fd)
        if not stat.S_ISREG(mode.st_mode) or mode.st_nlink != 1:
            raise StorageError("Source must be a regular file with one link")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _snapshot(source: Path, snapshot: Path) -> list[dict]:
    records: list[dict] = []
    names = _PathIndex()
    total = 0
    if not hasattr(os, "fwalk"):
        raise StorageError("Storage snapshots require POSIX directory descriptors")
    source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        def fail_walk(error: OSError) -> None:
            raise error

        for dirname, directories, files, dir_fd in os.fwalk(".", dir_fd=source_fd, onerror=fail_walk):
            parent = PurePosixPath(dirname)
            for child in sorted(directories):
                name = (parent / child).as_posix()
                names.add(name, directory=True)
                if len(names.directories) > MAX_FILES:
                    raise StorageError("Backup contains too many directories")
                if not stat.S_ISDIR(os.stat(child, dir_fd=dir_fd, follow_symlinks=False).st_mode):
                    raise StorageError("Backup source contains a linked directory")
            directories.sort()
            for filename in sorted(files):
                if len(records) == MAX_FILES:
                    raise StorageError("Backup contains too many files")
                name = (parent / filename).as_posix()
                names.add(name)
                if PurePosixPath(name).suffix.lower() not in FILE_TYPES:
                    raise StorageError("File type is outside the backup allowlist")
                destination = snapshot.joinpath(*_path_parts(name))
                destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with _regular_source_open(filename, dir_fd=dir_fd) as handle, destination.open("xb") as copy:
                    before = os.fstat(handle.fileno())
                    size, sha256 = _copy_limited(handle, copy, min(MAX_FILE_BYTES, MAX_BACKUP_BYTES - total))
                    after = os.fstat(handle.fileno())
                    if (before.st_mtime_ns, before.st_ctime_ns, before.st_size) != (after.st_mtime_ns, after.st_ctime_ns, size):
                        raise StorageError("A source file changed during backup")
                _validate_file(destination, name)
                total += size
                records.append({"path": name, "size": size, "sha256": sha256})
    finally:
        os.close(source_fd)
    if not records:
        raise StorageError("Branch has no eligible source files")
    return sorted(records, key=lambda record: record["path"])


def _manifest_files(backup_id: str, manifest: dict) -> list[dict]:
    if not isinstance(manifest, dict) or set(manifest) != {"schema", "backup_id", "size", "files"}:
        raise StorageError("Backup manifest has an invalid shape")
    if type(manifest["schema"]) is not int or manifest["schema"] != 1 or manifest["backup_id"] != _check_id(backup_id):
        raise StorageError("Backup manifest identity does not match")
    records = manifest["files"]
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_FILES:
        raise StorageError("Backup manifest record count is outside limits")
    names = _PathIndex()
    total = 0
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "size", "sha256", "version"}:
            raise StorageError("Backup manifest record is invalid")
        names.add(record["path"])
        if type(record["size"]) is not int or not 0 <= record["size"] <= MAX_FILE_BYTES:
            raise StorageError("File size in manifest is invalid")
        if not isinstance(record["sha256"], str) or not SHA256.fullmatch(record["sha256"]):
            raise StorageError("File checksum in manifest is invalid")
        _version(record["version"])
        total += record["size"]
    if type(manifest["size"]) is not int or total > MAX_BACKUP_BYTES or total != manifest["size"]:
        raise StorageError("Backup manifest total size is invalid")
    return records


def manifest_digest(manifest: dict) -> str:
    """Fingerprint the canonical recorded manifest, including each object version."""
    return hashlib.sha256(
        json.dumps(manifest, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _verify_file(path: Path, record: dict) -> None:
    _validate_file(path, record["path"], (record["size"], record["sha256"]))


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class LocalStore:
    """Immutable first-write object keys beneath a private local store root."""

    def __init__(self, root: Path | str):
        self.root = Path(root).absolute()

    def _object(self, backup_id: str, relative_path: str, *, writing: bool) -> Path:
        parts = (_check_id(backup_id), *_path_parts(relative_path))
        root = self.root
        if writing:
            root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if root.is_symlink() or not root.is_dir():
            raise StorageError("Local backup store is unavailable")
        directory = root
        for part in parts[:-1]:
            child = directory / part
            if writing:
                try:
                    child.mkdir(mode=0o700)
                    _fsync_directory(directory)
                except FileExistsError:
                    pass
            directory = child
            if directory.is_symlink() or not directory.is_dir():
                raise StorageError("Local object directory is not safe")
        return directory / parts[-1]

    def put(self, backup_id: str, relative_path: str, source: Path) -> str:
        temporary = None
        try:
            target = self._object(backup_id, relative_path, writing=True)
            with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".pending-", delete=False) as handle:
                temporary = Path(handle.name)
                with _regular_source_open(source) as reader:
                    _, version = _copy_limited(reader, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.link(temporary, target, follow_symlinks=False)
            _fsync_directory(target.parent)
        except OSError as exc:
            raise StorageError("Local object could not be written without overwriting") from exc
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return version

    def get(self, backup_id: str, relative_path: str, version: str, destination: Path) -> None:
        if not isinstance(version, str) or not SHA256.fullmatch(version):
            raise StorageError("Invalid local object version")
        try:
            target = self._object(backup_id, relative_path, writing=False)
            with _regular_source_open(target) as source, destination.open("xb") as handle:
                _, actual = _copy_limited(source, handle)
                if actual != version:
                    raise StorageError("Stored local object version does not match")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise StorageError("Local object could not be read") from exc


class S3Store:
    """Versioned S3 objects. Infrastructure and credentials belong to the caller."""

    def __init__(self, client, bucket: str, prefix: str = "clouddr"):
        self.client = client
        self.bucket = bucket
        self.prefix = "/".join(_path_parts(prefix))
        if len(self.prefix.encode("utf-8")) > 100:
            raise StorageError("S3 key prefix exceeds the configured limit")

    def _key(self, backup_id: str, relative_path: str) -> str:
        return "/".join((self.prefix, _check_id(backup_id), *_path_parts(relative_path)))

    def for_branch(self, branch: str):
        if len(_path_parts(branch)) != 1:
            raise StorageError("Invalid branch prefix")
        return S3Store(self.client, self.bucket, f"{self.prefix}/{branch}")

    def _manifest_store(self):
        return S3Store(self.client, self.bucket, f"{self.prefix}/_manifests")

    def publish_manifest(self, backup_id: str, content: bytes) -> str:
        metadata_store = self._manifest_store()
        with tempfile.TemporaryDirectory(prefix="clouddr-manifest-") as directory:
            source = Path(directory) / "manifest.json"
            source.write_bytes(content)
            version = metadata_store.put(backup_id, "manifest.json", source)
        self.verify_manifest(backup_id, version, content)
        return version

    def verify_manifest(self, backup_id: str, version: str, expected: bytes) -> None:
        with tempfile.TemporaryDirectory(prefix="clouddr-manifest-read-") as directory:
            readback = Path(directory) / "manifest.json"
            self._manifest_store().get(backup_id, "manifest.json", version, readback)
            if readback.read_bytes() != expected:
                raise StorageError("Stored catalog manifest does not match")

    def put(self, backup_id: str, relative_path: str, source: Path) -> str:
        key = self._key(backup_id, relative_path)
        try:
            size, checksum = _sha256_path(source)
            encoded_checksum = base64.b64encode(bytes.fromhex(checksum)).decode("ascii")
            with _regular_source_open(source) as handle:
                response = self.client.put_object(
                    Bucket=self.bucket, Key=key, Body=handle, ContentLength=size, IfNoneMatch="*",
                    ChecksumAlgorithm="SHA256", ChecksumSHA256=encoded_checksum,
                )
            if response.get("ChecksumSHA256") != encoded_checksum:
                raise StorageError("S3 upload checksum could not be verified")
            return _version(response.get("VersionId"))
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError("Versioned S3 object upload failed") from exc

    def get(self, backup_id: str, relative_path: str, version: str, destination: Path) -> None:
        key = self._key(backup_id, relative_path)
        _version(version)
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=key, VersionId=version, ChecksumMode="ENABLED")
            with closing(response["Body"]) as reader:
                if response.get("VersionId") != version:
                    raise StorageError("Readback S3 object version does not match")
                length = response.get("ContentLength")
                if type(length) is not int or not 0 <= length <= MAX_FILE_BYTES:
                    raise StorageError("Readback S3 object length is invalid")
                with destination.open("xb") as handle:
                    written, checksum = _copy_limited(reader, handle, length)
                    if written != length:
                        raise StorageError("Readback S3 object length does not match")
                    encoded_checksum = base64.b64encode(bytes.fromhex(checksum)).decode("ascii")
                    if response.get("ChecksumSHA256") != encoded_checksum:
                        raise StorageError("Readback S3 object checksum does not match")
                    handle.flush()
                    os.fsync(handle.fileno())
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError("Versioned S3 object download failed") from exc

    def list_versions(self, backup_id: str) -> Iterator[tuple[str, str]]:
        """List all object versions for an operator's reconciliation, never for restore."""
        prefix = f"{self.prefix}/{_check_id(backup_id)}/"
        try:
            pager = self.client.get_paginator("list_object_versions")
            for page in pager.paginate(Bucket=self.bucket, Prefix=prefix):
                for row in page.get("Versions", []):
                    key = row["Key"]
                    if not key.startswith(prefix):
                        raise StorageError("Listed S3 object is outside the expected prefix")
                    relative = key[len(prefix):]
                    _path_parts(relative)
                    yield relative, _version(row["VersionId"])
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError("S3 object inventory failed") from exc


def create_backup(store: Store, backup_id: str, source: Path) -> dict:
    """Return a catalogworthy manifest after every stored object passes readback."""
    _check_id(backup_id)
    try:
        with tempfile.TemporaryDirectory(prefix="clouddr-snapshot-") as working:
            snapshot = Path(working) / "source"
            records = _snapshot(Path(source), snapshot)
            retrieved = Path(working) / "readback"
            for record in records:
                name = record["path"]
                path = snapshot.joinpath(*_path_parts(name))
                record["version"] = _version(store.put(backup_id, name, path))
                store.get(backup_id, name, record["version"], retrieved)
                _verify_file(retrieved, record)
                retrieved.unlink()
            return {"schema": 1, "backup_id": backup_id, "size": sum(item["size"] for item in records), "files": records}
    except OSError as exc:
        raise StorageError("Backup data could not be captured and verified") from exc


def stage_backup(store: Store, backup_id: str, manifest: dict, destination: Path) -> None:
    """Retrieve the manifest's exact versions and publish the complete inert stage."""
    records = _manifest_files(backup_id, manifest)
    destination = Path(destination)
    try:
        if destination.is_symlink() or (destination.exists() and (not destination.is_dir() or any(destination.iterdir()))):
            raise StorageError("Restore destination must be an empty private directory")
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(prefix=".pending-stage-", dir=destination.parent) as working:
            stage = Path(working)
            directories = {stage}
            for record in records:
                target = stage.joinpath(*_path_parts(record["path"]))
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                store.get(backup_id, record["path"], record["version"], target)
                _verify_file(target, record)
                directories.update(parent for parent in target.parents if parent.is_relative_to(stage))
            for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
                _fsync_directory(directory)
            os.replace(stage, destination)
            _fsync_directory(destination.parent)
    except OSError as exc:
        raise StorageError("Validated restore files could not be staged") from exc


def verify_tree(manifest: dict, destination: Path) -> None:
    """Verify the staged file set and bytes again before or after promotion."""
    backup_id = manifest.get("backup_id") if isinstance(manifest, dict) else None
    still_expected = {item["path"]: item for item in _manifest_files(backup_id, manifest)}
    expected_directories = {
        parent.as_posix() for name in still_expected for parent in PurePosixPath(name).parents if parent.parts
    }
    destination = Path(destination)
    if destination.is_symlink() or not destination.is_dir():
        raise StorageError("Staged directory is unavailable")
    try:
        for path in destination.rglob("*"):
            if path.is_symlink():
                raise StorageError("Staged directory contains a link")
            name = path.relative_to(destination).as_posix()
            if path.is_dir():
                if name not in expected_directories:
                    raise StorageError("Staged directory includes an unexpected folder")
                continue
            record = still_expected.pop(name, None)
            if record is None:
                raise StorageError("Staged directory includes an unexpected file")
            _verify_file(path, record)
    except OSError as exc:
        raise StorageError("Staged directory could not be verified") from exc
    if still_expected:
        raise StorageError("Staged directory is missing expected files")
