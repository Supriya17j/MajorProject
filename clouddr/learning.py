"""Measure file changes and evaluate an advisory Isolation Forest on inert data."""

from collections import Counter, defaultdict
from dataclasses import dataclass
import base64
import hashlib
import math
import os
from pathlib import Path
import random
import stat
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


MAX_FILES = 2048
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_SCAN_BYTES = 512 * 1024 * 1024
ENTROPY_SAMPLE_BYTES = 64 * 1024
HIGH_ENTROPY = 5.5
FEATURES = (
    "added_rate", "deleted_rate", "modified_rate", "renamed_rate",
    "high_entropy_noncompressed_rate", "compressed_change_rate", "byte_growth_ratio",
)
TRAIN_SEED = 8581
CALIBRATION_SEED = 26209
HOLDOUT_SEED = 79043
MODEL_SEED = 42
CALIBRATION_QUANTILE = 0.95
TRAIN_WINDOWS_PER_GROUP = 24
CALIBRATION_WINDOWS_PER_GROUP = 20
HOLDOUT_NORMAL_PER_GROUP = 24
HOLDOUT_ANOMALOUS_PER_GROUP = 18
NORMAL_GROUPS = ("ordinary", "normal_spike", "legitimate_archive")
ANOMALOUS_GROUPS = ("bulk_rename", "bulk_content_change", "bulk_mix")


class ScanError(ValueError):
    """The branch could not be safely measured."""


def _compressed(name: str, prefix: bytes) -> bool:
    suffix = Path(name).suffix.lower()
    if suffix in {".docx", ".xlsx", ".zip"}:
        return prefix.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    if suffix == ".gz":
        return prefix.startswith(b"\x1f\x8b")
    if suffix in {".jpg", ".jpeg"}:
        return prefix.startswith(b"\xff\xd8\xff")
    if suffix == ".png":
        return prefix.startswith(b"\x89PNG\r\n\x1a\n")
    return False


def _entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    return -sum((count / len(sample)) * math.log2(count / len(sample)) for count in Counter(sample).values())


def _describe_file(directory: int, name: str, declared: os.stat_result) -> dict:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    flags = os.O_RDONLY | nofollow | nonblock
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as handle:
        first = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(first.st_mode)
            or (first.st_dev, first.st_ino, first.st_size, first.st_ctime_ns)
            != (declared.st_dev, declared.st_ino, declared.st_size, declared.st_ctime_ns)
        ):
            raise ScanError("A branch file changed during collection")
        sample = handle.read(ENTROPY_SAMPLE_BYTES)
        digest = hashlib.sha256(sample)
        total = len(sample)
        for block in iter(lambda: handle.read(256 * 1024), b""):
            total += len(block)
            if total > declared.st_size:
                raise ScanError("A branch file grew during collection")
            digest.update(block)
        last = os.fstat(handle.fileno())
        if (
            total != declared.st_size
            or last.st_size != first.st_size
            or last.st_mtime_ns != first.st_mtime_ns
            or last.st_ctime_ns != first.st_ctime_ns
        ):
            raise ScanError("A branch file changed during collection")
    return {
        "size": declared.st_size,
        "sha256": digest.hexdigest(),
        "entropy": round(_entropy(sample), 4),
        "compressed": _compressed(name, sample),
    }


def scan_files(path: Path) -> dict[str, dict]:
    """Read a bounded branch snapshot without opening symlinks or extracting archives."""
    root = Path(path).absolute()
    if root.is_symlink() or not root.is_dir():
        raise ScanError("Branch data directory is unavailable")
    if not hasattr(os, "fwalk") or not getattr(os, "O_NOFOLLOW", 0):
        raise ScanError("Safe file observation requires descriptor-relative traversal")
    observed = {}
    scanned_bytes = scanned_dirs = 0

    def walk_error(error):
        raise ScanError("Branch files could not be enumerated") from error

    try:
        for current, subdirs, files, fd in os.fwalk(root, onerror=walk_error, follow_symlinks=False):
            relative_dir = Path(current).relative_to(root)
            scanned_dirs += 1
            if len(relative_dir.parts) > 12 or scanned_dirs + len(subdirs) > MAX_FILES:
                raise ScanError("Branch directory exceeds the observation limits")
            subdirs.sort()
            for child in subdirs:
                if stat.S_ISLNK(os.stat(child, dir_fd=fd, follow_symlinks=False).st_mode):
                    raise ScanError("Symlink excluded from branch observation")
            for name in sorted(files):
                item = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISREG(item.st_mode):
                    raise ScanError("Only regular branch files can be measured")
                scanned_bytes += item.st_size
                if (
                    len(observed) >= MAX_FILES
                    or item.st_size > MAX_FILE_BYTES
                    or scanned_bytes > MAX_SCAN_BYTES
                ):
                    raise ScanError("Branch data exceeds the observation limits")
                observed[(relative_dir / name).as_posix()] = _describe_file(fd, name, item)
    except OSError as error:
        raise ScanError("Branch file observation failed") from error
    return observed


def _unique_contents(snapshot: dict[str, dict]) -> dict[str, list[str]]:
    by_digest = defaultdict(list)
    for path, metadata in snapshot.items():
        by_digest[metadata["sha256"]].append(path)
    return by_digest


def compare_snapshots(previous: dict[str, dict], current: dict[str, dict]) -> dict:
    """Classify observed differences and produce branch-size-normalized features."""
    old_paths = previous.keys()
    new_paths = current.keys()
    added = new_paths - old_paths
    deleted = old_paths - new_paths
    before_digest = _unique_contents(previous)
    after_digest = _unique_contents(current)
    renamed = []
    for digest in sorted(before_digest.keys() & after_digest.keys()):
        old_names = before_digest[digest]
        new_names = after_digest[digest]
        if len(old_names) == len(new_names) == 1 and old_names[0] in deleted and new_names[0] in added:
            renamed.append((old_names[0], new_names[0]))
            deleted.remove(old_names[0])
            added.remove(new_names[0])
    modified = {
        name for name in old_paths & new_paths
        if previous[name]["sha256"] != current[name]["sha256"]
    }
    changes = [current[path] for path in added | modified]
    high_entropy = sum(not item["compressed"] and item["entropy"] >= HIGH_ENTROPY for item in changes)
    compressed = sum(item["compressed"] for item in changes)
    old_bytes = sum(item["size"] for item in previous.values())
    new_bytes = sum(item["size"] for item in current.values())
    scale = max(1, len(previous))
    features = {
        "added_rate": len(added) / scale,
        "deleted_rate": len(deleted) / scale,
        "modified_rate": len(modified) / scale,
        "renamed_rate": len(renamed) / scale,
        "high_entropy_noncompressed_rate": high_entropy / scale,
        "compressed_change_rate": compressed / scale,
        "byte_growth_ratio": min(5.0, (new_bytes - old_bytes) / max(1, old_bytes)),
    }
    return {
        "files_before": len(previous),
        "files_after": len(current),
        "added_count": len(added),
        "deleted_count": len(deleted),
        "modified_count": len(modified),
        "renamed_count": len(renamed),
        "compressed_change_count": compressed,
        "high_entropy_noncompressed_count": high_entropy,
        "features": {name: round(value, 6) for name, value in features.items()},
        "examples": {
            "added": sorted(added)[:5],
            "deleted": sorted(deleted)[:5],
            "modified": sorted(modified)[:5],
            "renamed": [{"from": old, "to": new} for old, new in sorted(renamed)[:5]],
        },
    }


def _vector(values: dict[str, float]) -> list[float]:
    return [float(values[name]) for name in FEATURES]


@dataclass(frozen=True)
class CalibratedDetector:
    model: object
    threshold: float

    def score(self, features: dict[str, float]) -> dict:
        raw = -float(self.model.score_samples([_vector(features)])[0])
        return {"score": round(raw, 8), "threshold": round(self.threshold, 8), "flagged": raw > self.threshold}


def fit_normal_baseline(training: list[dict], calibration: list[dict]) -> CalibratedDetector:
    """Fit on labeled-normal training windows and set a normal calibration cutoff."""
    from sklearn.ensemble import IsolationForest

    if len(training) < 20 or len(calibration) < 20:
        raise ValueError("At least 20 independent training and calibration windows are required")
    model = IsolationForest(n_estimators=100, contamination="auto", random_state=MODEL_SEED, n_jobs=1)
    model.fit([_vector(row) for row in training])
    scores = sorted(-float(value) for value in model.score_samples([_vector(row) for row in calibration]))
    threshold = scores[math.ceil(CALIBRATION_QUANTILE * len(scores)) - 1]
    return CalibratedDetector(model, threshold)


def _text(rng: random.Random, length: int, *, dense: bool = False) -> bytes:
    if dense:
        return base64.b64encode(rng.randbytes(length)) + b"\n"
    words = ("ledger", "table", "summary", "synthetic", "weekly", "sample", "records", "notes")
    return " ".join(rng.choices(words, k=length // 6)).encode() + b"\n"


def _synthetic_window(path: Path, rng: random.Random, group: str) -> dict[str, float]:
    before = path / "before"
    after = path / "after"
    before.mkdir(parents=True)
    after.mkdir()
    base_count = rng.randint(15, 24)
    if group == "ordinary":
        modifications, aliases, additions, removals, archives = (
            rng.randint(0, 3), rng.randint(0, 2), rng.randint(0, 3), rng.randint(0, 2), rng.randint(0, 1)
        )
    elif group == "normal_spike":
        modifications, aliases, additions, removals, archives = (
            rng.randint(4, 9), rng.randint(0, 3), rng.randint(3, 8), rng.randint(0, 3), rng.randint(0, 2)
        )
    elif group == "legitimate_archive":
        modifications, aliases, additions, removals, archives = (
            rng.randint(0, 4), rng.randint(0, 2), rng.randint(0, 2), rng.randint(0, 2), rng.randint(3, 6)
        )
    elif group == "bulk_rename":
        modifications, aliases, additions, removals, archives = (
            rng.randint(0, 2), rng.randint(4, 12), rng.randint(0, 1), rng.randint(0, 1), 0
        )
    elif group == "bulk_content_change":
        modifications, aliases, additions, removals, archives = (
            rng.randint(5, 11), rng.randint(0, 2), rng.randint(0, 3), rng.randint(0, 1), 0
        )
    elif group == "bulk_mix":
        modifications, aliases, additions, removals, archives = (
            rng.randint(3, 6), rng.randint(2, 5), rng.randint(2, 7), rng.randint(2, 4), rng.randint(0, 1)
        )
    else:
        raise ValueError("Unknown synthetic workload")

    (before / "notes").mkdir()
    (after / "notes").mkdir()
    changed = set(rng.sample(range(base_count), min(base_count, modifications + aliases + removals)))
    altered = sorted(changed)[:modifications]
    renamed = sorted(changed)[modifications:modifications + aliases]
    removed = sorted(changed)[modifications + aliases:]
    dense_edits = rng.randint(2, len(altered)) if group == "bulk_content_change" else (
        rng.randint(0, 2) if group == "bulk_mix" else 0
    )
    for index in range(base_count):
        name = f"note-{index:02d}.txt"
        payload = _text(rng, rng.randint(250, 1800))
        (before / "notes" / name).write_bytes(payload)
        if index in removed:
            continue
        if index in altered:
            payload = _text(rng, rng.randint(250, 2000), dense=index in altered[:dense_edits])
        if index in renamed:
            name = f"reviewed-{index:02d}.txt"
        (after / "notes" / name).write_bytes(payload)
    for index in range(additions):
        (after / "notes" / f"extra-{index:02d}.txt").write_bytes(_text(rng, rng.randint(220, 570)))
    for index in range(archives):
        archive_member = ZipInfo("reports/synthetic.txt")
        archive_member.compress_type = ZIP_DEFLATED
        with ZipFile(after / f"report-{index:02d}.zip", "w") as archive:
            archive.writestr(archive_member, _text(rng, rng.randint(800, 3000), dense=True))
    return compare_snapshots(scan_files(before), scan_files(after))["features"]


def _split(path: Path, seed: int, normal_per_group: int, anomalous_per_group: int = 0) -> list[tuple[str, dict]]:
    rng = random.Random(seed)
    groups = [(name, normal_per_group) for name in NORMAL_GROUPS]
    groups.extend((name, anomalous_per_group) for name in ANOMALOUS_GROUPS)
    samples = []
    for group, count in groups:
        for index in range(count):
            sample = _synthetic_window(path / group / str(index), rng, group)
            samples.append((group, sample))
    return samples


def fit_synthetic_detector() -> CalibratedDetector:
    """Return the synthetic advisory model, without generating or reading held-out data."""
    with TemporaryDirectory(prefix="clouddr-ml-fit-") as temporary:
        root = Path(temporary)
        training = _split(root / "training", TRAIN_SEED, TRAIN_WINDOWS_PER_GROUP)
        calibration = _split(root / "calibration", CALIBRATION_SEED, CALIBRATION_WINDOWS_PER_GROUP)
        return fit_normal_baseline([row for _, row in training], [row for _, row in calibration])


def evaluate_synthetic() -> dict:
    """Evaluate held-out synthetic observations after fitting and fixing the threshold."""
    from sklearn import __version__ as sklearn_version

    detector = fit_synthetic_detector()
    with TemporaryDirectory(prefix="clouddr-ml-") as temporary:
        holdout = _split(Path(temporary), HOLDOUT_SEED, HOLDOUT_NORMAL_PER_GROUP, HOLDOUT_ANOMALOUS_PER_GROUP)
        holdout_predictions = detector.model.score_samples([_vector(row) for _, row in holdout])

    confusion = dict(tp=0, fp=0, tn=0, fn=0)
    groups = {}
    for (group, _), score in zip(holdout, holdout_predictions, strict=True):
        actual = group in ANOMALOUS_GROUPS
        flagged = -float(score) > detector.threshold
        key = ("tp" if flagged else "fn") if actual else ("fp" if flagged else "tn")
        confusion[key] += 1
        entry = groups.setdefault(group, {"count": 0, "flagged": 0, "anomalous_label": actual})
        entry["count"] += 1
        entry["flagged"] += int(flagged)
    tp, fp, tn, fn = (confusion[key] for key in ("tp", "fp", "tn", "fn"))
    return {
        "dataset": "Synthetic paired snapshots only",
        "features": FEATURES,
        "scikit_learn_version": sklearn_version,
        "seeds": {"training": TRAIN_SEED, "calibration": CALIBRATION_SEED, "heldout": HOLDOUT_SEED, "model": MODEL_SEED},
        "training_count": len(NORMAL_GROUPS) * TRAIN_WINDOWS_PER_GROUP,
        "calibration_count": len(NORMAL_GROUPS) * CALIBRATION_WINDOWS_PER_GROUP,
        "heldout_count": len(holdout),
        "normal_calibration_quantile": CALIBRATION_QUANTILE,
        "threshold": round(detector.threshold, 8),
        "confusion": confusion,
        "groups": groups,
        "metrics": {
            "accuracy": round((tp + tn) / len(holdout), 6),
            "precision": round(tp / (tp + fp), 6) if tp + fp else 0,
            "recall": round(tp / (tp + fn), 6),
            "f1": round(2 * tp / (2 * tp + fp + fn), 6),
            "false_positive_rate": round(fp / (fp + tn), 6),
        },
    }
