"""Frozen Phase 3 dataset and offline evaluation using inert file states."""

from collections import Counter
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path
import random
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from .intelligence import (CALIBRATION_QUANTILE, MODEL_FEATURES, MODEL_SEED, MODEL_VERSION,
                           combine_signals, file_features, fit_detector, rules_for)
from .learning import compare_snapshots, fit_synthetic_detector, scan_files

DATASET_VERSION = "clouddr-snapshot-v3.1"
PRE_HOLDOUT_PROTOCOL_SHA256 = "e7b32dfbe184504a63eda40a0874025ed0ae306fdc571776b249c49a8aca17a6"
NORMAL_GROUPS = ("ordinary", "legitimate_bulk_update", "compressed_exports",
                 "opaque_encrypted_exports", "benign_migration", "resource_spike")
ANOMALOUS_GROUPS = ("unexpected_extension_burst", "content_variance", "deletion_cluster",
                    "mixed_structural", "rename_burst", "subtle_shift")
PARTITIONS = {
    "training": {"seed": 384103, "windows_per_group": 16, "rows": 96},
    "calibration": {"seed": 913307, "windows_per_group": 10, "rows": 60},
    "held_out": {"seed": 217283, "windows_per_group": 20, "rows": 240},
}
CRITERIA = {
    "hybrid_min_recall": 0.65,
    "hybrid_max_false_positive_rate": 0.15,
    "target_scope": "Descriptive academic benchmark; deployment acceptance is separate",
    "classification": "A high hybrid evidence band counts as flagged; review-only does not",
    "calibration": "95th percentile on normal calibration only; strict greater-than flag",
    "latency_scope": "One scoring decision including any model explanation, after feature extraction",
    "selection": "Publish all three methods, every group, and every criterion even if a target is missed",
}

# Workloads overlap deliberately. A legitimate migration can remove and rename
# files, and ordinary bulk edits can be larger than a subtle suspicious shift.
WORKLOADS = {
    # edits, aliases, removes, creates, archives, opaque, suffix transitions, varied-content edits
    "ordinary": ((0, 4), (0, 2), (0, 2), (0, 3), (0, 1), (0, 0), (0, 0), (0, 1)),
    "legitimate_bulk_update": ((7, 17), (0, 4), (0, 3), (4, 12), (0, 2), (0, 1), (0, 0), (0, 2)),
    "compressed_exports": ((0, 7), (0, 3), (0, 3), (0, 4), (4, 11), (0, 1), (0, 0), (0, 2)),
    "opaque_encrypted_exports": ((0, 6), (0, 2), (0, 3), (0, 3), (0, 2), (3, 9), (0, 0), (0, 1)),
    "benign_migration": ((3, 11), (5, 14), (2, 8), (3, 9), (0, 3), (0, 2), (0, 3), (0, 3)),
    "resource_spike": ((0, 6), (0, 4), (0, 3), (2, 8), (0, 2), (0, 2), (0, 0), (0, 2)),
    "unexpected_extension_burst": ((3, 9), (1, 5), (0, 3), (0, 3), (0, 2), (0, 0), (5, 14), (1, 6)),
    "content_variance": ((7, 18), (0, 5), (0, 4), (0, 4), (0, 2), (0, 1), (0, 2), (3, 12)),
    "deletion_cluster": ((1, 9), (2, 8), (6, 16), (0, 4), (0, 2), (0, 1), (0, 3), (0, 4)),
    "mixed_structural": ((6, 15), (3, 10), (3, 11), (1, 9), (0, 2), (0, 1), (1, 8), (2, 8)),
    "rename_burst": ((1, 6), (8, 19), (0, 6), (0, 4), (0, 2), (0, 0), (0, 7), (0, 3)),
    "subtle_shift": ((3, 9), (2, 7), (1, 5), (1, 6), (0, 2), (0, 1), (0, 4), (1, 4)),
}
WORDS = "ledger item training branch meeting plan table report operations records calendar count scenario".split()
ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$&()+,-.:;=?[]^_{|}~"
METHODS = ("isolation_forest", "deterministic", "hybrid", "phase2_isolation_forest")


def _content(rng, index, varied=False):
    if varied:
        # Harmless dense text, with no commands, code, or encryption of source files.
        return ("".join(rng.choices(ALPHABET, k=rng.randint(300, 1900))) + "\n").encode()
    words = " ".join(rng.choices(WORDS, k=rng.randint(40, 260)))
    return f"Synthetic report {index}\n{words}\n".encode()


def _archive(path, rng):
    info = ZipInfo("summary.txt")
    info.compress_type = ZIP_DEFLATED
    with ZipFile(path, "w") as stream:
        stream.writestr(info, _content(rng, 0, varied=True))


def _window(root, rng, group):
    before = root / "before"
    after = root / "after"
    before.mkdir(parents=True)
    after.mkdir()
    edits, alias_count, deletion_count, creates, archives, opaque, suffixes, varied = (
        rng.randint(*bounds) for bounds in WORKLOADS[group]
    )
    total = rng.randint(19, 38)
    indexed = list(range(total))
    rng.shuffle(indexed)
    deletes = set(indexed[:deletion_count])
    unchanged = indexed[deletion_count:]
    alias_ids = set(unchanged[:alias_count])
    edit_ids = set(unchanged[alias_count:alias_count + edits])
    extension_ids = set([index for index in indexed if index in (edit_ids | alias_ids)][:suffixes])
    varied_ids = set([index for index in indexed if index in edit_ids][:varied])
    for index in range(total):
        old_path = f"document-{index:02d}.txt"
        payload = _content(rng, index)
        (before / old_path).write_bytes(payload)
        if index in deletes:
            continue
        new_path = f"reviewed-{index:02d}.txt" if index in alias_ids else old_path
        if index in extension_ids:
            # Same-stem transitions make correspondence plausible without relying on names from any attack.
            new_path = f"document-{index:02d}.export"
        if index in edit_ids:
            payload = _content(rng, index, varied=index in varied_ids)
        (after / new_path).write_bytes(payload)
    for index in range(creates):
        (after / f"extra-{index:02d}.txt").write_bytes(_content(rng, 100 + index))
    for index in range(archives):
        _archive(after / f"archive-{index:02d}.zip", rng)
    for index in range(opaque):
        # Synthetic opaque output is identified as such. This is not an encrypted data pack.
        (after / f"sealed-export-{index:02d}.age").write_bytes(rng.randbytes(rng.randint(600, 1800)))

    prior, current = scan_files(before), scan_files(after)
    if group in {"resource_spike", "legitimate_bulk_update", "unexpected_extension_burst", "mixed_structural"}:
        seconds = rng.uniform(60, 320)
    else:
        seconds = rng.uniform(100, 700)
    return file_features(prior, current, seconds), compare_snapshots(prior, current)["features"]


def _partition(root, name):
    split = PARTITIONS[name]
    rng = random.Random(split["seed"])
    groups = NORMAL_GROUPS + ANOMALOUS_GROUPS if name == "held_out" else NORMAL_GROUPS
    rows = []
    for group in groups:
        for index in range(split["windows_per_group"]):
            seed = rng.getrandbits(64)
            features, phase2 = _window(root / group / str(index), random.Random(seed), group)
            rows.append({"group": group, "anomaly": group in ANOMALOUS_GROUPS, "features": features,
                         "phase2": phase2, "window_seed": seed})
    return rows


def _fingerprint(rows):
    stable_rows = [{"group": row["group"], "seed": row["window_seed"], "features": row["features"]} for row in rows]
    return hashlib.sha256(json.dumps(stable_rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _fit_partitions():
    with TemporaryDirectory(prefix="clouddr-v3-fit-") as temporary:
        root = Path(temporary)
        training = _partition(root / "training", "training")
        calibration = _partition(root / "calibration", "calibration")
    detector = fit_detector([row["features"] for row in training], [row["features"] for row in calibration])
    return detector, {"training": _fingerprint(training), "calibration": _fingerprint(calibration)}


@lru_cache(maxsize=1)
def fit_runtime_detector():
    """Fit the advisory model once per process using training and calibration only."""
    return _fit_partitions()[0]


def _metrics(confusion):
    tp, fp, tn, fn = (confusion[key] for key in ("tp", "fp", "tn", "fn"))

    def ratio(numerator, denominator):
        return round(numerator / denominator, 6) if denominator else 0.0

    return {
        "accuracy": ratio(tp + tn, tp + fp + tn + fn), "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
    }


def _tally(actual, flagged):
    return "tp" if actual and flagged else "tn" if not actual and not flagged else "fp" if flagged else "fn"


def _timed(operation, samples):
    start = perf_counter_ns()
    result = operation()
    samples.append((perf_counter_ns() - start) / 1_000_000)
    return result


def _latency(samples):
    p95 = sorted(samples)[math.ceil(.95 * len(samples)) - 1]
    return {"median": round(median(samples), 6), "p95": round(p95, 6), "samples": len(samples)}


def _host_probe():
    """Reenact the archive's scoring math on a different, disclosed synthetic cohort."""
    from sklearn.ensemble import IsolationForest

    def observation(rng, workload):
        base = [rng.uniform(10, 45), rng.uniform(32, 41), rng.uniform(44, 52),
                rng.lognormvariate(7.8, .6), rng.lognormvariate(7, .6), rng.randint(0, 1), rng.randint(0, 1)]
        if workload == "spike":
            base[0] += rng.uniform(23, 44)
            base[3] *= rng.uniform(2.2, 5)
            base[4] *= rng.uniform(1.8, 4.2)
        elif workload == "large_change":
            base[0] += rng.uniform(18, 48)
            base[3] *= rng.uniform(8, 20)
            base[4] *= rng.uniform(4, 14)
            base[5] += rng.randint(3, 14)
            base[6] += rng.randint(2, 10)
        return base

    train_rng = random.Random(531074)
    separate_rng = random.Random(698521)
    training = [observation(train_rng, "spike" if index < 10 else "normal") for index in range(100)]
    calibration = [observation(separate_rng, "spike" if index % 2 else "normal") for index in range(60)]
    tests = [(False, observation(separate_rng, "spike" if index % 2 else "normal")) for index in range(96)]
    tests.extend((True, observation(separate_rng, "large_change")) for _ in range(48))
    model = IsolationForest(n_estimators=100, contamination="auto", random_state=42, n_jobs=1).fit(training)
    train_scores = model.decision_function(training)
    low, high = float(min(train_scores)), float(max(train_scores))
    scores = [-float(score) for score in model.score_samples(calibration)]
    threshold = sorted(scores)[math.ceil(.95 * len(scores)) - 1]
    methods = ("legacy_predict_flag", "legacy_display_ge_50", "legacy_display_ge_75", "separate_normal_calibration")
    results = {name: dict(tp=0, fp=0, tn=0, fn=0) for name in methods}
    scores = [-float(value) for value in model.score_samples([row for _, row in tests])]
    for (actual, _), score in zip(tests, scores, strict=True):
        decision = -score - model.offset_
        band = max(0.0, min(100.0, (high - decision) * 100 / (high - low))) if high != low else 0.0
        flags = (decision < 0, band >= 50, band >= 75, score > threshold)
        for name, flagged in zip(methods, flags, strict=True):
            results[name][_tally(actual, flagged)] += 1
    return {
        "scope": "Synthetic score and threshold isolation probe; not the archived benchmark or deployed validation",
        "variables": ["cpu", "memory", "disk", "network_in", "network_out", "failed_logins", "suspicious"],
        "training_rows": 100, "calibration_rows": 60, "held_out_normal": 96, "held_out_anomalous": 48,
        "training_seed": 531074, "calibration_and_evaluation_stream_seed": 698521,
        "legacy_auto_offset": float(model.offset_), "separate_cutoff": round(threshold, 8),
        "scores": {name: {"confusion": confusion, "metrics": _metrics(confusion)}
                   for name, confusion in results.items()},
        "limitations": "No cloud unit mismatch or per-request refits replayed; those defects are verified in the archive source.",
    }


def evaluate_phase3():
    """Run once against the untouched final partition with frozen methods."""
    from sklearn import __version__ as sklearn_version

    detector, fingerprints = _fit_partitions()
    old_detector = fit_synthetic_detector()
    with TemporaryDirectory(prefix="clouddr-v3-holdout-") as temporary:
        held_out = _partition(Path(temporary), "held_out")
    fingerprints["held_out"] = _fingerprint(held_out)
    cumulative = {name: dict(tp=0, fp=0, tn=0, fn=0) for name in METHODS}
    latency = {name: [] for name in METHODS}
    groups = {}
    for row in held_out:
        features = row["features"]
        model_flag = _timed(lambda: detector.score(features)["flagged"], latency["isolation_forest"])
        rules_flag = _timed(lambda: rules_for(features)["strong"], latency["deterministic"])
        hybrid_flag = _timed(lambda: combine_signals(rules_for(features), detector.score(features)["flagged"]) == "HIGH",
                             latency["hybrid"])
        phase2_flag = _timed(lambda: old_detector.score(row["phase2"])["flagged"],
                             latency["phase2_isolation_forest"])
        group = groups.setdefault(row["group"], {"label": "anomaly" if row["anomaly"] else "normal",
                                                 "count": 0, "flagged": dict.fromkeys(METHODS, 0)})
        group["count"] += 1
        for name, flag in zip(METHODS, (model_flag, rules_flag, hybrid_flag, phase2_flag), strict=True):
            cumulative[name][_tally(row["anomaly"], flag)] += 1
            group["flagged"][name] += int(flag)
    scores = {name: {"confusion": matrix, "metrics": _metrics(matrix), "latency_ms": _latency(latency[name])}
              for name, matrix in cumulative.items()}
    hybrid = scores["hybrid"]["metrics"]
    return {
        "dataset_version": DATASET_VERSION, "dataset": "New independent synthetic paired file observations",
        "policy_version": MODEL_VERSION, "protocol_sha256": PRE_HOLDOUT_PROTOCOL_SHA256,
        "scikit_learn_version": sklearn_version,
        "criteria": CRITERIA, "partitions": {name: dict(segments, feature_sha256=fingerprints[name])
                                              for name, segments in PARTITIONS.items()},
        "criteria_met": {"hybrid_recall": hybrid["recall"] >= CRITERIA["hybrid_min_recall"],
                         "hybrid_false_positive_rate": hybrid["false_positive_rate"] <= CRITERIA["hybrid_max_false_positive_rate"]},
        "calibration_quantile": CALIBRATION_QUANTILE, "threshold": round(detector.threshold, 8),
        "model_seed": MODEL_SEED, "features": MODEL_FEATURES, "groups": groups, "scores": scores,
        "legacy_host_probe": _host_probe(),
        "limitations": ["Shared synthetic generator across independent partitions.",
                        "Opaque output-shaped fixtures contain inert bytes, not encrypted branch data.",
                        "The file metric benchmark excludes external telemetry to keep the methods comparable.",
                        "Model deviations indicate outside-normal-range features, not causal attributions."],
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_phase3(), indent=2, sort_keys=True))
