"""Explain changes observed in bounded snapshots. This module cannot authorize recovery."""

from collections import defaultdict
from dataclasses import dataclass
import math
from pathlib import PurePosixPath
from statistics import fmean

MODEL_VERSION = "snapshot-v3.1"
MAX_WINDOW_SECONDS = 3600
MIN_RATE_SECONDS = 30
MODEL_SEED = 2718
CALIBRATION_QUANTILE = 0.95
OPAQUE_SUFFIXES = {".age", ".gpg", ".pgp", ".enc"}
MODEL_FEATURES = (
    "creation_fraction", "deletion_fraction", "rename_fraction", "integrity_change_fraction",
    "changed_file_fraction", "modifications_per_minute", "unexpected_extension_fraction",
    "entropy_increase_fraction", "mean_entropy_change", "high_entropy_nonopaque_fraction",
    "compressed_activity_fraction", "opaque_activity_fraction", "net_size_change_ratio",
    "mean_relative_size_change",
)

# Count floors reduce one-file alarms in small directories. Thresholds are fixed at
# version definition time, before evaluation.
INDICATORS = {
    "unexpected_extension_changes": ("unexpected_extension_fraction", 0.12, "unexpected_extension_count", 2),
    "entropy_increase": ("entropy_increase_fraction", 0.12, "entropy_increase_count", 2),
    "mass_deletions": ("deletion_fraction", 0.24, "deletion_count", 3),
    "bulk_renames": ("rename_fraction", 0.25, "rename_count", 3),
    "broad_integrity_changes": ("integrity_change_fraction", 0.24, "integrity_change_count", 3),
    "rapid_activity": ("modifications_per_minute", 1.5, "change_count", 3),
    "size_shift": ("absolute_size_change_ratio", 0.45, "change_count", 3),
    "high_entropy_new_content": (
        "high_entropy_nonopaque_fraction", 0.15, "high_entropy_nonopaque_count", 3,
    ),
}


def _suffix(name):
    return PurePosixPath(name).suffix.casefold()


def _family(name, record):
    if record["compressed"]:
        return "compressed"
    if _suffix(name) in OPAQUE_SUFFIXES:
        return "opaque"
    return "ordinary"


def _group_by(paths, key):
    result = defaultdict(list)
    for path in paths:
        result[key(path)].append(path)
    return result


def _matched_removals_and_additions(previous, current, removed, added):
    previous_digests = _group_by(previous, lambda path: previous[path]["sha256"])
    current_digests = _group_by(current, lambda path: current[path]["sha256"])
    renames = []
    for digest in previous_digests.keys() & current_digests.keys():
        old, new = previous_digests[digest], current_digests[digest]
        if len(old) == len(new) == 1 and old[0] in removed and new[0] in added:
            renames.append((old[0], new[0]))
    return renames


def _extension_changes(previous, current, removed, added, renames):
    def stem(path):
        return str(PurePosixPath(path).with_suffix(""))

    unpaired_old = removed - {old for old, _ in renames}
    unpaired_new = added - {new for _, new in renames}
    old_stems, new_stems = _group_by(unpaired_old, stem), _group_by(unpaired_new, stem)
    possible_replacements = []
    for key in old_stems.keys() & new_stems.keys():
        old, new = old_stems[key], new_stems[key]
        if len(old) == len(new) == 1 and _suffix(old[0]) != _suffix(new[0]):
            possible_replacements.append((old[0], new[0]))
    known_suffixes = {_suffix(name) for name in previous}
    extension_changes = [
        (old, new) for old, new in renames + possible_replacements if _suffix(old) != _suffix(new)
    ]
    unexpected = [
        (old, new) for old, new in extension_changes
        if _suffix(new) not in known_suffixes and _family(new, current[new]) == "ordinary"
    ]
    return possible_replacements, len(extension_changes), len(unexpected)


def file_features(previous, current, elapsed_seconds):
    """Return aggregate features only, without exposing paths or file hashes."""
    old, new = previous.keys(), current.keys()
    removed, added = old - new, new - old
    renames = _matched_removals_and_additions(previous, current, removed, added)
    paired, extension_count, unexpected_count = _extension_changes(previous, current, removed, added, renames)
    definite_renames = {old_path for old_path, _ in renames}
    paired_paths = renames + paired
    unchanged_names = old & new
    replacements = [(path, path) for path in unchanged_names if previous[path]["sha256"] != current[path]["sha256"]]
    # Same-stem replacements with changed digests are inferred correspondences, not proven renames.
    digest_changes = sorted(replacements + paired)
    added_count = len(added) - len(paired_paths)
    deleted_count = len(removed) - len(paired_paths)
    changed_count = added_count + deleted_count + len(definite_renames) + len(digest_changes)

    touched_new = added | {path for _, path in replacements}
    families = {path: _family(path, current[path]) for path in touched_new}
    entropy_deltas = [
        current[new_path]["entropy"] - previous[old_path]["entropy"]
        for old_path, new_path in digest_changes
        if families[new_path] == "ordinary" and _family(old_path, previous[old_path]) == "ordinary"
    ]
    size_deltas = [
        abs(current[new_path]["size"] - previous[old_path]["size"]) / max(1, previous[old_path]["size"])
        for old_path, new_path in digest_changes
    ]
    high_entropy_count = sum(
        families[path] == "ordinary" and current[path]["entropy"] >= 6.4 for path in touched_new
    )
    compressed_count = sum(family == "compressed" for family in families.values())
    opaque_count = sum(family == "opaque" for family in families.values())
    before_bytes = sum(item["size"] for item in previous.values())
    after_bytes = sum(item["size"] for item in current.values())
    count = max(1, len(previous))
    # Affected paths include creations, so this percentage uses old+new creations
    # as its denominator and remains bounded even when a branch grows sharply.
    ratio_base = max(1, len(previous) + added_count)
    entropy_rises = sum(delta >= 1.2 for delta in entropy_deltas)
    size_ratio = (after_bytes - before_bytes) / max(1, before_bytes)
    totals = {
        "files_before": len(previous), "files_after": len(current), "creation_count": added_count,
        "deletion_count": deleted_count, "rename_count": len(definite_renames),
        "change_count": changed_count, "integrity_change_count": len(digest_changes),
        "extension_change_count": extension_count, "unexpected_extension_count": unexpected_count,
        "entropy_increase_count": entropy_rises, "high_entropy_nonopaque_count": high_entropy_count,
        "compressed_activity_count": compressed_count, "opaque_activity_count": opaque_count,
        "bytes_before": before_bytes, "bytes_after": after_bytes,
    }
    metrics = {
        "creation_fraction": added_count / count, "deletion_fraction": deleted_count / count,
        "rename_fraction": len(definite_renames) / count, "integrity_change_fraction": len(digest_changes) / count,
        "changed_file_fraction": changed_count / ratio_base,
        "modifications_per_minute": len(digest_changes) * 60 / max(MIN_RATE_SECONDS, elapsed_seconds),
        "unexpected_extension_fraction": unexpected_count / count,
        "entropy_increase_fraction": entropy_rises / count,
        "mean_entropy_change": fmean(entropy_deltas) if entropy_deltas else 0.0,
        "high_entropy_nonopaque_fraction": high_entropy_count / count,
        "compressed_activity_fraction": compressed_count / count, "opaque_activity_fraction": opaque_count / count,
        "net_size_change_ratio": min(10.0, size_ratio), "absolute_size_change_ratio": min(10.0, abs(size_ratio)),
        "mean_relative_size_change": min(10.0, fmean(size_deltas)) if size_deltas else 0.0,
        "changed_file_percent": 100 * changed_count / ratio_base,
        "window_seconds": elapsed_seconds,
    }
    return totals | {name: round(value, 6) for name, value in metrics.items()}


def rules_for(features):
    signals = [
        {"indicator": name, "feature": metric, "value": features[metric], "threshold": threshold,
         "count": features[count], "minimum_count": minimum}
        for name, (metric, threshold, count, minimum) in INDICATORS.items()
        if features[metric] >= threshold and features[count] >= minimum
    ]
    names = {signal["indicator"] for signal in signals}
    strong = bool(
        "unexpected_extension_changes" in names
        and names & {"entropy_increase", "broad_integrity_changes", "bulk_renames", "mass_deletions"}
        or "entropy_increase" in names and "broad_integrity_changes" in names
        or "mass_deletions" in names and names & {"bulk_renames", "high_entropy_new_content"}
    )
    moderate = bool(names & {
        "unexpected_extension_changes", "entropy_increase", "mass_deletions",
        "bulk_renames", "high_entropy_new_content",
    })
    return {"strong": strong, "moderate": moderate, "signals": signals}


def combine_signals(rules, model_flagged, cyber_context=False):
    """A model-only flag or an individual file signal can request review."""
    if rules["strong"] or rules["moderate"] and (model_flagged or cyber_context):
        return "HIGH"
    if rules["moderate"] or model_flagged:
        return "MEDIUM"
    return "LOW"


def _source_evidence(reading, fields):
    if not reading:
        return {"status": "MISSING", "source": None, "values": {}}
    status = reading.get("status") or (
        "SYNTHETIC" if reading.get("source") in {"synthetic", "synthetic-fixture"} else "OBSERVED"
    )
    if status not in {"OBSERVED", "MEASURED", "SYNTHETIC", "STALE", "MISSING", "UNAVAILABLE", "DISABLED"}:
        status = "UNAVAILABLE"
    values = {
        key: value for key in fields if isinstance(value := reading.get(key), (int, float))
        and not isinstance(value, bool) and math.isfinite(value)
    }
    if status in {"OBSERVED", "MEASURED", "SYNTHETIC"} and not values:
        status = "MISSING"
    return {"status": status, "source": reading.get("source"), "values": values}


def assess_window(previous, current, *, elapsed_seconds, system=None, cyber=None, detector=None):
    """Use observed file changes with model and contextual evidence kept distinct."""
    system_context = _source_evidence(system, ("cpu_percent", "memory_percent", "disk_percent",
                                                "network_bytes_per_second", "risk_score"))
    cyber_context = _source_evidence(cyber, ("risk_score", "failed_logins", "security_events"))
    result = {
        "version": MODEL_VERSION, "status": "UNAVAILABLE", "severity": "UNKNOWN", "features": {},
        "rules": {"strong": False, "moderate": False, "signals": []}, "model": None,
        "explanations": [], "provenance": {"files": "OBSERVED", "system": system_context, "cyber": cyber_context,
                                         "model": "NOT_CONFIGURED" if detector is None else "SYNTHETIC_CALIBRATION"},
    }
    if current is None or previous is None:
        result["status"] = "UNAVAILABLE" if current is None else "WARMING_UP"
        result["provenance"]["files"] = result["status"]
        result["explanations"].append("Two successful file observations are required to assess changes.")
        return result
    if (not isinstance(elapsed_seconds, (int, float)) or not math.isfinite(elapsed_seconds)
            or not 0 < elapsed_seconds <= MAX_WINDOW_SECONDS):
        result["status"] = "STALE"
        result["provenance"]["files"] = "STALE"
        result["explanations"].append("File observations must be ordered and within the one-hour comparison window.")
        return result

    features = file_features(previous, current, elapsed_seconds)
    rules = rules_for(features)
    model = None
    model_unavailable = False
    if detector is not None:
        try:
            model = detector.score(features)
        except (ArithmeticError, RuntimeError, TypeError, ValueError):
            result["provenance"]["model"] = "UNAVAILABLE"
            model_unavailable = True
    cyber_high = (cyber_context["status"] in {"OBSERVED", "MEASURED", "SYNTHETIC"}
                  and cyber_context["values"].get("risk_score", 0) >= 75)
    severity = combine_signals(rules, bool(model and model["flagged"]), cyber_high)
    explanations = [
        f"{signal['indicator'].replace('_', ' ').capitalize()}: {signal['count']} affected observations."
        for signal in rules["signals"]
    ]
    if model and model["flagged"]:
        explanations.append("The model found an unusual file window against a synthetic normal baseline.")
    if model_unavailable:
        explanations.append("The advisory file model could not score this window. The file rules still ran.")
    if cyber_high and rules["moderate"]:
        explanations.append("Reported cyber risk corroborates file signals at its stated provenance.")
    if features["compressed_activity_count"] or features["opaque_activity_count"]:
        explanations.append("Recognized compressed or opaque output activity was measured separately from ordinary-file entropy.")
    if not explanations:
        explanations.append("The observed window did not trigger the configured file indicators.")
    result.update(status="OBSERVED", severity=severity, features=features, rules=rules, model=model,
                  explanations=explanations)
    return result


def _vector(features):
    return [features[name] for name in MODEL_FEATURES]


def _empirical_quantile(values, quantile):
    return sorted(values)[max(0, math.ceil(quantile * len(values)) - 1)]


@dataclass(frozen=True)
class SnapshotDetector:
    model: object
    threshold: float
    reference: dict

    def score(self, features):
        raw = -float(self.model.score_samples([_vector(features)])[0])
        deviations = []
        for name, (low, high) in self.reference.items():
            value = features[name]
            excess = max(low - value, value - high, 0)
            if excess:
                deviations.append((excess / max(high - low, 0.05), name, value, low, high))
        deviations.sort(reverse=True)
        return {
            "type": "Isolation Forest", "scope": "synthetic-normal calibration",
            "score": round(raw, 8), "threshold": round(self.threshold, 8), "flagged": raw > self.threshold,
            "top_baseline_deviations": [
                {"feature": name, "observed": value, "normal_p10": low, "normal_p90": high}
                for _, name, value, low, high in deviations[:4]
            ],
        }


def fit_detector(training, calibration):
    """Fit on normal training windows and establish a separate normal-score cutoff."""
    from sklearn.ensemble import IsolationForest

    if min(len(training), len(calibration)) < 20:
        raise ValueError("At least 20 normal training and calibration windows are needed")
    forest = IsolationForest(n_estimators=100, contamination="auto", random_state=MODEL_SEED, n_jobs=1)
    forest.fit([_vector(row) for row in training])
    scores = [-float(score) for score in forest.score_samples([_vector(row) for row in calibration])]
    reference = {}
    for name in MODEL_FEATURES:
        values = [item[name] for item in calibration]
        reference[name] = (_empirical_quantile(values, .10), _empirical_quantile(values, .90))
    return SnapshotDetector(forest, _empirical_quantile(scores, CALIBRATION_QUANTILE), reference)
