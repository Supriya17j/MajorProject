from pathlib import Path
import json
import random
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZIP_DEFLATED, ZipFile

from clouddr import experiment
from clouddr.intelligence import MODEL_FEATURES, assess_window, combine_signals, file_features
from clouddr.learning import scan_files


class AlwaysFlag:
    def score(self, features):
        return {"flagged": True, "score": .71, "threshold": .61}


class SnapshotIntelligenceTests(unittest.TestCase):
    def test_observed_changes_are_measured_without_exposing_paths(self):
        with tempfile.TemporaryDirectory() as path:
            before, after = Path(path) / "before", Path(path) / "after"
            before.mkdir()
            after.mkdir()
            past = {
                "reviewed.txt": b"note for revision",
                "moves.txt": b"existing record should move",
                "vanishes.txt": b"removed synthetic record",
                "same.txt": b"unchanged branch note",
            }
            present = {
                "reviewed.txt": b"note for revision and a longer scheduled update",
                "moved.txt": past["moves.txt"],
                "same.txt": past["same.txt"],
                "new.txt": b"new harmless evidence",
            }
            for folder, records in ((before, past), (after, present)):
                for name, contents in records.items():
                    (folder / name).write_bytes(contents)
            result = assess_window(scan_files(before), scan_files(after), elapsed_seconds=120)
            features = result["features"]
            self.assertEqual(result["status"], "OBSERVED")
            for field in ("rename_count", "creation_count", "deletion_count", "integrity_change_count"):
                self.assertEqual(features[field], 1)
            self.assertEqual(features["modifications_per_minute"], .5)
            self.assertEqual(features["changed_file_percent"], 80)
            self.assertGreater(features["mean_relative_size_change"], 0)
            self.assertNotIn("reviewed.txt", json.dumps(result))

    def test_combination_explains_suspicious_aggregate_signals(self):
        before = {
            f"file-{i}.txt": {"sha256": f"old-{i}", "size": 400, "entropy": 2, "compressed": False}
            for i in range(10)
        }
        after = {
            f"file-{i}.export": {"sha256": f"new-{i}", "size": 1200, "entropy": 6.8, "compressed": False}
            for i in range(4)
        }
        after.update({name: before[name] for name in list(before)[4:]})
        result = assess_window(before, after, elapsed_seconds=60)
        self.assertEqual(result["severity"], "HIGH")
        self.assertTrue(result["rules"]["strong"])
        self.assertEqual(result["features"]["unexpected_extension_count"], 4)
        self.assertEqual(result["features"]["entropy_increase_count"], 4)
        self.assertTrue(any("Unexpected extension" in note for note in result["explanations"]))

    def test_compressed_and_opaque_activity_do_not_flag_from_entropy_alone(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            (root / "notes.txt").write_text("A benign unchanged text document.")
            before = scan_files(root)
            rng = random.Random(13)
            for index in range(6):
                with ZipFile(root / f"archive-{index}.zip", "w", compression=ZIP_DEFLATED) as archive:
                    archive.writestr("note.txt", "Harmless synthetic output")
                (root / f"opaque-{index}.age").write_bytes(rng.randbytes(1300))
            result = assess_window(before, scan_files(root), elapsed_seconds=60, detector=AlwaysFlag())
            self.assertEqual(result["features"]["compressed_activity_count"], 6)
            self.assertEqual(result["features"]["opaque_activity_count"], 6)
            self.assertFalse(result["rules"]["strong"])
            self.assertEqual(result["severity"], "MEDIUM")
            self.assertTrue(result["model"]["flagged"])

    def test_missing_stale_and_synthetic_sources_are_distinct(self):
        present = {"notes.txt": {"sha256": "d1", "size": 400, "entropy": 2, "compressed": False}}
        missing = assess_window(present, None, elapsed_seconds=60)
        warm = assess_window(None, present, elapsed_seconds=60)
        stale = assess_window(present, present, elapsed_seconds=3601, cyber={"status": "STALE", "risk_score": 100})
        live = assess_window(present, present, elapsed_seconds=60,
                             system={"source": "synthetic-fixture", "cpu_percent": 99},
                             cyber={"status": "MISSING"})
        self.assertEqual([x["status"] for x in (missing, warm, stale, live)],
                         ["UNAVAILABLE", "WARMING_UP", "STALE", "OBSERVED"])
        self.assertEqual(stale["severity"], "UNKNOWN")
        self.assertEqual(live["severity"], "LOW")
        self.assertEqual(live["provenance"]["system"]["status"], "SYNTHETIC")
        self.assertEqual(live["provenance"]["cyber"]["status"], "MISSING")

    def test_duplicate_content_does_not_assert_a_unique_rename(self):
        copy = {"sha256": "same", "size": 5, "entropy": 2, "compressed": False}
        result = file_features({"a.txt": copy, "b.txt": copy}, {"c.txt": copy, "b.txt": copy}, 60)
        self.assertEqual(result["rename_count"], 0)
        self.assertEqual(result["creation_count"], 1)
        self.assertEqual(result["deletion_count"], 1)

    def test_combiner_requires_corroboration_for_a_high_model_band(self):
        self.assertEqual(combine_signals({"strong": False, "moderate": False}, True, True), "MEDIUM")
        self.assertEqual(combine_signals({"strong": False, "moderate": True}, True), "HIGH")
        self.assertEqual(combine_signals({"strong": False, "moderate": True}, False), "MEDIUM")
        self.assertEqual(combine_signals({"strong": True, "moderate": False}, False), "HIGH")

    def test_scoring_failure_leaves_the_observed_rules_available(self):
        current = {"notes.txt": {"sha256": "same", "size": 90, "entropy": 2, "compressed": False}}
        detector = AlwaysFlag()
        with patch.object(detector, "score", side_effect=ValueError("test-only score failure")):
            evidence = assess_window(current, current, elapsed_seconds=90, detector=detector)
        self.assertEqual(evidence["status"], "OBSERVED")
        self.assertEqual(evidence["severity"], "LOW")
        self.assertEqual(evidence["provenance"]["model"], "UNAVAILABLE")
        self.assertIsNone(evidence["model"])


class ExperimentProtocolTests(unittest.TestCase):
    def test_runtime_fit_uses_normal_partitions_and_never_generates_holdout(self):
        feature_row = dict.fromkeys(MODEL_FEATURES, 0.0)
        rows = [{"group": "ordinary", "window_seed": 19, "features": feature_row}]
        experiment.fit_runtime_detector.cache_clear()
        self.addCleanup(experiment.fit_runtime_detector.cache_clear)
        with patch.object(experiment, "_partition", return_value=rows) as split, patch.object(
            experiment, "fit_detector", return_value="fitted"
        ) as fit:
            self.assertEqual(experiment.fit_runtime_detector(), "fitted")
            self.assertEqual(experiment.fit_runtime_detector(), "fitted")
        self.assertEqual([call.args[1] for call in split.call_args_list], ["training", "calibration"])
        fit.assert_called_once_with([feature_row], [feature_row])

    def test_report_matches_declared_method_partitions_and_group_tallies(self):
        path = Path(experiment.__file__).parent / "evidence" / "phase3-model.json"
        report = json.loads(path.read_text())
        self.assertEqual(report["dataset_version"], experiment.DATASET_VERSION)
        self.assertEqual(report["protocol_sha256"], experiment.PRE_HOLDOUT_PROTOCOL_SHA256)
        self.assertEqual(report["partitions"]["held_out"]["rows"], 240)
        self.assertEqual(report["criteria"], experiment.CRITERIA)
        counts = report["partitions"]
        self.assertEqual(len({data["seed"] for data in counts.values()}), 3)
        for name, evidence in report["scores"].items():
            confusion = evidence["confusion"]
            groups = report["groups"].values()
            self.assertEqual(confusion["tp"], sum(row["flagged"][name] for row in groups if row["label"] == "anomaly"))
            self.assertEqual(confusion["fp"], sum(row["flagged"][name] for row in groups if row["label"] == "normal"))
            self.assertEqual(sum(confusion.values()), 240)
            self.assertEqual(evidence["latency_ms"]["samples"], 240)
            self.assertEqual(evidence["metrics"], experiment._metrics(confusion))
