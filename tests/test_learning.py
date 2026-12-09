"""Defensive regression checks for benign learning and branch fixtures."""

import hashlib
import math
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from clouddr.fixtures import BRANCHES, generate_fixtures, generate_malformed_fixtures
from clouddr.learning import ScanError, compare_snapshots, evaluate_synthetic, scan_files


class FixtureTests(unittest.TestCase):
    def test_all_five_branches_are_nested_and_deterministic(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary) / "branches"
            generate_fixtures(root)
            before = {branch: scan_files(root / branch) for branch in BRANCHES}
            self.assertEqual({item.name for item in root.iterdir()}, set(BRANCHES))
            for branch in BRANCHES:
                self.assertEqual(len(before[branch]), 7)
                self.assertIn("reports/daily/status.pdf", before[branch])
                self.assertTrue(before[branch]["exports/archive.zip"]["compressed"])
                self.assertTrue(before[branch]["reports/daily/handbook.docx"]["compressed"])
                for file in ("exports/archive.zip", "reports/daily/handbook.docx", "reports/inventory.xlsx"):
                    with ZipFile(root / branch / file) as archive:
                        self.assertIsNone(archive.testzip())
                pdf = (root / branch / "reports/daily/status.pdf").read_bytes()
                xref = int(pdf.rsplit(b"startxref\n", 1)[1].splitlines()[0])
                self.assertTrue(pdf[xref:].startswith(b"xref"))
            generate_fixtures(root)
            self.assertEqual({branch: scan_files(root / branch) for branch in BRANCHES}, before)

    def test_malformed_documents_are_separate_and_existing_content_is_preserved(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            branch_root = root / "branches"
            generate_fixtures(branch_root)
            generate_malformed_fixtures(root / "negative")
            self.assertEqual(
                {path.name for path in (root / "negative").iterdir()},
                {"invalid.pdf", "invalid.docx", "invalid.xlsx"},
            )
            with self.assertRaises(ValueError):
                generate_malformed_fixtures(branch_root / "bangalore")
            local_file = branch_root / "bangalore" / "README.txt"
            local_file.write_text("Existing local content", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                generate_fixtures(branch_root)
            self.assertEqual(local_file.read_text(encoding="utf-8"), "Existing local content")


class LearningTests(unittest.TestCase):
    def test_file_changes_renames_and_archive_observations_use_real_bytes(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            generate_fixtures(root)
            branch = root / "delhi"
            original = scan_files(branch)
            note = branch / "README.txt"
            note.rename(branch / "renamed.txt")
            record = branch / "records/inventory.csv"
            record.write_text("item,quantity\nsample-notebook,43\n", encoding="utf-8")
            (branch / "records/summary.json").unlink()
            (branch / "second.zip").write_bytes((branch / "exports/archive.zip").read_bytes())
            after = scan_files(branch)
            summary = compare_snapshots(original, after)
            self.assertEqual(summary["renamed_count"], 1)
            self.assertEqual(summary["modified_count"], 1)
            self.assertEqual(summary["deleted_count"], 1)
            self.assertEqual(summary["added_count"], 1)
            self.assertEqual(summary["compressed_change_count"], 1)
            self.assertEqual(summary["high_entropy_noncompressed_count"], 0)
            self.assertEqual(after["records/inventory.csv"]["sha256"], hashlib.sha256(record.read_bytes()).hexdigest())
            self.assertEqual(summary["examples"]["renamed"], [{"from": "README.txt", "to": "renamed.txt"}])

    def test_file_observer_excludes_symlinks(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = root / "data"
            data.mkdir()
            example = data / "example.txt"
            example.write_text("benign local sample", encoding="utf-8")
            (data / "alias.txt").symlink_to(example)
            with self.assertRaises(ScanError):
                scan_files(data)

    def test_holdout_report_explains_reported_metrics(self):
        report = evaluate_synthetic()
        self.assertEqual(report["training_count"], 72)
        self.assertEqual(report["calibration_count"], 60)
        self.assertEqual(report["heldout_count"], 126)
        self.assertEqual(len(set(report["seeds"].values())), 4)
        tp, fp, tn, fn = (report["confusion"][key] for key in ("tp", "fp", "tn", "fn"))
        self.assertEqual((tp + fn, fp + tn), (54, 72))
        self.assertEqual(report["groups"]["legitimate_archive"]["count"], 24)
        self.assertEqual(report["groups"]["normal_spike"]["count"], 24)
        self.assertTrue(math.isclose(report["metrics"]["false_positive_rate"], fp / (fp + tn), abs_tol=1e-6))
        self.assertTrue(math.isclose(report["metrics"]["accuracy"], (tp + tn) / 126, abs_tol=1e-6))


if __name__ == "__main__":
    unittest.main()
