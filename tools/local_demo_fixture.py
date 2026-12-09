"""Prepare and reveal harmless changes inside an explicitly initialized local demo."""
import argparse
from pathlib import Path

from clouddr.db import Database
from clouddr.demo import _ransomware_like_fixture
from clouddr.runtime import Runtime

EXPECTED_CSV = b"item,quantity\nsample-notebook,42\n"


def prepare(root, phase):
    path = Path(root).absolute()
    catalog = path / "catalog.sqlite3"
    if path.is_symlink() or catalog.is_symlink() or not catalog.is_file():
        raise ValueError("Initialize a fresh local demo runtime first")
    db = Database(catalog)
    meta = {item["key"]: item["value"] for item in db.rows(
        "SELECT key,value FROM metadata WHERE key IN ('mode','provider')"
    )}
    if meta != {"mode": "demo", "provider": "local"}:
        raise ValueError("Fixture helper requires an initialized local demo runtime")
    runtime = Runtime(path, "demo")
    source = runtime.sources / "mumbai"
    notes = source / "training-notes"
    with runtime.exclusive():
        if source.is_symlink() or notes.is_symlink() or not source.is_dir():
            raise ValueError("Fresh synthetic branch unavailable")
        if db.one("SELECT id FROM incidents WHERE branch='mumbai' AND status='OPEN'"):
            raise ValueError("Prepare the synthetic scenario before opening the incident")
        held = runtime.root / "disposable-original-inventory.csv"
        if phase == "before":
            baseline = source / "records" / "inventory.csv"
            if (db.one("SELECT id FROM backups WHERE branch='mumbai'") or notes.exists() or
                    held.exists() or (source / "records").is_symlink() or baseline.is_symlink() or
                    baseline.read_bytes() != EXPECTED_CSV):
                raise ValueError("Expected fresh, unchanged synthetic Mumbai fixtures")
            baseline.rename(held)
            _ransomware_like_fixture(source)
        else:
            count = db.one("SELECT COUNT(*) AS n FROM backups WHERE branch='mumbai' AND status='AVAILABLE'")
            if count["n"] != 2 or not held.is_file() or not notes.is_dir():
                raise ValueError("Create exactly two verified Mumbai backups first")
            for number in range(13):
                note = notes / f"sample-{number:02}.txt"
                expected = f"name,count\npractice item {number},{number + 1}\n"
                if (note.is_symlink() or not note.is_file() or note.read_text() != expected or
                        note.with_suffix(".csv").exists() or note.with_suffix(".csv").is_symlink()):
                    raise ValueError("Expected unchanged exclusively synthetic notes")
            for number in range(13):
                note = notes / f"sample-{number:02}.txt"
                note.rename(note.with_suffix(".csv"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("before", "after"))
    parser.add_argument("--runtime", required=True)
    args = parser.parse_args()
    try:
        prepare(args.runtime, args.phase)
    except (ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Prepared {args.phase} state using only disposable Mumbai notes.")


if __name__ == "__main__":
    main()
