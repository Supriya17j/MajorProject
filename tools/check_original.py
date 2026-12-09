"""Run the archived regression suites in a clean, network-denied temporary copy."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import zipfile

EXPECTED = "fd31ce67c70954d0cdc27e1e328470b24d02271a5ba3633fec1ed3810d6a1489"
GROUPS = {"aws", "config", "modules", "tests", "experiments"}
RUNNER = """
import runpy
import sys
def offline(event, args):
    if event in {'socket.connect', 'socket.bind', 'socket.getaddrinfo', 'socket.sendto'}:
        raise PermissionError('Network disabled for original checks')
sys.addaudithook(offline)
mode = sys.argv.pop(1)
if mode == 'unittest':
    sys.argv[0] = 'unittest'
    runpy.run_module('unittest', run_name='__main__', alter_sys=True)
else:
    script = sys.argv.pop(1)
    sys.argv[0] = script
    runpy.run_path(script, run_name='__main__')
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    with args.archive.open("rb") as input_file:
        if sha256(input_file.read()).hexdigest() != EXPECTED:
            raise SystemExit("Archive hash does not match the audited original")
        input_file.seek(0)
        with tempfile.TemporaryDirectory(prefix="clouddr-original-") as directory, zipfile.ZipFile(input_file) as archive:
            root = Path(directory)
            for item in archive.infolist():
                parts = item.filename.split("/")
                if len(parts) != 3 or parts[0] != "Cyber_Recovery_Readiness" or parts[1] not in GROUPS:
                    continue
                if not parts[2].isidentifier() and not (parts[2].endswith(".py") and parts[2][:-3].isidentifier()):
                    continue
                if not parts[2].endswith(".py") or item.is_dir():
                    continue
                if stat.S_IFMT(item.external_attr >> 16) not in {0, stat.S_IFREG}:
                    raise SystemExit("Unexpected source entry type")
                file = root.joinpath(*parts[1:])
                file.parent.mkdir(exist_ok=True)
                with file.open("xb") as output:
                    output.write(archive.read(item))
            env = {
                "PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": directory,
                "CRR_DATA_DIR": str(root / "runtime"), "STORAGE_MODE": "local", "DEMO_MODE": "false",
                "CLOUDWATCH_ENABLED": "false", "DYNAMODB_ENABLED": "false", "AWS_EC2_METADATA_DISABLED": "true",
                "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
            }
            subprocess.run([sys.executable, "-c", RUNNER, "unittest", "discover", "-s", "tests", "-v"],
                           cwd=root, env=env, check=True)
            result = subprocess.run([sys.executable, "-c", RUNNER, "script", "experiments/run_experiments.py"],
                                    cwd=root, env=env, capture_output=True, text=True, check=True)
            print(result.stdout, end="")
            if "6/6 experiments passed" not in result.stdout:
                raise SystemExit("One or more original readiness experiments failed")


if __name__ == "__main__":
    main()
