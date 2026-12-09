"""Stdio bridge for the isolated browser test. It never opens a listener."""
import base64
from contextlib import ExitStack
from datetime import timedelta
import json
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

def deny_network(event, args):
    if event in {"socket.connect", "socket.bind", "socket.getaddrinfo", "socket.sendto"}:
        raise PermissionError("Browser test bridge cannot open network resources")


sys.addaudithook(deny_network)
sys.path.insert(0, sys.argv[1])
from werkzeug.security import generate_password_hash
from clouddr.db import timestamp, utc_now
from clouddr.fixtures import generate_fixtures
from clouddr.web import create_app

practice = os.getenv("CLOUDDR_PRACTICE_UI") == "1"
practice_clock = utc_now() - timedelta(minutes=25)
with tempfile.TemporaryDirectory(prefix="clouddr-ui-") as temporary:
    app = create_app({"DATA_DIR": Path(temporary), "MODE": "demo", "STORE": "local", "TESTING": True,
                      "TRUSTED_HOSTS": ["clouddr-smoke.invalid"], "SECRET_KEY": os.urandom(32),
                      "PRACTICE_ENABLED": practice, "PRACTICE_USERS": {"testoperator", "testapprover"}})
    workflow = app.extensions["clouddr"]
    generate_fixtures(workflow.runtime.sources)
    with workflow.db.write() as connection:
        connection.executemany("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)", (
            (name, generate_password_hash(os.environ["CLOUDDR_UI_TEST_PASSWORD"]), role)
            for name, role in (("testoperator", "admin"), ("testapprover", "approver"))
        ))
    client = app.test_client(use_cookies=False)
    for line in sys.stdin:
        request = json.loads(line)
        if practice and "advance_practice_seconds" in request:
            practice_clock += timedelta(seconds=request["advance_practice_seconds"])
            print(json.dumps({"id": request["id"]}), flush=True)
            continue
        with ExitStack() as local:
            if practice and request["path"].startswith("/api/practice"):
                practice_clock += timedelta(seconds=1)
                local.enter_context(patch("clouddr.telemetry._system", return_value={
                    "source": "isolated-test-system", "status": "OBSERVED", "risk_score": 10,
                    "cpu_percent": 8, "memory_percent": 40, "disk_percent": 45,
                }))
                for module in ("practice", "workflow", "telemetry"):
                    local.enter_context(patch(f"clouddr.{module}.utc_now", return_value=practice_clock))
                    local.enter_context(patch(f"clouddr.{module}.timestamp",
                                              side_effect=lambda value=None: timestamp(value or practice_clock)))
            response = client.open(request["path"], base_url="http://clouddr-smoke.invalid",
                                   method=request["method"], headers=request["headers"],
                                   data=base64.b64decode(request.get("body") or ""))
        print(json.dumps({"id": request["id"], "status": response.status_code, "headers": dict(response.headers),
                          "body": base64.b64encode(response.get_data()).decode()}), flush=True)
