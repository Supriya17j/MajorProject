"""Report bounded offline measurements on disposable data, without running a listener."""
from concurrent.futures import ThreadPoolExecutor
import json
import math
from pathlib import Path
import re
import secrets
import sys
import tempfile
from time import perf_counter

import psutil
from werkzeug.security import generate_password_hash

from clouddr.db import encode, timestamp
from clouddr.fixtures import generate_fixtures
from clouddr.web import create_app


def offline(event, args):
    if event in {"socket.connect", "socket.bind", "socket.getaddrinfo", "socket.sendto"}:
        raise PermissionError("This benchmark does not use network sockets")


def elapsed(operation):
    start = perf_counter()
    value = operation()
    return value, perf_counter() - start


def summary(samples):
    ordered = sorted(samples)
    return {
        "requests": len(ordered), "within_2_seconds": sum(value <= 2 for value in ordered),
        "p95_seconds": round(ordered[math.ceil(0.95 * len(ordered)) - 1], 6),
        "max_seconds": round(ordered[-1], 6),
    }


def main():
    sys.addaudithook(offline)
    with tempfile.TemporaryDirectory(prefix="clouddr-local-measure-") as root:
        app = create_app({
            "TESTING": True, "DATA_DIR": str(Path(root) / "runtime"), "MODE": "demo",
            "STORE": "local", "SECRET_KEY": secrets.token_hex(32),
        })
        service = app.extensions["clouddr"]
        generate_fixtures(service.runtime.sources)
        password = secrets.token_urlsafe(20)
        with service.db.write() as conn:
            conn.execute("INSERT INTO users VALUES (?,?,?)",
                         ("testoperator", generate_password_hash(password), "operator"))
        process = psutil.Process()
        paths = ("/", "/risk-analysis", "/ai-detection", "/recovery", "/recovery-results", "/api/state", "/api/alerts")

        def setup_client():
            client = app.test_client()
            csrf = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/login").text)[1]
            result = client.post("/login", data={"username": "testoperator", "password": password, "csrf_token": csrf})
            assert result.status_code == 302
            return client

        clients = [setup_client() for _ in range(4)]

        def reads(client):
            samples = []
            for i in range(25):
                result, seconds = elapsed(lambda: client.get(paths[i % len(paths)]))
                assert result.status_code == 200
                samples.append(seconds)
            return samples

        def measure():
            rss_before = process.memory_info().rss
            cpu_before = process.cpu_times()
            with ThreadPoolExecutor(max_workers=4) as workers:
                samples = [seconds for group in workers.map(reads, clients) for seconds in group]
            cpu_after = process.cpu_times()
            rss_after = process.memory_info().rss
            return dict(summary(samples), rss_before_bytes=rss_before, rss_after_bytes=rss_after,
                        cpu_seconds=round(cpu_after.user + cpu_after.system - cpu_before.user - cpu_before.system, 3))

        fresh = measure()
        with service.db.write() as conn:
            evidence = encode({"risk_score": 12, "risk_level": "LOW", "files": {"status": "OBSERVED"}})
            payload = ("mumbai", timestamp(), "synthetic-benchmark", evidence, "null")
            conn.executemany("INSERT INTO telemetry(branch,observed_at,source,details,snapshot) VALUES(?,?,?,?,?)",
                             [payload] * 5000)
            for _ in range(300):
                service.db.audit(conn, "benchmark", "SYNTHETIC_EVENT")
        populated = measure()

        points = [service.backup("mumbai", "benchmark") for _ in range(4)]
        now = timestamp()
        incident = service.incident("mumbai", "accidental_loss", now, now, "benchmark")
        with clients[0].session_transaction() as session:
            header = {"X-CSRF-Token": session["csrf_token"]}
        assessed = []
        for _ in range(5):
            response, seconds = elapsed(lambda: clients[0].post("/api/plans", headers=header,
                json={"branch": "mumbai", "incident_id": incident["id"]}))
            assert response.status_code == 201
            assessed.append(round(seconds, 6))

        dependency = service.incident("delhi", "dependency_failure", now, now, "benchmark")
        blocked, alert_seconds = elapsed(lambda: service.assess("delhi", dependency["id"], "benchmark"))
        alarm, retrieval_seconds = elapsed(lambda: clients[0].get("/api/alerts"))
        assert any(row["id"] == blocked["id"] for row in alarm.json["blocked_plans"])
        print(json.dumps({
            "method": "Offline Flask test client, 4 clients, 25 GETs each, one process",
            "fresh_catalog": fresh, "5000_telemetry_rows_300_audit_rows": populated,
            "assessment_candidate_count": len(points), "assessment_seconds": assessed,
            "blocked_assessment_seconds": round(alert_seconds, 6),
            "alert_get_seconds": round(retrieval_seconds, 6),
            "limits": "No network, browser, production WSGI, remote I/O or sustained load included",
        }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
