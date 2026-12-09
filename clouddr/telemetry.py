"""Bounded, explicit telemetry collection with labeled provenance."""
import csv
import io
import json
import math
import os
import time
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import urlopen

import psutil

from .db import decode, encode, parse_utc, timestamp, utc_now
from .intelligence import assess_window
from .learning import ScanError, scan_files
from .workflow import Refusal


def configure_file_detector(service, preference, logger):
    if preference == "off" or (preference == "auto" and service.runtime.mode != "demo"):
        return
    try:
        from .experiment import fit_runtime_detector
        service.file_detector = fit_runtime_detector()
    except Exception as error:
        service.file_model_status = "UNAVAILABLE"
        logger.warning("Advisory file detector unavailable: %s", type(error).__name__)
    else:
        service.file_model_status = "SYNTHETIC_CALIBRATION"


def _system():
    before = psutil.net_io_counters()
    start = time.perf_counter()
    cpu = psutil.cpu_percent(interval=0.1)
    elapsed = max(time.perf_counter() - start, 0.001)
    after = psutil.net_io_counters()
    memory, disk = psutil.virtual_memory().percent, psutil.disk_usage(os.path.abspath(os.sep)).percent
    network_bp_s = (max(0, after.bytes_sent - before.bytes_sent) + max(0, after.bytes_recv - before.bytes_recv)) / elapsed if before and after else None
    risk = round(0.40 * cpu + 0.35 * memory + 0.25 * disk, 2)
    return {"source": "local-psutil", "status": "OBSERVED", "provenance": "measured host",
            "cpu_percent": cpu, "memory_percent": memory,
            "disk_percent": disk, "network_bytes_per_second": network_bp_s, "risk_score": risk}


def _weather(branch, mode):
    key = os.getenv("CLOUDDR_WEATHER_API_KEY")
    if not key or mode == "demo":
        return {"source": None, "status": "DISABLED" if mode == "demo" else "NOT_CONFIGURED"}
    params = urlencode({"key": key, "q": branch, "aqi": "no"})
    try:
        with urlopen(f"https://api.weatherapi.com/v1/current.json?{params}", timeout=3) as response:
            raw = response.read(64 * 1024 + 1)
        if len(raw) > 64 * 1024:
            raise ValueError("Weather reply too large")
        current = json.loads(raw)["current"]
        wind, rain = float(current["wind_kph"]), float(current["precip_mm"])
        if not (math.isfinite(wind) and math.isfinite(rain)):
            raise ValueError("Weather values unavailable")
        return {"source": "WeatherAPI", "status": "OBSERVED", "wind_kph": wind,
                "precip_mm": rain, "risk_score": round(min(100, max(0, wind) * .8 + max(0, rain) * 5), 2)}
    except (URLError, OSError, ValueError, TypeError, KeyError):
        return {"source": "WeatherAPI", "status": "UNAVAILABLE"}


def _differences(service, branch, previous, when, system, cyber):
    try:
        snapshot = scan_files(service.runtime.sources / branch)
    except ScanError:
        snapshot = None
    elapsed = (when - parse_utc(previous["observed_at"])).total_seconds() if previous else None
    result = assess_window(decode(previous["snapshot"]) if previous else None, snapshot,
                           elapsed_seconds=elapsed, system=system, cyber=cyber, detector=service.file_detector)
    if service.file_model_status == "UNAVAILABLE":
        result["provenance"]["model"] = "UNAVAILABLE"
        result["explanations"].append("The advisory file detector was unavailable. The file rules still ran when evidence was usable.")
    result["source"] = "branch-files"
    result["input_provenance"] = ("unavailable" if snapshot is None else
                                  "measured synthetic demo fixtures" if service.runtime.mode == "demo" else "measured branch files")
    points = {"LOW": 0, "MEDIUM": 45, "HIGH": 80}
    if result["status"] == "OBSERVED" and result["severity"] in points:
        result["risk_score"] = points[result["severity"]]
    return result, snapshot


def collect(service, branch, actor, *, synthetic_practice=False):
    with service.runtime.exclusive():
        previous = service.db.one(
            "SELECT observed_at,snapshot FROM telemetry WHERE branch=? AND snapshot!='null' ORDER BY id DESC LIMIT 1", (branch,)
        )
        instant = utc_now()
        try:
            system = _system()
        except (psutil.Error, OSError):
            system = {"source": "local-psutil", "status": "UNAVAILABLE"}
        cyber = service.cyber_evidence(branch)
        files, snapshot = _differences(service, branch, previous, instant, system, cyber)
        if synthetic_practice and snapshot is not None:
            files["input_provenance"] = "measured synthetic practice files"
        weather = _weather(branch, "demo" if synthetic_practice else service.runtime.mode)
        inputs = ((0.25, weather), (0.45, files), (0.30, system))
        observed = [(weight, evidence["risk_score"]) for weight, evidence in inputs if "risk_score" in evidence]
        coverage = sum(weight for weight, _ in observed)
        score = round(sum(weight * risk for weight, risk in observed) / coverage, 2) if coverage else None
        risk_level = (
            "UNKNOWN" if score is None else "CRITICAL" if score >= 75 else
            "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
        )
        details = {"system": system, "weather": weather, "files": files, "cyber": cyber, "risk_score": score,
                   "risk_level": risk_level, "weight_coverage": round(coverage, 2),
                   "fusion": "Configured weights weather 25%, file signals 45%, system 30%; observed inputs are renormalized"}
        source = "local-psutil+branch-files"
        when = timestamp(instant)
        with service.db.write() as conn:
            conn.execute("INSERT INTO telemetry(branch,observed_at,source,details,snapshot) VALUES (?,?,?,?,?)",
                         (branch, when, source, encode(details), encode(snapshot)))
            is_alert = risk_level in {"MEDIUM", "HIGH", "CRITICAL"} or files.get("severity") in {"MEDIUM", "HIGH"}
            service.db.audit(conn, actor, "RISK_OBSERVED" if is_alert else "TELEMETRY_COLLECTED",
                             branch, {"risk_level": risk_level, "file_status": files["status"],
                                      "file_severity": files.get("severity")})
    return {"branch": branch, "observed_at": when, "source": source, "details": details}


def analyze_csv(stream):
    """Classify unusual rows within one upload. This is an in-sample diagnostic."""
    from sklearn.ensemble import IsolationForest

    try:
        text = stream.read(1024 * 1024 + 1)
        if len(text) > 1024 * 1024 or b"\x00" in text:
            raise ValueError("Invalid upload")
        reader = csv.reader(io.StringIO(text.decode("utf-8-sig"), newline=""), strict=True)
        headings = next(reader)
        if not 2 <= len(headings) <= 16 or any(not key.strip() or len(key) > 64 for key in headings):
            raise ValueError("Unexpected columns")
        allowed = [i for i, key in enumerate(headings) if key.strip().lower() not in {
            "id", "timestamp", "source_ip", "label", "severity", "status", "prediction"
        }]
        if len(allowed) < 2:
            raise ValueError("Numeric features required")
        rows = []
        for raw in reader:
            if len(rows) >= 5000 or len(raw) != len(headings):
                raise ValueError("Unexpected rows")
            row = [float(raw[i]) for i in allowed]
            if any(not math.isfinite(value) or abs(value) > 1e15 for value in row):
                raise ValueError("Nonfinite or extreme input")
            rows.append(row)
        if len(rows) < 10:
            raise ValueError("Insufficient rows")
    except (ValueError, StopIteration, UnicodeError, csv.Error):
        raise Refusal("Use a UTF-8 CSV with 10–5,000 rows and at least two finite numeric feature columns", 422) from None
    model = IsolationForest(n_estimators=100, contamination="auto", random_state=42, n_jobs=1)
    labels = model.fit_predict(rows)
    flagged = int(sum(labels == -1))
    return {"model": "Isolation Forest", "records": len(rows), "anomalies": flagged,
            "anomaly_rate": round(100 * flagged / len(rows), 2), "scope": "Uploaded batch, in-sample diagnostic"}
