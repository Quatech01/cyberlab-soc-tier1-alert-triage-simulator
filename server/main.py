import asyncio
import json
import random
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

app = FastAPI(title="SOC Tier 1 Alert Triage Simulator")

# ── In-memory alert store ────────────────────────────────────────────────────

_alerts: dict[str, dict] = {}
_lock = threading.Lock()

CATEGORIES = ["brute_force", "port_scan", "lateral_movement", "privilege_escalation", "malware_beacon"]
SEVERITIES = ["critical", "high", "medium", "low"]

RULE_TEMPLATES = {
    "brute_force": [
        ("SSH Brute Force Detected", "Multiple failed SSH login attempts from single IP"),
        ("RDP Password Spray", "High-volume RDP authentication failures across accounts"),
    ],
    "port_scan": [
        ("Horizontal Port Scan", "Single source IP probing multiple hosts on same port"),
        ("Vertical Port Scan", "Single source probing many ports on target host"),
    ],
    "lateral_movement": [
        ("SMB Lateral Movement", "Authenticated SMB access to new internal host"),
        ("Pass-the-Hash Detected", "NTLM authentication with known compromised hash"),
    ],
    "privilege_escalation": [
        ("Sudo Abuse Detected", "Unexpected sudo execution by non-privileged user"),
        ("Token Impersonation", "Process requesting elevated token via SeImpersonatePrivilege"),
    ],
    "malware_beacon": [
        ("C2 Beacon Interval Detected", "Regular outbound connections matching C2 jitter pattern"),
        ("DNS Tunneling Suspected", "Unusually high DNS query volume with long subdomain labels"),
    ],
}

HOSTS = ["web-01", "db-02", "auth-03", "jumpbox-04", "workstation-05", "fileserver-06"]
SOURCE_IPS = ["10.0.0.{}".format(i) for i in range(100, 115)]


def _make_alert(category: Optional[str] = None, severity: Optional[str] = None) -> dict:
    cat = category or random.choice(CATEGORIES)
    sev = severity or random.choice(SEVERITIES)
    rule_name, description = random.choice(RULE_TEMPLATES[cat])
    alert_id = str(uuid.uuid4())
    return {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "event": {
            "id": alert_id,
            "category": cat,
            "kind": "alert",
            "description": description,
        },
        "host": {"name": random.choice(HOSTS)},
        "source": {"ip": random.choice(SOURCE_IPS)},
        "rule": {"name": rule_name},
        "kibana.alert.severity": sev,
        "kibana.alert.status": "open",
        "kibana.alert.triage_action": None,
    }


def _seed_alerts():
    with _lock:
        for cat in CATEGORIES:
            for sev in ["critical", "high"]:
                alert = _make_alert(cat, sev)
                _alerts[alert["event"]["id"]] = alert
        # Add medium/low variety
        for _ in range(5):
            alert = _make_alert()
            _alerts[alert["event"]["id"]] = alert


_seed_alerts()

# ── Routes ───────────────────────────────────────────────────────────────────


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/alerts")
def list_alerts(status: Optional[str] = None):
    with _lock:
        alerts = list(_alerts.values())
    if status:
        alerts = [a for a in alerts if a["kibana.alert.status"] == status]
    return alerts


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):
    with _lock:
        alert = _alerts.get(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


class TriageRequest(BaseModel):
    action: str  # "escalate" | "investigate" | "close_fp"


@app.post("/api/alerts/{alert_id}/triage")
def triage_alert(alert_id: str, body: TriageRequest):
    valid_actions = {"escalate", "investigate", "close_fp"}
    if body.action not in valid_actions:
        raise HTTPException(status_code=422, detail=f"action must be one of {valid_actions}")
    with _lock:
        if alert_id not in _alerts:
            raise HTTPException(status_code=404, detail="Alert not found")
        if body.action == "escalate":
            _alerts[alert_id]["kibana.alert.status"] = "escalated"
        elif body.action == "close_fp":
            _alerts[alert_id]["kibana.alert.status"] = "closed_fp"
        else:
            _alerts[alert_id]["kibana.alert.status"] = "investigating"
        _alerts[alert_id]["kibana.alert.triage_action"] = body.action
    return {"ok": True, "alert_id": alert_id, "new_status": _alerts[alert_id]["kibana.alert.status"]}


@app.get("/api/stats")
def stats():
    with _lock:
        all_alerts = list(_alerts.values())
    total = len(all_alerts)
    open_count = sum(1 for a in all_alerts if a["kibana.alert.status"] == "open")
    escalated = sum(1 for a in all_alerts if a["kibana.alert.status"] == "escalated")
    false_positives = sum(1 for a in all_alerts if a["kibana.alert.status"] == "closed_fp")
    by_severity = {s: sum(1 for a in all_alerts if a["kibana.alert.severity"] == s) for s in SEVERITIES}
    by_category = {c: sum(1 for a in all_alerts if a["event"]["category"] == c) for c in CATEGORIES}
    return {
        "total": total,
        "open": open_count,
        "escalated": escalated,
        "false_positives": false_positives,
        "by_severity": by_severity,
        "by_category": by_category,
    }


@app.post("/api/alerts/generate")
def generate_alert():
    alert = _make_alert()
    with _lock:
        _alerts[alert["event"]["id"]] = alert
    return alert


async def _sse_event_generator():
    """Yield a new alert as an SSE event every 5 seconds."""
    while True:
        alert = _make_alert()
        with _lock:
            _alerts[alert["event"]["id"]] = alert
        payload = json.dumps(alert)
        yield f"data: {payload}\n\n"
        await asyncio.sleep(5)


@app.get("/api/stream")
async def stream_alerts():
    return StreamingResponse(
        _sse_event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── Serve frontend ────────────────────────────────────────────────────────────

_frontend_dir = Path(__file__).parent.parent / "frontend"


@app.get("/")
def serve_dashboard():
    index = _frontend_dir / "index.html"
    if index.exists():
        return HTMLResponse(content=index.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>Frontend not found</h1>", status_code=404)


# ── Programmatic start ────────────────────────────────────────────────────────


def start(port: int = 3000):
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(30):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health")
            break
        except Exception:
            time.sleep(0.2)
    return server


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=3000)
