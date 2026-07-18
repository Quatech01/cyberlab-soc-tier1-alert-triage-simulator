import json
import subprocess
import sys
import time

import httpx
import pytest

sys.path.insert(0, "..")
from server.main import app, start

BASE_URL = None
_server = None
PORT = 3789


@pytest.fixture(scope="session", autouse=True)
def run_server():
    global BASE_URL, _server
    BASE_URL = f"http://127.0.0.1:{PORT}"
    _server = start(PORT)
    yield
    _server.should_exit = True
    time.sleep(0.3)


# ── Group 1: Server health ────────────────────────────────────────────────────


def test_health():
    r = httpx.get(f"{BASE_URL}/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_health_content_type():
    r = httpx.get(f"{BASE_URL}/health")
    assert "application/json" in r.headers["content-type"]


def test_dashboard_serves_html():
    r = httpx.get(f"{BASE_URL}/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]


# ── Group 2: Alert generation and triage API (true positives) ─────────────────


def test_alerts_list_returns_array():
    r = httpx.get(f"{BASE_URL}/api/alerts")
    assert r.status_code == 200
    data = r.json()
    assert isinstance(data, list)
    assert len(data) > 0


def test_alerts_contain_ecs_fields():
    r = httpx.get(f"{BASE_URL}/api/alerts")
    alerts = r.json()
    alert = alerts[0]
    assert "@timestamp" in alert
    assert "event" in alert
    assert "host" in alert
    assert "source" in alert
    assert "rule" in alert
    assert "kibana.alert.severity" in alert
    assert "kibana.alert.status" in alert


def test_alert_event_category_is_valid():
    valid_categories = {"brute_force", "port_scan", "lateral_movement", "privilege_escalation", "malware_beacon"}
    r = httpx.get(f"{BASE_URL}/api/alerts")
    alerts = r.json()
    for alert in alerts:
        assert alert["event"]["category"] in valid_categories


def test_alert_severity_is_valid():
    valid_severities = {"critical", "high", "medium", "low"}
    r = httpx.get(f"{BASE_URL}/api/alerts")
    alerts = r.json()
    for alert in alerts:
        assert alert["kibana.alert.severity"] in valid_severities


def test_get_single_alert():
    r = httpx.get(f"{BASE_URL}/api/alerts")
    alert_id = r.json()[0]["event"]["id"]
    r2 = httpx.get(f"{BASE_URL}/api/alerts/{alert_id}")
    assert r2.status_code == 200
    assert r2.json()["event"]["id"] == alert_id


def test_triage_escalate():
    r = httpx.get(f"{BASE_URL}/api/alerts")
    alert_id = r.json()[0]["event"]["id"]
    resp = httpx.post(f"{BASE_URL}/api/alerts/{alert_id}/triage", json={"action": "escalate"})
    assert resp.status_code == 200
    assert resp.json()["new_status"] == "escalated"


def test_triage_close_fp():
    r = httpx.get(f"{BASE_URL}/api/alerts")
    alert_id = r.json()[1]["event"]["id"]
    resp = httpx.post(f"{BASE_URL}/api/alerts/{alert_id}/triage", json={"action": "close_fp"})
    assert resp.status_code == 200
    assert resp.json()["new_status"] == "closed_fp"


def test_triage_investigate():
    r = httpx.get(f"{BASE_URL}/api/alerts")
    alert_id = r.json()[2]["event"]["id"]
    resp = httpx.post(f"{BASE_URL}/api/alerts/{alert_id}/triage", json={"action": "investigate"})
    assert resp.status_code == 200
    assert resp.json()["new_status"] == "investigating"


def test_stats_endpoint():
    r = httpx.get(f"{BASE_URL}/api/stats")
    assert r.status_code == 200
    data = r.json()
    assert "total" in data
    assert "open" in data
    assert "escalated" in data
    assert "false_positives" in data
    assert "by_severity" in data
    assert "by_category" in data


def test_stats_severity_keys():
    r = httpx.get(f"{BASE_URL}/api/stats")
    sev = r.json()["by_severity"]
    for key in ["critical", "high", "medium", "low"]:
        assert key in sev


def test_stats_category_keys():
    r = httpx.get(f"{BASE_URL}/api/stats")
    cats = r.json()["by_category"]
    for key in ["brute_force", "port_scan", "lateral_movement", "privilege_escalation", "malware_beacon"]:
        assert key in cats


def test_generate_alert_endpoint():
    r = httpx.post(f"{BASE_URL}/api/alerts/generate")
    assert r.status_code == 200
    data = r.json()
    assert "event" in data
    assert data["kibana.alert.status"] == "open"


def test_filter_by_status_open():
    r = httpx.get(f"{BASE_URL}/api/alerts", params={"status": "open"})
    assert r.status_code == 200
    alerts = r.json()
    for a in alerts:
        assert a["kibana.alert.status"] == "open"


def test_filter_by_status_escalated():
    r = httpx.get(f"{BASE_URL}/api/alerts", params={"status": "escalated"})
    assert r.status_code == 200
    alerts = r.json()
    for a in alerts:
        assert a["kibana.alert.status"] == "escalated"


# ── Group 3: Tool output — true positives ─────────────────────────────────────


def test_tool_produces_json():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert isinstance(data, dict)


def test_tool_output_has_required_fields():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    data = json.loads(result.stdout)
    assert "target" in data
    assert "findings" in data
    assert "summary" in data


def test_tool_target_field_matches():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    data = json.loads(result.stdout)
    assert data["target"] == BASE_URL


def test_tool_findings_are_list():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    data = json.loads(result.stdout)
    assert isinstance(data["findings"], list)


def test_tool_findings_have_required_fields():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    data = json.loads(result.stdout)
    assert len(data["findings"]) > 0
    for f in data["findings"]:
        assert "endpoint" in f
        assert "vulnerability_type" in f
        assert "evidence" in f
        assert "severity" in f
        assert "recommended_action" in f


def test_tool_recommended_action_is_valid():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    data = json.loads(result.stdout)
    valid_actions = {"escalate", "investigate", "close_fp"}
    for f in data["findings"]:
        assert f["recommended_action"] in valid_actions


def test_tool_detects_malware_beacon_for_escalation():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    data = json.loads(result.stdout)
    categories = [f["vulnerability_type"] for f in data["findings"]]
    assert "malware_beacon" in categories


def test_tool_summary_counts():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    data = json.loads(result.stdout)
    s = data["summary"]
    assert "total_open" in s
    assert "after_dedup" in s
    assert "recommended_escalate" in s
    assert "recommended_investigate" in s
    assert "recommended_close_fp" in s


# ── Group 4: False positive check ────────────────────────────────────────────


def test_closed_alerts_not_in_open_filter():
    r_open = httpx.get(f"{BASE_URL}/api/alerts", params={"status": "open"})
    open_ids = {a["event"]["id"] for a in r_open.json()}

    r_all = httpx.get(f"{BASE_URL}/api/alerts")
    closed_ids = {a["event"]["id"] for a in r_all.json() if a["kibana.alert.status"] == "closed_fp"}

    overlap = open_ids & closed_ids
    assert len(overlap) == 0


def test_invalid_triage_action_rejected():
    r = httpx.get(f"{BASE_URL}/api/alerts")
    alert_id = r.json()[0]["event"]["id"]
    resp = httpx.post(f"{BASE_URL}/api/alerts/{alert_id}/triage", json={"action": "delete_everything"})
    assert resp.status_code == 422


def test_triage_unknown_alert_returns_404():
    resp = httpx.post(
        f"{BASE_URL}/api/alerts/00000000-0000-0000-0000-000000000000/triage",
        json={"action": "escalate"},
    )
    assert resp.status_code == 404


# ── Group 5: Edge cases ────────────────────────────────────────────────────────


def test_tool_handles_unreachable_server():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", "http://127.0.0.1:19999"],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data["findings"] == []
    assert data["summary"]["total_open"] == 0


def test_tool_summary_dedup_lte_total():
    result = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", BASE_URL],
        capture_output=True, text=True, cwd=".", stdin=subprocess.DEVNULL
    )
    data = json.loads(result.stdout)
    assert data["summary"]["after_dedup"] <= data["summary"]["total_open"]


def test_get_nonexistent_alert():
    r = httpx.get(f"{BASE_URL}/api/alerts/00000000-0000-0000-0000-000000000000")
    assert r.status_code == 404


def test_stats_total_matches_alerts():
    r_all = httpx.get(f"{BASE_URL}/api/alerts")
    r_stats = httpx.get(f"{BASE_URL}/api/stats")
    assert r_stats.json()["total"] == len(r_all.json())


def test_sse_stream_returns_event_stream_content_type():
    with httpx.stream("GET", f"{BASE_URL}/api/stream", timeout=8) as r:
        assert r.status_code == 200
        assert "text/event-stream" in r.headers["content-type"]
        # Read one chunk to confirm data flows
        for chunk in r.iter_text():
            if chunk.strip():
                assert "data:" in chunk
                break
