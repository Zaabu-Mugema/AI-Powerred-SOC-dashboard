import asyncio
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.main import app
from app.models import normalize, incidents, severity


@pytest.fixture(autouse=True)
def snapshot(monkeypatch):
    monkeypatch.delenv("SOC_EXPORT", raising=False)
    monkeypatch.delenv("SOC_LIVE", raising=False)


def get(path):
    async def request():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://127.0.0.1") as c:
            return await c.get(path)
    return asyncio.run(request())


def test_dashboard_filters():
    sample = get("/api/alerts?limit=1").json()[0]
    day = sample["timestamp"][:10]
    rows = get(f"/api/alerts?q={sample['rule_id']}&day={day}").json()
    assert sample in rows
    assert get("/api/alerts?q=no-such-dashboard-alert").json() == []
    assert get("/api/alerts?day=invalid").status_code == 422
    assert get("/api/analytics").status_code == 409


def test_routes():
    assert get("/health").json()["source"] == "snapshot"
    assert get("/api/agents").json()[0]["status"] == "unknown"
    assert get("/api/incidents").json() == []
    assert get("/api/statistics").json()["by_rule"] == {"60132": 2, "503": 1, "506": 1}
    assert get("/api/alerts/lab-3").json()["record_id"] == "92563"
    assert len(get("/api/alerts?event_id=4616&agent_id=001").json()) == 2
    assert get("/api/alerts?event_id=4625").json() == []
    assert len(get("/api/alerts?severity=low&limit=1&offset=1").json()) == 1


@pytest.mark.parametrize("url,code", [("/api/alerts/absent",404),("/api/alerts?limit=0",422),
    ("/api/alerts?severity=purple",422),("/docs",200),("/assets/swagger-ui-bundle.js",200),
    ("/assets/swagger-ui.css",200),("/openapi.json",200),("/",200)])
def test_http(url, code):
    assert get(url).status_code == code


def failure(i, seconds, ip="192.0.2.5", agent="001"):
    return {"_id": str(i), "_source": {
        "timestamp": (datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=seconds)).isoformat(),
        "agent":{"id":agent,"name":"test"}, "rule":{"level":5,"description":"Test","id":"1"},
        "data":{"win":{"system":{"eventID":4625,"message":"PRIVATE"},
                       "eventdata":{"ipAddress":ip,"targetUserName":"PRIVATE"}}}}}


def test_detection():
    group = [normalize(failure(i,i*60)) for i in range(6)]
    assert len(incidents(group)) == 1
    assert len(incidents(group)[0].alert_ids) == 6
    assert not incidents(group[:4]+[normalize(failure(7,301))])
    assert not incidents(group[:4]+[normalize(failure(7,250,agent="002"))])
    assert not incidents([normalize(failure(i,i,ip="-")) for i in range(6)])
    assert not incidents(group[:4]+[normalize(failure(7,250,ip="192.0.2.6"))])


def test_export(tmp_path,monkeypatch):
    file = tmp_path / "events.jsonl"
    file.write_text("\n".join(json.dumps(failure(i,i)) for i in [1,2,2,3,4,5]))
    monkeypatch.setenv("SOC_EXPORT",str(file))
    assert get("/health").json()["count"] == 5
    assert len(get("/api/incidents").json()) == 1
    assert "PRIVATE" not in get("/api/alerts").text
    file.write_text("broken")
    assert get("/health").status_code == 503


def test_indexer_no_fallback(monkeypatch):
    monkeypatch.setenv("SOC_LIVE","1")
    monkeypatch.setenv("LOCALAPPDATA", "missing-test-profile")
    assert get("/health").status_code == 503


def test_thresholds():
    assert [severity(i) for i in (3,4,7,8,11,12)] == [
        "low","medium","medium","high","high","critical"]
