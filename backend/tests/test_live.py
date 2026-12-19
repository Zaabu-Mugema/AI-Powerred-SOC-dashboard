"""Optional live integration test using only loopback. Requires a running live server."""
import os

import httpx
import pytest


@pytest.mark.skipif(os.getenv("SOC_TEST_LIVE") != "1", reason="opt-in live test")
def test_running_service():
    with httpx.Client(base_url="http://127.0.0.1:8000", trust_env=False, timeout=25) as api:
        def read(path):
            response = api.get(path)
            response.raise_for_status()
            assert response.headers["x-soc-source"] == "indexer"
            return response.json()
        assert read("/health")["source"] == "indexer"
        trend = read("/api/analytics")
        assert 96 <= len(trend["trend"]) <= 98
        assert all(n >= 0 for _, n in trend["trend"])
        if trend["techniques"]:
            key = trend["techniques"][0][0]
            rows = read("/api/alerts?limit=5&technique=" + key)
            assert rows and all(key in a["techniques"] for a in rows)
        assert "Sentinel" in api.get("/dashboard/").text
        assert isinstance(read("/api/agents"),list)
        assert isinstance(read("/api/incidents"),list)
        stats = read("/api/statistics")
        assert sum(stats["by_severity"].values()) == stats["alerts"]
        page = read("/api/alerts?limit=3")
        assert 0 < len(page) <= 3
        assert read("/api/alerts/"+page[0]["id"]) == page[0]
        for event in read("/api/alerts?agent_id=001&event_id=4616"):
            assert event["agent_id"] == "001" and event["event_id"] == "4616"
        assert api.get("/api/alerts?limit=0").status_code == 422
        assert api.get("/api/alerts/absent-lab-test").status_code == 404
