"""Use an existing lab database. Synthetic writes are always rolled back."""
from contextlib import contextmanager
import os
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app import cases
from app.db import connection
from app.models import Alert

pytestmark = pytest.mark.skipif(os.getenv("SOC_TEST_DB") != "1", reason="opt-in PostgreSQL tests")


def test_restricted_role():
    with connection() as c:
        row = c.execute("""SELECT current_user AS role, rolsuper,rolcreatedb,rolcreaterole,
            has_schema_privilege('soc','CREATE') AS ddl,
            has_table_privilege('soc.alerts','DELETE') AS removal,
            has_table_privilege('soc.investigations','UPDATE') AS edit_history
            FROM pg_roles WHERE rolname=current_user""").fetchone()
        assert row.pop("role") == "soc_api"
        assert not any(row.values())


def test_transactions(monkeypatch):
    token = "test-" + uuid4().hex
    a = Alert(id=token, agent_id=token,agent_name="fixture",rule_id="503",level=3,
              severity="low",description="test",timestamp="2026-12-17T00:00:00Z")
    with connection() as c:
        @contextmanager
        def use_transaction():
            yield c
        monkeypatch.setattr(cases,"database",use_transaction)
        with c.transaction(force_rollback=True):
            assert cases.store(c,[a],[]) == 1
            assert cases.store(c,[a],[]) == 0
            body = cases.NewCase(alert_id=token,status="open",notes="first")
            row = cases.create(body)
            assert row["hostname"] == "fixture"
            with pytest.raises(HTTPException) as exc:
                cases.create(body)
            assert exc.value.status_code == 409
            done = cases.add_note(row["id"],cases.Note(status="closed",notes="second"))
            assert [x["notes"] for x in done["history"]] == ["first","second"]
            assert cases.case(row["id"])["status"] == "closed"
        assert not c.execute("SELECT id FROM soc.alerts WHERE id=%s",(token,)).fetchone()


def test_running_database_api():
    with httpx.Client(base_url="http://127.0.0.1:8000",trust_env=False,timeout=15) as api:
        stats = api.get("/api/database").json()
        assert stats["database"] == "soc_dashboard" and stats["role"] == "soc_api"
        assert api.get("/api/database/alerts").status_code == 200
        assert api.get("/api/cases").status_code == 200
        assert api.get("/api/cases/-1").status_code == 404
        assert api.post("/api/database/sync",json={"limit":0}).status_code == 422
        assert api.post("/api/database/sync",json={"limit":0},
                        headers={"Origin":"https://untrusted.invalid"}).status_code == 403
