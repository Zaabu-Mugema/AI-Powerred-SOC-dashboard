"""Durable cases are separate from the rolling Wazuh detection window."""
from typing import Literal
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field

from . import indexer
from .db import database
from .source import source_name

router = APIRouter(tags=["PostgreSQL"])
State = Literal["open", "investigating", "closed"]


class Note(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: State
    notes: str = Field(min_length=1, max_length=4000)
    assigned_to: str | None = Field(default=None, max_length=80)


class NewCase(Note):
    alert_id: str = Field(min_length=1, max_length=256)


class Sync(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=100, ge=1, le=500)


def write_guard(request: Request):
    origin = request.headers.get("origin")
    if origin and origin != str(request.base_url).rstrip("/"):
        raise HTTPException(403,"Use this server's own page")
    if request.headers.get("content-type","").split(";")[0].strip() != "application/json":
        raise HTTPException(415,"JSON required")
    if source_name() != "indexer":
        raise HTTPException(409,"Writes require live mode")


def store(c, rows, agents):
    for a in agents:
        c.execute("""INSERT INTO soc.agents(id,hostname,operating_system,status,last_seen,observed_at)
            VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT(id) DO UPDATE SET
            hostname=excluded.hostname, operating_system=excluded.operating_system,
            status=excluded.status,last_seen=excluded.last_seen,observed_at=excluded.observed_at
            WHERE agents.observed_at IS NULL OR agents.observed_at <= excluded.observed_at""",
            (a.id,a.name,a.os,a.status,a.last_seen,a.observed_at))
    for key,name in {(a.agent_id,a.agent_name) for a in rows}:
        c.execute("INSERT INTO soc.agents(id,hostname) VALUES (%s,%s) ON CONFLICT DO NOTHING",(key,name))
    with c.cursor() as cur:
        cur.executemany("""INSERT INTO soc.alerts
            (id,timestamp,agent_id,rule_id,description,level,severity,source_ip,event_id,record_id,techniques)
            VALUES (%(id)s,%(timestamp)s,%(agent_id)s,%(rule_id)s,%(description)s,%(level)s,
            %(severity)s,%(source_ip)s,%(event_id)s,%(record_id)s,%(techniques)s)
            ON CONFLICT(id) DO NOTHING""", [a.model_dump() for a in rows])
        return max(cur.rowcount,0)


def live_rows(**filters):
    try:
        with indexer.connect() as client:
            rows, total = indexer.find(client,**filters)
            agents,_ = indexer.endpoints(client)
            return rows, agents, total
    except Exception:
        raise HTTPException(503,"Wazuh unavailable. No records were written.") from None


@router.get("/database",include_in_schema=False)
def lesson():
    return FileResponse(Path(__file__).with_name("database.html"))


@router.get("/api/database")
def overview():
    """Count saved records, independently of Wazuh availability."""
    with database() as c:
        return c.execute("""SELECT current_database() AS database,current_user AS role,
            current_setting('server_version') AS version,
            (SELECT count(*) FROM soc.agents) AS agents,
            (SELECT count(*) FROM soc.alerts) AS alerts,
            (SELECT count(*) FROM soc.incidents) AS incidents,
            (SELECT count(*) FROM soc.investigations) AS investigations""").fetchone()


@router.post("/api/database/sync",dependencies=[Depends(write_guard)])
def sync(body: Sync):
    """Save a bounded batch of newest alerts. Repeat imports skip existing IDs."""
    rows, agents, total = live_rows(limit=body.limit)
    with database() as c:
        return {"available":total,"read":len(rows),"inserted":store(c,rows,agents)}


@router.get("/api/database/alerts")
def stored_alerts(event_id: str | None = None):
    with database() as c:
        return c.execute("""SELECT a.*, g.hostname FROM soc.alerts a
            JOIN soc.agents g ON a.agent_id=g.id WHERE %s::text IS NULL OR a.event_id=%s
            ORDER BY a.timestamp DESC, a.id LIMIT 100""",(event_id,event_id)).fetchall()


CASE = """SELECT i.*,a.rule_id,a.description,a.event_id,a.record_id,a.agent_id,
          a.timestamp AS event_time,g.hostname FROM soc.incidents i
          JOIN soc.alerts a ON i.alert_id=a.id JOIN soc.agents g ON a.agent_id=g.id"""


def detail(c, case_id):
    row = c.execute(CASE+" WHERE i.id=%s",(case_id,)).fetchone()
    if not row:
        raise HTTPException(404,"Case not found")
    row["history"] = c.execute("""SELECT * FROM soc.investigations
        WHERE incident_id=%s ORDER BY id""",(case_id,)).fetchall()
    return row


def append(c,case_id,note):
    c.execute("""INSERT INTO soc.investigations(incident_id,notes,status,assigned_to)
        VALUES (%s,%s,%s,%s)""",(case_id,note.notes,note.status,note.assigned_to))
    return detail(c,case_id)


@router.get("/api/cases")
def cases():
    with database() as c:
        return c.execute(CASE+" ORDER BY i.updated_at DESC LIMIT 100").fetchall()


@router.get("/api/cases/{case_id}")
def case(case_id: int):
    with database() as c:
        return detail(c,case_id)


@router.post("/api/cases",status_code=201,dependencies=[Depends(write_guard)])
def create(body: NewCase):
    """Open a case from a saved or live Wazuh ID with its first investigation note."""
    with database() as c:
        exists = c.execute("SELECT id FROM soc.alerts WHERE id=%s",(body.alert_id,)).fetchone()
    if not exists:
        rows,agents,_ = live_rows(key=body.alert_id,limit=1)
        if not rows:
            raise HTTPException(404,"Alert not stored or present in the live window")
    with database() as c:
        if not exists:
            store(c,rows,agents)
        row = c.execute("""INSERT INTO soc.incidents(alert_id,status,assigned_to,investigation_notes)
            VALUES (%s,%s,%s,%s) ON CONFLICT(alert_id) DO NOTHING RETURNING id""",
            (body.alert_id,body.status,body.assigned_to,body.notes)).fetchone()
        if not row:
            raise HTTPException(409,"Case already exists for this alert")
        return append(c,row["id"],body)


@router.post("/api/cases/{case_id}/notes",dependencies=[Depends(write_guard)])
def add_note(case_id: int,body: Note):
    """Append history and update the current case within one transaction."""
    with database() as c:
        row = c.execute("""UPDATE soc.incidents SET status=%s,assigned_to=%s,
            investigation_notes=%s,updated_at=now() WHERE id=%s RETURNING id""",
            (body.status,body.assigned_to,body.notes,case_id)).fetchone()
        if not row:
            raise HTTPException(404,"Case not found")
        return append(c,case_id,body)
