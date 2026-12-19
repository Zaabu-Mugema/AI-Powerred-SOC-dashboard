"""The five read endpoints for the local security dashboard."""
from collections import Counter
from datetime import datetime, timezone
from typing import Annotated

from fastapi import FastAPI, Depends, HTTPException, Query, Response
from fastapi.exceptions import RequestValidationError
import httpx
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from starlette.middleware.trustedhost import TrustedHostMiddleware
from importlib.resources import files

swagger_ui_path = files("fastapi_offline") / "static"

from .models import Alert, Agent, Incident, Severity, incidents
from .source import read_data, source_name
from . import indexer
from .cases import router as case_router
from .analyst import router as analyst_router

app = FastAPI(title="SOC Lab API", version="0.1.0", docs_url=None, redoc_url=None,
              description="Live Wazuh searches cover the last 24 hours. Imports and case updates write to local PostgreSQL. Check /health and /api/database separately.")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
app.include_router(case_router)
app.include_router(analyst_router)
dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if dist.is_dir():
    app.mount("/dashboard", StaticFiles(directory=dist, html=True), name="dashboard")
app.mount("/assets", StaticFiles(directory=swagger_ui_path), name="assets")


@app.middleware("http")
async def privacy(request, call_next):
    result = await call_next(request)
    result.headers["Cache-Control"] = "no-store"
    result.headers["X-Content-Type-Options"] = "nosniff"
    result.headers["X-Frame-Options"] = "DENY"
    return result


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(Path(__file__).with_name("index.html"))


@app.get("/docs", include_in_schema=False)
def docs():
    return get_swagger_ui_html(openapi_url="/openapi.json", title="SOC Lab · API explorer",
        swagger_js_url="/assets/swagger-ui-bundle.js", swagger_css_url="/assets/swagger-ui.css",
        swagger_favicon_url="data:,", swagger_ui_parameters={"validatorUrl": None})


def load(response: Response):
    response.headers["X-SOC-Source"] = source_name()
    response.headers["X-SOC-Truncated"] = "false"
    try:
        if source_name() == "indexer":
            with indexer.connect() as client:
                yield client
        else:
            yield read_data()
    except (HTTPException, RequestValidationError):
        raise
    except (httpx.HTTPError, OSError, ValueError, KeyError, TypeError, RuntimeError, AttributeError):
        raise HTTPException(503, "Source unavailable or invalid. Check local settings.") from None


Data = Annotated[object, Depends(load)]


@app.get("/api/analytics", tags=["Overview"])
def analytics(data: Data):
    """Aggregate the live window without returning underlying documents."""
    if source_name() != "indexer":
        raise HTTPException(409, "Analytics require live mode")
    return indexer.analytics(data)


@app.get("/health", tags=["Start here"])
def health(data: Data):
    """Check the configured source. A snapshot cannot verify current Wazuh availability."""
    if source_name() == "indexer":
        rows, count = indexer.find(data, limit=1)
        agents, partial = indexer.endpoints(data)
        return dict(status="ok", source="indexer", window="24h", count=count,
                    agents=len(agents), truncated=partial, checked_at=datetime.now(timezone.utc),
                    newest=rows[0].timestamp if rows else None)
    return dict(status="ok", source=source_name(), truncated=data[2], count=len(data[0]),
                checked_at=datetime.now(timezone.utc))


@app.get("/api/alerts", response_model=list[Alert], tags=["Investigation"])
def alerts(data: Data, response: Response, agent_id: str | None = None, severity: Severity | None = None,
           event_id: str | None = None, rule_id: str | None = None,
           q: str = Query("", max_length=80), day: str | None = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
           technique: str | None = None, group: str | None = None,
           limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=9800)):
    """Filter the loaded window, newest first. Try event_id 4616 or 4625."""
    if source_name() == "indexer":
        page, total = indexer.find(data, agent_id=agent_id, event_id=event_id,
            severity=severity, rule_id=rule_id, limit=limit, offset=offset,
            q=q.strip(), day=day, technique=technique, group=group)
        response.headers["X-Total-Count"] = str(total)
        response.headers["X-SOC-Truncated"] = str(total > offset + len(page)).lower()
        return page
    if group:
        raise HTTPException(409, "Rule groups require live mode")
    rows = [a for a in data[0] if (agent_id is None or a.agent_id == agent_id)
            and (not technique or technique in a.techniques)
            and (not day or day == a.timestamp.astimezone(timezone.utc).date().isoformat())
            and (not q or any(q.lower() in str(v).lower() for v in (a.id,a.description,a.agent_name,a.event_id,a.rule_id,a.record_id,a.source_ip)))
            and (severity is None or a.severity == severity)
            and (event_id is None or a.event_id == event_id)
            and (rule_id is None or a.rule_id == rule_id)]
    response.headers["X-Total-Count"] = str(len(rows))
    response.headers["X-SOC-Truncated"] = str(len(rows) > offset + limit).lower()
    return rows[offset:offset + limit]


@app.get("/api/alerts/{id}", response_model=Alert, tags=["Investigation"])
def detail(id: str, data: Data):
    """Copy an id from /api/alerts. Snapshot example: lab-3."""
    rows = indexer.find(data, key=id, limit=1)[0] if source_name() == "indexer" else data[0]
    for a in rows:
        if a.id == id:
            return a
    raise HTTPException(404, "Alert absent from the loaded window")


@app.get("/api/incidents", response_model=list[Incident], tags=["Investigation"])
def review(data: Data, response: Response):
    """Flag repeated 4625 events from a known source on one agent for review."""
    if source_name() == "indexer":
        rows, total = indexer.find(data, event_id="4625", limit=5000)
        response.headers["X-SOC-Truncated"] = str(total > len(rows)).lower()
        return incidents(rows)
    return incidents(data[0])


@app.get("/api/agents", response_model=list[Agent], tags=["Overview"])
def agents(data: Data, response: Response):
    """List observed endpoints. Unknown means status data is unavailable."""
    if source_name() == "indexer":
        rows, partial = indexer.endpoints(data)
        response.headers["X-SOC-Truncated"] = str(partial).lower()
        return rows
    return data[1]


@app.get("/api/statistics", tags=["Overview"])
def statistics(data: Data, response: Response):
    """Summarize the loaded window only."""
    if source_name() == "indexer":
        result = indexer.summary(data)
        response.headers["X-SOC-Truncated"] = str(result["truncated"]).lower()
        return result
    rows, endpoints, truncated = data
    return dict(source=source_name(), truncated=truncated, alerts=len(rows), agents=len(endpoints),
                incidents=len(incidents(rows)), by_severity=Counter(a.severity for a in rows),
                by_rule=Counter(a.rule_id for a in rows),
                failed_logons=sum(a.event_id == "4625" for a in rows),
                newest=rows[0].timestamp if rows else None, oldest=rows[-1].timestamp if rows else None)
