import json
import os
from pathlib import Path

from .models import Agent, normalize


def source_name():
    if os.getenv("SOC_LIVE") == "1":
        return "indexer"
    return "export" if os.getenv("SOC_EXPORT") else "snapshot"


def read_data():
    source = source_name()
    if source == "indexer":
        raise RuntimeError("Live requests must use the indexer")
    if source == "export":
        path = Path(os.environ["SOC_EXPORT"])
        if path.stat().st_size > 25_000_000:
            raise ValueError("Export too large")
        text = path.read_text(encoding="utf-8-sig")
        if path.suffix.lower() == ".jsonl":
            hits = [json.loads(line) for line in text.splitlines() if line.strip()]
        else:
            data = json.loads(text)
            hits = data if isinstance(data, list) else data["hits"]["hits"]
        agents, truncated = [], False
    else:
        data = json.loads(Path(__file__).with_name("snapshot.json").read_text())
        hits, agents, truncated = data["alerts"], data["agents"], False
    alerts = {}
    endpoints = {a["id"]: Agent(**a) for a in agents}
    for hit in hits:
        alert = normalize(hit)
        alerts[alert.id] = alert
        endpoints.setdefault(alert.agent_id, Agent(id=alert.agent_id, name=alert.agent_name))
    return sorted(alerts.values(), key=lambda a: a.timestamp, reverse=True), list(endpoints.values()), truncated
