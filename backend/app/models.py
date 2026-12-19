from collections import defaultdict
from datetime import timedelta
from hashlib import sha256
from typing import Literal

from pydantic import BaseModel, Field, AwareDatetime

Severity = Literal["low", "medium", "high", "critical"]


def severity(level: int) -> Severity:
    """Local triage bands. Preserve the original Wazuh level separately."""
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    return "low"


class Alert(BaseModel):
    id: str
    timestamp: AwareDatetime
    rule_id: str
    description: str
    level: int = Field(ge=0, le=16)
    severity: Severity
    agent_id: str
    agent_name: str
    event_id: str | None = None
    record_id: str | None = None
    source_ip: str | None = None
    techniques: list[str] = Field(default_factory=list)


class Agent(BaseModel):
    id: str
    name: str
    status: str = "unknown"
    last_seen: AwareDatetime | None = None
    observed_at: AwareDatetime | None = None
    os: str | None = None


class Incident(BaseModel):
    id: str
    agent_id: str
    source_ip: str
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    alert_ids: list[str]
    severity: Severity = "high"
    status: str = "needs_review"
    description: str = "Five or more failed logons in five minutes"


def normalize(hit: dict) -> Alert:
    """Allowlist fields. Raw messages and account names stay out of the API."""
    doc = hit.get("_source", hit)
    rule, agent = doc["rule"], doc["agent"]
    data = doc.get("data") or {}
    win = data.get("win") or {}
    system = win.get("system") or {}
    ip = data.get("srcip") or (win.get("eventdata") or {}).get("ipAddress")
    mitre = (rule.get("mitre") or {}).get("id") or []
    level = int(rule["level"])
    def string(key):
        return str(system[key]) if key in system else None
    key = hit.get("_id") or doc.get("id")
    if not key:
        raise ValueError("Missing alert identifier")
    return Alert(id=str(key), timestamp=doc.get("timestamp") or doc["@timestamp"],
                 agent_id=str(agent["id"]), agent_name=agent["name"],
                 rule_id=str(rule["id"]), description=rule["description"],
                 level=level, severity=severity(level), event_id=string("eventID"),
                 record_id=string("eventRecordID"), source_ip=None if ip == "-" else ip,
                 techniques=[mitre] if isinstance(mitre, str) else mitre)


def incidents(alerts: list[Alert]) -> list[Incident]:
    """Merge overlapping five-minute windows for one agent and known source."""
    groups = defaultdict(list)
    for a in sorted(alerts, key=lambda x: x.timestamp):
        if a.event_id == "4625" and a.source_ip:
            groups[a.agent_id, a.source_ip].append(a)
    found = []
    for (agent, ip), group in groups.items():
        left, end = 0, -1
        for right, a in enumerate(group):
            while a.timestamp - group[left].timestamp > timedelta(minutes=5):
                left += 1
            if right - left + 1 < 5:
                continue
            if left > end:
                key = sha256(f"{agent}|{ip}|{group[left].id}".encode()).hexdigest()[:16]
                found.append(Incident(id=key, agent_id=agent, source_ip=ip,
                                      first_seen=group[left].timestamp, last_seen=a.timestamp,
                                      alert_ids=[r.id for r in group[left:right + 1]]))
            else:
                found[-1].alert_ids.append(a.id)
                found[-1].last_seen = a.timestamp
            end = right
    return sorted(found, key=lambda item: item.last_seen, reverse=True)
