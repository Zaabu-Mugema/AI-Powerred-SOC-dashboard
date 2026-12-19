"""TLS-verified reads from the local Wazuh indexer. Never expose raw documents."""
import os
import ssl
from pathlib import Path

import httpx

from .models import Agent, normalize, incidents

ALERTS = "wazuh-alerts-*"
WINDOW = {"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}}
FIELDS = ["timestamp", "agent.id", "agent.name", "rule.id", "rule.level",
          "rule.description", "rule.mitre.id", "data.srcip", "data.win.eventdata.ipAddress",
          "data.win.system.eventID", "data.win.system.eventRecordID"]
BANDS = {"low": (0, 3), "medium": (4, 7), "high": (8, 11), "critical": (12, 16)}


def connect():
    import win32crypt
    folder = Path(os.environ["LOCALAPPDATA"]) / "SocLabBackend"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(folder / "indexer.pem"))
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    blob = (folder / "reader.dpapi").read_bytes()
    try:
        password = win32crypt.CryptUnprotectData(blob, None, None, None, 1)[1].decode()
    except Exception as exc:
        raise RuntimeError("Windows credential unavailable") from exc
    return httpx.Client(base_url="https://127.0.0.1:19200", verify=context,
                        auth=("soc_lab_view_04", password), trust_env=False, timeout=12)


def search(client, body, index=ALERTS):
    response = client.post(f"/{index}/_search", json=body)
    response.raise_for_status()
    result = response.json()
    if result.get("timed_out") or result.get("_shards", {}).get("failed"):
        raise ValueError("Incomplete search")
    return result


def find(client, *, agent_id=None, event_id=None, rule_id=None, severity=None,
         key=None, limit=50, offset=0, q="", day=None, technique=None, group=None):
    filters = [WINDOW]
    if day:
        filters.append({"range":{"timestamp":{"gte":day+"T00:00:00Z","lt":day+"T00:00:00Z||+1d"}}})
    if q:
        literal = q.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
        filters.append({"bool":{"minimum_should_match":1, "should":[
            {"wildcard": {field: {"value":"*"+literal+"*", "case_insensitive":True}}}
            for field in ("rule.description","agent.name")
        ] + [{"term":{field:q}} for field in ("rule.id","data.win.system.eventID","data.win.system.eventRecordID","data.srcip","data.win.eventdata.ipAddress")] + [{"ids":{"values":[q]}}]}})
    if technique:
        filters.append({"term":{"rule.mitre.id":technique}})
    if group:
        filters.append({"term":{"rule.groups":group}})
    for name, value in [("agent.id", agent_id), ("data.win.system.eventID", event_id),
                        ("rule.id", rule_id)]:
        if value is not None:
            filters.append({"term": {name: value}})
    if key is not None:
        filters.append({"ids": {"values": [key]}})
    if severity:
        lo, hi = BANDS[severity]
        filters.append({"range": {"rule.level": {"gte": lo, "lte": hi}}})
    hits = search(client, {"size": limit, "from": offset, "track_total_hits": True,
                           "sort": [{"timestamp": "desc"}], "_source": FIELDS,
                           "query": {"bool": {"filter": filters}}})["hits"]
    return [normalize(hit) for hit in hits["hits"]], hits["total"]["value"]


def endpoints(client):
    result = search(client, {"size": 0, "query": WINDOW,
        "aggs": {"agents": {"terms": {"field": "id", "size": 500},
            "aggs": {"latest": {"top_hits": {"size": 1, "sort": [{"timestamp": "desc"}],
                "_source": ["id", "name", "status", "lastKeepAlive", "os.name", "timestamp"]}}}}}
    }, "wazuh-monitoring-*")["aggregations"]["agents"]
    rows = []
    for bucket in result["buckets"]:
        doc = bucket["latest"]["hits"]["hits"][0]["_source"]
        rows.append(Agent(id=str(doc["id"]), name=doc["name"], status=doc.get("status","unknown"),
                          os=(doc.get("os") or {}).get("name"), last_seen=doc.get("lastKeepAlive"),
                          observed_at=doc["timestamp"]))
    return rows, bool(result.get("sum_other_doc_count"))


def analytics(client):
    aggs = search(client, {"size":0, "query":WINDOW, "aggs":{
        "trend":{"date_histogram":{"field":"timestamp","fixed_interval":"15m",
            "min_doc_count":0,"extended_bounds":{"min":"now-24h","max":"now"}}},
        **{key:{"terms":{"field":field,"size":20}} for key,field in {
            "hosts":"agent.id","techniques":"rule.mitre.id","groups":"rule.groups",
            "tactics":"rule.mitre.tactic"}.items()}
    }})["aggregations"]
    return {key:[[b["key"],b["doc_count"]] for b in agg["buckets"]] for key,agg in aggs.items()}


def summary(client):
    result = search(client, {"size": 0, "track_total_hits": True, "query": WINDOW,
        "aggs": {
            "rules": {"terms": {"field": "rule.id", "size": 500}},
            "levels": {"filters": {"filters": {
                name: {"range": {"rule.level": {"gte": lo, "lte": hi}}}
                for name, (lo, hi) in BANDS.items()}}},
            "oldest": {"min": {"field": "timestamp"}},
            "newest": {"max": {"field": "timestamp"}}
        }})
    aggs = result["aggregations"]
    agents, partial = endpoints(client)
    failures, total = find(client, event_id="4625", limit=5000)
    return dict(source="indexer", window="24h", alerts=result["hits"]["total"]["value"],
                truncated=partial or total > len(failures) or bool(aggs["rules"]["sum_other_doc_count"]),
                agents=len(agents), failed_logons=total, incidents=len(incidents(failures)),
                by_severity={k: v["doc_count"] for k,v in aggs["levels"]["buckets"].items()},
                by_rule={str(b["key"]): b["doc_count"] for b in aggs["rules"]["buckets"]},
                oldest=aggs["oldest"].get("value_as_string"), newest=aggs["newest"].get("value_as_string"))
