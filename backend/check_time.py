"""Read indexer date math without fetching any event data."""
from datetime import datetime, timezone
from app.indexer import connect, search


def check():
    with connect() as client:
        before = datetime.now(timezone.utc)
        result = search(client, {"size": 0, "aggs": {"clock": {"date_range": {
            "field": "timestamp", "ranges": [{"to": "now"}]}}}})
        after = datetime.now(timezone.utc)
    server = datetime.fromtimestamp(result["aggregations"]["clock"]["buckets"][0]["to"]/1000, timezone.utc)
    midpoint = before + (after - before)/2
    delta = (server - midpoint).total_seconds()
    print("Windows UTC", midpoint.isoformat())
    print("Indexer UTC", server.isoformat())
    print(f"Indexer offset {delta:+.1f} seconds, request duration {(after-before).total_seconds():.2f} seconds")
    return abs(delta) <= 5 and (after-before).total_seconds() <= 5


if __name__ == "__main__":
    raise SystemExit(0 if check() else 1)
