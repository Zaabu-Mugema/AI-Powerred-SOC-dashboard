"""Export only the bundled replay for the read-only portfolio build."""
from pathlib import Path
import json
from collections import Counter
from fastapi.encoders import jsonable_encoder
from app.analyst import windows_replay
from app.models import incidents, normalize

if __name__ == "__main__":
    replay = windows_replay()
    rows = replay["alerts"]
    assert len(rows) == 9 and all(r.agent_id == "LAB" for r in rows)
    stats = dict(source="Synthetic replay", alerts=len(rows), failed_logons=len(rows), incidents=len(incidents(rows)),
                 by_rule=Counter(r.rule_id for r in rows), by_severity=Counter(r.severity for r in rows))
    payload = {"statistics":stats, "ai/windows-replay":replay, "incidents":incidents(rows),
               "cases":[], "database/alerts":[], "database":None,
               "agents":[dict(id="LAB", name=rows[0].agent_name, status="simulated", os="Windows")]}
    controls = json.loads(Path(__file__).with_name("app").joinpath("controls.json").read_text())
    payload["controls"] = [normalize(r) for r in controls if "rule" in r]
    payload["archive"] = controls[0]["data"]["win"]["system"]["eventID"]
    path = Path(__file__).resolve().parents[1]/"frontend"/"demo.json"
    path.write_text(json.dumps(jsonable_encoder(payload)), encoding="utf-8")
