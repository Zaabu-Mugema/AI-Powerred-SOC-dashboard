import json
from pathlib import Path
from app.models import incidents, normalize
from app.analyst import windows_replay


def test_archive_and_control_alerts():
    records = json.loads((Path(__file__).parents[1]/"app"/"controls.json").read_text())
    success, account, file_change = records
    assert success["data"]["win"]["system"]["eventID"] == "4624"
    assert "rule" not in success
    user, fim = normalize(account), normalize(file_change)
    assert (user.event_id, user.rule_id, user.level) == ("4720", "60109", 8)
    assert (fim.rule_id, fim.level, file_change["syscheck"]["event"]) == ("550", 7, "modified")
    assert not incidents([user, fim])


def test_matching_source_required():
    rows = windows_replay()["alerts"]
    assert not incidents([r.model_copy(update={"source_ip": None}) for r in rows])
    assert not incidents([r.model_copy(update={"source_ip": f"192.0.2.{i}"}) for i,r in enumerate(rows,1)])
    assert len(incidents(rows)[0].alert_ids) == 9
