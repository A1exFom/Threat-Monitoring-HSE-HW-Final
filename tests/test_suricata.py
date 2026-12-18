"""Проверки чтения журнала и фильтрации событий."""

import json

from suricata import summarize_alerts


def test_filter_and_count(tmp_path):
    """Пропустить исходящий трафик, внутренние адреса и записи flow."""
    event = dict(event_type="alert", src_ip="1.1.1.1", dest_ip="10.0.0.1")
    rows = [event, event, dict(event, src_ip="10.0.0.2"),
            dict(event, dest_ip="8.8.8.8"), dict(event, event_type="flow")]
    path = tmp_path / "eve.json"
    path.write_text("\n".join(map(json.dumps, rows)), encoding="utf8")
    counts, _ = summarize_alerts(path)
    assert counts.to_dict() == {"1.1.1.1": 2}


def test_bad_lines(tmp_path, caplog):
    """Обработать правильную запись после поврежденных строк."""
    path = tmp_path / "eve.json"
    event = dict(event_type="alert", src_ip="1.1.1.1", dest_ip="10.0.0.1",
                 alert={"category": "Example"})
    path.write_bytes(b"bad json\n\xff\n" + json.dumps(event).encode())
    counts, categories = summarize_alerts(path)
    assert counts.sum() == 1
    assert categories["1.1.1.1"] == {"Example"}
    assert len(caplog.records) == 2
