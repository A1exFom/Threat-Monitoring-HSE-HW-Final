"""Проверки ошибок VirusTotal без подключения к сети."""

from unittest.mock import Mock

import pytest
import requests

from main import VirusTotalSession, analyze, check_ip


@pytest.mark.parametrize("status", [401, 403, 429])
def test_api_disabled(settings, status):
    """После отказа API продолжить расчет на основе журнала."""
    response = requests.Response()
    response.status_code = status
    session = VirusTotalSession(settings)
    session.get = Mock(return_value=response)
    counts = {"1.1.1.1": 4, "8.8.8.8": 2}
    results = analyze(counts, dict.fromkeys(counts, ()), session, settings)
    assert session.get.call_count == 1
    assert len(results) == 2
    assert all(row["preliminary"] for row in results)


@pytest.mark.parametrize("error", [requests.Timeout, requests.ConnectionError])
def test_retry_limit(settings, error):
    """Ограничить число повторов при сетевой ошибке."""
    session = VirusTotalSession(settings)
    session.get = Mock(side_effect=error)
    assert check_ip(session, "1.1.1.1") is None
    assert session.get.call_count == settings["max_retries"] + 1


def test_top_limit(settings):
    """Присоединить ответ сервиса только к выбранному IP."""
    settings["top_limit"] = 1
    session = VirusTotalSession(settings)
    response = Mock()
    stats = {"last_analysis_stats": {"malicious": 1}}
    response.json.return_value = {"data": {"attributes": stats}}
    session.get = Mock(return_value=response)
    counts = {"1.1.1.1": 4, "8.8.8.8": 2}
    rows = analyze(counts, dict.fromkeys(counts, ()), session, settings)
    assert session.get.call_count == 1
    assert rows[0]["risk_score"] == 25
    assert rows[1]["malicious"] is None
