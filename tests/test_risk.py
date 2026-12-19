"""Проверки учебной шкалы риска."""

import logging

import pytest

from risk import assess_risk, respond, risk_level, score_by_threshold


@pytest.mark.parametrize("score, expected", [
    (0, "Низкий"), (24, "Низкий"), (25, "Средний"), (49, "Средний"),
    (50, "Высокий"), (74, "Высокий"), (75, "Критический"),
    (100, "Критический"),
])
def test_levels(settings, score, expected):
    """Проверить границы четырех уровней."""
    assert risk_level(score, settings["risk_thresholds"]) == expected


@pytest.mark.parametrize("key, value, points", [
    ("frequency", 1, 5), ("frequency", 2, 10), ("frequency", 10, 20),
    ("frequency", 100, 30), ("frequency", 1000, 40),
    ("reputation", 0, 0), ("reputation", 1, 15),
    ("reputation", 2, 20), ("reputation", 5, 25),
])
def test_points(settings, key, value, points):
    """Проверить начисление баллов по обоим наборам порогов."""
    assert score_by_threshold(value, settings[key]) == points


def test_maximum(settings):
    """Использовать только максимальный вес категории."""
    names = ["A Network Trojan was detected", "Detection of a Network Scan"]
    result = assess_risk(2000, names, 7, settings)
    assert result["category"] == names[0]
    assert result["risk_score"] == 100


def test_missing_reputation(settings):
    """Отличить неизвестную репутацию от отсутствия отметок."""
    unknown = assess_risk(2, [], None, settings)
    checked = assess_risk(2, [], 0, settings)
    assert unknown["preliminary"] and unknown["reputation_score"] is None
    assert not checked["preliminary"] and checked["reputation_score"] == 0


@pytest.mark.parametrize("level", ["Средний", "Высокий", "Критический"])
def test_alert_is_warning(level, caplog):
    """Отличать предупреждение об угрозе от ошибки приложения."""
    risk = dict(risk_level=level, risk_score=75, preliminary=False,
                category="Example", action="Проверка")
    respond("192.0.2.1", risk)
    assert caplog.records[-1].levelno == logging.WARNING
    assert level.upper() in caplog.text
