"""Учебная шкала риска для внешних адресов из журнала Suricata."""

import logging
from typing import Iterable, Optional

ACTIONS = {
    "Низкий": "Запись в отчет",
    "Средний": "Предупреждение в консоли",
    "Высокий": "Срочное предупреждение и имитация уведомления администратора",
    "Критический": "Имитация блокировки IP и уведомления администратора",
}


def score_by_threshold(value: int, table: list) -> int:
    """Выбрать баллы по последнему достигнутому порогу."""
    for threshold, points in reversed(table):
        if value >= threshold:
            return points
    return 0


def risk_level(score: int, limits: dict) -> str:
    """Определить уровень риска по сумме баллов."""
    if score >= limits["critical"]:
        return "Критический"
    if score >= limits["high"]:
        return "Высокий"
    if score >= limits["medium"]:
        return "Средний"
    return "Низкий"


def assess_risk(count: int, categories: Iterable[str],
                malicious: Optional[int], settings: dict) -> dict:
    """Учесть самую опасную категорию и все доступные факторы риска."""
    weights = settings["categories"]
    points, category = max(
        ((weights.get(name.casefold(), 0), name)
         for name in categories),
        default=(0, "Нет категории"),
    )
    frequency = score_by_threshold(count, settings["frequency"])
    reputation = None
    if malicious is not None:
        reputation = score_by_threshold(malicious, settings["reputation"])
    score = frequency + points + (reputation or 0)
    level = risk_level(score, settings["risk_thresholds"])
    return {
        "frequency_score": frequency,
        "category": category,
        "category_score": points,
        "reputation_score": reputation,
        "preliminary": malicious is None,
        "risk_score": score,
        "risk_level": level,
        "action": ACTIONS[level],
    }


def respond(address: str, risk: dict) -> None:
    """Показать реакцию в консоли без изменения сетевых настроек."""
    level = risk["risk_level"]
    severity = {
        "Низкий": logging.DEBUG,
        "Средний": logging.WARNING,
        "Высокий": logging.ERROR,
        "Критический": logging.CRITICAL,
    }
    note = ", предварительно" if risk["preliminary"] else ""
    logging.log(
        severity[level], "[%s] %s — %s/100%s · %s · %s",
        level.upper(), address, risk["risk_score"], note,
        risk["category"], risk["action"],
    )
