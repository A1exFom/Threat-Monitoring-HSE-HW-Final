"""Учебная шкала риска для внешних адресов из журнала Suricata."""

from typing import Iterable, Optional

CATEGORY_POINTS = {
    "attempted administrator privilege gain": 35,
    "a network trojan was detected": 35,
    "attempted information leak": 25,
    "detection of a network scan": 20,
    "potentially bad traffic": 15,
    "access to a potentially vulnerable web application": 15,
    "potential corporate privacy violation": 5,
    "generic protocol command decode": 5,
}
ACTIONS = {
    "Низкий": "Запись в отчёт",
    "Средний": "Предупреждение в консоли",
    "Высокий": "Срочное предупреждение и имитация уведомления администратора",
    "Критический": "Имитация блокировки IP и уведомления администратора",
}


def frequency_score(count: int) -> int:
    """Начислить баллы за число входящих событий одного адреса."""
    for threshold, points in ((1000, 40), (100, 30), (10, 20), (2, 10)):
        if count >= threshold:
            return points
    return 5 if count else 0


def reputation_score(malicious: Optional[int]) -> Optional[int]:
    """Отличить отсутствие ответа от нулевого числа отметок."""
    if malicious is None:
        return None
    if malicious >= 5:
        return 25
    if malicious >= 2:
        return 20
    return 15 if malicious else 0


def risk_level(score: int) -> str:
    """Определить уровень риска по сумме баллов."""
    if score >= 75:
        return "Критический"
    if score >= 50:
        return "Высокий"
    if score >= 25:
        return "Средний"
    return "Низкий"


def assess_risk(count: int, categories: Iterable[str],
                malicious: Optional[int]) -> dict:
    """Учесть самую опасную категорию и все доступные факторы риска."""
    points, category = max(
        ((CATEGORY_POINTS.get(name.casefold(), 0), name)
         for name in categories),
        default=(0, "Нет категории"),
    )
    frequency = frequency_score(count)
    reputation = reputation_score(malicious)
    score = frequency + points + (reputation or 0)
    level = risk_level(score)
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
    if level == "Низкий":
        return
    note = ", предварительно" if risk["preliminary"] else ""
    print(f"[{level.upper()}] {address} — {risk['risk_score']}/100{note}")
    print(f"  {risk['category']} · {risk['action']}")
