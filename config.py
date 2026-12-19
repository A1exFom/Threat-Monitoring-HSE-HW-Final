"""Настройки мониторинга и локальный ключ VirusTotal."""

import json
import logging
import os
from pathlib import Path

from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parent
EXAMPLE = ROOT / "config.example.json"


def read_secret(name: str) -> str:
    """Прочитать ключ из окружения или локального файла .env."""
    try:
        key = os.getenv(name) or dotenv_values(
            ROOT / ".env", encoding="utf-8-sig", interpolate=False
        ).get(name)
    except (OSError, UnicodeError):
        logging.warning("Не удалось прочитать .env")
        return ""
    key = (key or "").strip()
    if not key.isascii() or not key.isprintable():
        logging.warning("Некорректные символы в локальных настройках.")
        return ""
    return key


def read_key() -> str:
    """Прочитать ключ VirusTotal."""
    return read_secret("VIRUSTOTAL_API_KEY")


def validate(settings: dict) -> None:
    """Проверить пути, числовые параметры и границы шкалы."""
    telegram = settings["telegram"]
    for field in ("enabled", "send_summary", "send_chart"):
        if type(telegram[field]) is not bool:
            raise ValueError(field)
    levels = ("Низкий", "Средний", "Высокий", "Критический")
    if telegram["min_risk_level"] not in levels:
        raise ValueError("min_risk_level")
    for name in ("log_path", "output_dir", "log_file"):
        value = settings[name]
        if not isinstance(value, str) or not value.strip() or "\0" in value:
            raise ValueError(name)
    for name in ("top_limit", "min_alerts", "request_timeout",
                 "requests_per_minute", "max_retries"):
        value = settings[name]
        minimum = 0 if name == "max_retries" else 1
        if type(value) is not int or value < minimum:
            raise ValueError(name)
    if settings["requests_per_minute"] > 4:
        raise ValueError("requests_per_minute")
    limits = settings["risk_thresholds"]
    bounds = [limits[k] for k in ("medium", "high", "critical")]
    if not all(type(n) is int for n in bounds):
        raise ValueError("risk_thresholds")
    if not 0 < bounds[0] < bounds[1] < bounds[2] <= 100:
        raise ValueError("risk_thresholds")
    for key in ("frequency", "reputation"):
        table = settings[key]
        if not isinstance(table, list) or not table:
            raise ValueError(key)
        previous = 0
        for threshold, points in table:
            if type(threshold) is not int or threshold <= previous:
                raise ValueError(key)
            if type(points) is not int or not 0 <= points <= 100:
                raise ValueError(key)
            previous = threshold
    weights = settings["categories"]
    if not isinstance(weights, dict) or not weights:
        raise ValueError("categories")
    if any(type(n) is not int or n < 0 for n in weights.values()):
        raise ValueError("categories")
    maximum = sum(max(p for _, p in settings[k])
                  for k in ("frequency", "reputation"))
    if maximum + max(weights.values()) > 100:
        raise ValueError("Сумма весов превышает 100")


def load_config(path: Path) -> dict:
    """Дополнить локальные настройки значениями из примера."""
    defaults = json.loads(EXAMPLE.read_text(encoding="utf-8-sig"))
    validate(defaults)
    if path == ROOT / "config.json" and not path.exists():
        return defaults
    try:
        custom = json.loads(path.read_text(encoding="utf-8-sig"))
        settings = {**defaults, **custom}
        if "telegram" in custom:
            settings["telegram"] = {
                **defaults["telegram"], **custom["telegram"]
            }
        validate(settings)
        return settings
    except (OSError, ValueError, TypeError, KeyError):
        logging.warning("Ошибка чтения %s. Используется пример.", path)
        return defaults
