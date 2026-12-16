"""Сопоставление предупреждений Suricata с репутацией IP в VirusTotal."""

import json
from pathlib import Path
from typing import Optional

import requests

from reporting import save_report
from suricata import count_alerts

ROOT = Path(__file__).resolve().parent
MIN_ALERTS = 2


def read_key() -> str:
    """Вернуть ключ или пустую строку для работы без API."""
    try:
        config = (ROOT / "config.json").read_text(encoding="utf-8-sig")
        key = json.loads(config)["virustotal_api_key"]
        return key.strip() if isinstance(key, str) else ""
    except (OSError, ValueError, TypeError, KeyError):
        return ""


def check_ip(address: str, key: str) -> Optional[int]:
    """Получить число отметок malicious или None при недоступности данных."""
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{address}",
            headers={"x-apikey": key},
            timeout=10,
            allow_redirects=False,
        )
        response.raise_for_status()
        attributes = response.json()["data"]["attributes"]
        return int(attributes["last_analysis_stats"]["malicious"])
    except requests.HTTPError as error:
        print(f"VirusTotal: HTTP {error.response.status_code} для {address}.")
    except (requests.RequestException, ValueError, KeyError, TypeError):
        print(f"Не удалось получить данные VirusTotal для {address}.")
    return None


def analyze(counts, key: str) -> list:
    """Сопоставить источники по IP и вывести причины каждого предупреждения."""
    results = []
    for address, count in counts.items():
        malicious = check_ip(address, key) if key else None
        reasons = []
        if count >= MIN_ALERTS:
            reasons.append(f"повторные события Suricata ({count})")
        if malicious is not None and malicious > 0:
            reasons.append(f"отметки malicious в VirusTotal ({malicious})")
        if reasons:
            print(f"[ВНИМАНИЕ] {address} — " + ", ".join(reasons))

        results.append({
            "ip": address,
            "alerts": int(count),
            "malicious": malicious,
            "reasons": reasons,
        })
    return results


def main() -> None:
    """Запустить анализ учебного журнала и показать полноту проверки."""
    key = read_key()
    if not key:
        print("Нет ключа VirusTotal в config.json. Анализ только по логам.")
    try:
        counts = count_alerts(ROOT / "data" / "eve.json")
    except OSError:
        print("Не удалось прочитать data/eve.json.")
        return

    results = analyze(counts, key)
    checked = sum(row["malicious"] is not None for row in results)
    print(f"Проверено через VirusTotal: {checked} из {len(results)} IP.")
    save_report(results, ROOT / "output")


if __name__ == "__main__":
    main()
