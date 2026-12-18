"""Сопоставление предупреждений Suricata с репутацией IP в VirusTotal."""

import json
import time
from collections import deque
from pathlib import Path
from typing import Optional

import requests

from reporting import save_report
from risk import assess_risk, respond
from suricata import summarize_alerts

ROOT = Path(__file__).resolve().parent
MIN_ALERTS = 2
TOP_LIMIT = 10


class VirusTotalSession(requests.Session):
    """Сессия с лимитом в четыре запроса за скользящую минуту."""

    def __init__(self):
        """Создать очередь времён последних запросов."""
        super().__init__()
        self.sent = deque(maxlen=4)

    def get(self, url, **kwargs):
        """Соблюдать лимит API, включая повторные попытки."""
        if len(self.sent) == self.sent.maxlen:
            delay = 61 - (time.monotonic() - self.sent[0])
            if delay >= 1:
                print(f"Пауза перед запросом: {delay:.0f} с.", flush=True)
            if delay > 0:
                time.sleep(delay)
        self.sent.append(time.monotonic())
        return super().get(url, **kwargs)


def read_key() -> str:
    """Вернуть ключ или пустую строку для работы без API."""
    try:
        config = (ROOT / "config.json").read_text(encoding="utf-8-sig")
        key = json.loads(config)["virustotal_api_key"]
        return key.strip() if isinstance(key, str) else ""
    except (OSError, ValueError, TypeError, KeyError):
        return ""


def request_stats(session: requests.Session, address: str) -> int:
    """Запросить число отметок malicious для одного IP в VirusTotal."""
    response = session.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{address}",
        timeout=10,
        allow_redirects=False,
    )
    response.raise_for_status()
    attributes = response.json()["data"]["attributes"]
    return int(attributes["last_analysis_stats"]["malicious"])


def check_ip(session: requests.Session, address: str) -> Optional[int]:
    """Повторить запрос при сетевом сбое и вернуть None при неудаче."""
    for attempt in range(4):
        try:
            return request_stats(session, address)
        except (requests.ConnectionError, requests.Timeout) as error:
            print(f"VirusTotal: {type(error).__name__} для {address}.")
            if attempt < 3:
                print("Повтор запроса.")
        except requests.HTTPError as error:
            status = error.response.status_code
            print(f"VirusTotal: HTTP {status} для {address}.")
            break
        except (requests.RequestException, ValueError, KeyError, TypeError):
            print(f"Не удалось получить данные VirusTotal для {address}.")
            break
    return None


def analyze(counts, categories, session: Optional[requests.Session]) -> list:
    """Сопоставить источники по IP и вывести причины каждого предупреждения."""
    results = []
    for rank, (address, count) in enumerate(counts.items(), start=1):
        selected = rank <= TOP_LIMIT
        malicious = None
        if session and selected:
            print(f"VirusTotal: {rank}. {address}", flush=True)
            malicious = check_ip(session, address)
        reasons = []
        if count >= MIN_ALERTS:
            reasons.append(f"повторные события Suricata ({count})")
        if malicious is not None and malicious > 0:
            reasons.append(f"отметки malicious в VirusTotal ({malicious})")
        risk = assess_risk(count, categories[address], malicious)
        respond(address, risk)

        results.append({
            "ip": address,
            "in_top_10": selected,
            "alerts": int(count),
            "malicious": malicious,
            "reasons": reasons,
            **risk,
        })
    return results


def main() -> None:
    """Запустить анализ учебного журнала и показать полноту проверки."""
    key = read_key()
    if not key:
        print("Нет ключа VirusTotal в config.json. Анализ только по логам.")
    try:
        counts, categories = summarize_alerts(ROOT / "data" / "eve.json")
    except OSError:
        print("Не удалось прочитать data/eve.json.")
        return

    with VirusTotalSession() as session:
        session.headers["x-apikey"] = key
        results = analyze(counts, categories, session if key else None)
    checked = sum(row["malicious"] is not None for row in results)
    total = min(TOP_LIMIT, len(results))
    print(f"Проверено через VirusTotal: {checked} из {total} IP.")
    save_report(results, ROOT / "output")


if __name__ == "__main__":
    main()
