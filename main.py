"""Сопоставление предупреждений Suricata с репутацией IP в VirusTotal."""

import time
from collections import deque
from typing import Optional

import requests

from config import ROOT, load_config, read_key
from reporting import save_report
from risk import assess_risk, respond
from suricata import summarize_alerts


class VirusTotalSession(requests.Session):
    """Сессия с лимитом в четыре запроса за скользящую минуту."""

    def __init__(self, settings: dict):
        """Создать очередь времен последних запросов."""
        super().__init__()
        self.sent = deque(maxlen=settings["requests_per_minute"])
        self.timeout = settings["request_timeout"]
        self.retries = settings["max_retries"]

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


def request_stats(session: VirusTotalSession, address: str) -> int:
    """Запросить число отметок malicious для одного IP в VirusTotal."""
    response = session.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{address}",
        timeout=session.timeout,
        allow_redirects=False,
    )
    response.raise_for_status()
    attributes = response.json()["data"]["attributes"]
    return int(attributes["last_analysis_stats"]["malicious"])


def check_ip(session: VirusTotalSession, address: str) -> Optional[int]:
    """Повторить запрос при сетевом сбое и вернуть None при неудаче."""
    for attempt in range(session.retries + 1):
        try:
            return request_stats(session, address)
        except (requests.ConnectionError, requests.Timeout) as error:
            print(f"VirusTotal: {type(error).__name__} для {address}.")
            if attempt < session.retries:
                print("Повтор запроса.")
        except requests.HTTPError as error:
            status = error.response.status_code
            print(f"VirusTotal: HTTP {status} для {address}.")
            break
        except (requests.RequestException, ValueError, KeyError, TypeError):
            print(f"Не удалось получить данные VirusTotal для {address}.")
            break
    return None


def analyze(counts, categories, session, settings: dict) -> list:
    """Сопоставить источники по IP и вывести причины каждого предупреждения."""
    results = []
    for rank, (address, count) in enumerate(counts.items(), start=1):
        selected = rank <= settings["top_limit"]
        malicious = None
        if session and selected:
            print(f"VirusTotal: {rank}. {address}", flush=True)
            malicious = check_ip(session, address)
        reasons = []
        if count >= settings["min_alerts"]:
            reasons.append(f"повторные события Suricata ({count})")
        if malicious is not None and malicious > 0:
            reasons.append(f"отметки malicious в VirusTotal ({malicious})")
        risk = assess_risk(
            count, categories[address], malicious, settings
        )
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
    settings = load_config(ROOT / "config.json")
    key = read_key()
    if not key:
        print("Нет ключа VirusTotal в .env. Анализ только по логам.")
    try:
        counts, categories = summarize_alerts(ROOT / settings["log_path"])
    except OSError:
        print("Не удалось прочитать журнал.")
        return

    with VirusTotalSession(settings) as session:
        session.headers["x-apikey"] = key
        api = session if key else None
        results = analyze(counts, categories, api, settings)
    checked = sum(row["malicious"] is not None for row in results)
    total = min(settings["top_limit"], len(results))
    print(f"Проверено через VirusTotal: {checked} из {total} IP.")
    save_report(results, ROOT / settings["output_dir"])


if __name__ == "__main__":
    main()
