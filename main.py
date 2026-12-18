"""Сопоставление предупреждений Suricata с репутацией IP в VirusTotal."""

import argparse
import time
from collections import deque
from pathlib import Path
from typing import Optional

import requests

from config import ROOT, load_config, read_key, validate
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
            "selected_for_api": selected,
            "alerts": int(count),
            "malicious": malicious,
            "reasons": reasons,
            **risk,
        })
    return results


def parse_args(argv=None) -> argparse.Namespace:
    """Разобрать параметры запуска и проверить числовые ограничения."""
    parser = argparse.ArgumentParser(description="Анализ событий Suricata")
    parser.add_argument("--config", type=Path, default=ROOT / "config.json",
                        help="Файл настроек JSON")
    parser.add_argument("--log", dest="log_path", help="Журнал Suricata")
    parser.add_argument("--output", dest="output_dir", help="Папка отчета")
    parser.add_argument("--top", dest="top_limit", type=int,
                        help="Число адресов для проверки")
    parser.add_argument("--min-alerts", type=int, help="Порог повторов")
    parser.add_argument("--format", choices=("json", "csv"), default="json",
                        help="Формат отчета")
    parser.add_argument("--no-api", action="store_true",
                        help="Пропустить запросы к VirusTotal")
    args = parser.parse_args(argv)
    for name in ("top_limit", "min_alerts"):
        value = getattr(args, name)
        if value is not None and value < 1:
            parser.error("Число адресов и порог должны быть положительными")
    return args


def main() -> None:
    """Запустить анализ учебного журнала и показать полноту проверки."""
    args = parse_args()
    settings = load_config(args.config)
    for name in ("log_path", "output_dir", "top_limit", "min_alerts"):
        value = getattr(args, name)
        if value is not None:
            settings[name] = value
    validate(settings)
    key = "" if args.no_api else read_key()
    if not key and not args.no_api:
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
    save_report(results, ROOT / settings["output_dir"], args.format)


if __name__ == "__main__":
    main()
