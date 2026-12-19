"""Сопоставление предупреждений Suricata с репутацией IP в VirusTotal."""

import argparse
import logging
import time
from collections import deque
from pathlib import Path
from typing import Optional

import requests

from config import ROOT, load_config, read_key, validate
from notifications import create_bot, send_notifications
from reporting import save_report
from risk import assess_risk, respond
from suricata import summarize_alerts


class VirusTotalSession(requests.Session):
    """Сессия с лимитом в четыре запроса за скользящую минуту."""

    def __init__(self, settings: dict):
        """Создать очередь времен последних запросов."""
        super().__init__()
        self.sent = deque(maxlen=settings["requests_per_minute"])
        self.disabled = False
        self.timeout = settings["request_timeout"]
        self.retries = settings["max_retries"]

    def get(self, url, **kwargs):
        """Соблюдать лимит API, включая повторные попытки."""
        if len(self.sent) == self.sent.maxlen:
            delay = 61 - (time.monotonic() - self.sent[0])
            if delay >= 1:
                logging.info("Пауза перед запросом: %.0f с.", delay)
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
    value = attributes["last_analysis_stats"]["malicious"]
    if type(value) is not int or value < 0:
        raise ValueError("Некорректное число отметок")
    return value


def check_ip(session: VirusTotalSession, address: str) -> Optional[int]:
    """Повторить запрос при сетевом сбое и вернуть None при неудаче."""
    for attempt in range(session.retries + 1):
        try:
            return request_stats(session, address)
        except (requests.ConnectionError, requests.Timeout) as error:
            logging.warning("Сбой %s для %s", type(error).__name__,
                            address)
            if attempt < session.retries:
                logging.info("Повтор запроса.")
        except requests.HTTPError as error:
            status = error.response.status_code
            logging.error("VirusTotal: HTTP %s для %s", status, address)
            if status in (401, 403, 429):
                session.disabled = True
                reason = "Лимит запросов" if status == 429 else "Нет доступа"
                logging.warning("%s. Далее анализ только по логам.", reason)
            break
        except (requests.RequestException, ValueError, KeyError, TypeError):
            logging.error("Нет данных VirusTotal для %s", address)
            break
    return None


def analyze(counts, categories, session, settings: dict) -> list:
    """Сопоставить источники по IP и вывести причины каждого предупреждения."""
    results = []
    for rank, (address, count) in enumerate(counts.items(), start=1):
        selected = rank <= settings["top_limit"]
        malicious = None
        if session and selected and not session.disabled:
            logging.info("VirusTotal: %s. %s", rank, address)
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
                        help="Пропустить VirusTotal и автоматическую отправку")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--telegram", action="store_true",
                       help="Отправить уведомления")
    group.add_argument("--no-telegram", action="store_true",
                       help="Отключить Telegram")
    group.add_argument("--test-telegram", action="store_true",
                       help="Отправить тест без анализа")
    args = parser.parse_args(argv)
    for name in ("top_limit", "min_alerts"):
        value = getattr(args, name)
        if value is not None and value < 1:
            parser.error("Число адресов и порог должны быть положительными")
    return args


def configure_logging(path: Path) -> None:
    """Выводить события в консоль и подробности в файл."""
    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    handlers = [console]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(path, encoding="utf-8"))
    except OSError:
        logging.warning("Файл журнала недоступен. Используется консоль.")
    logging.basicConfig(
        level=logging.DEBUG, handlers=handlers, force=True,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )
    for name in ("matplotlib", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)


def report_directory(settings, override, checked, total) -> Path:
    """Сохранить полный отчет при автономной или неполной проверке."""
    base = ROOT / settings["output_dir"]
    if override is not None:
        target = ROOT / override
        if target.resolve() != base.resolve():
            return target
    if checked < total:
        return base / ("offline" if checked == 0 else "partial")
    return base


def main() -> int:
    """Запустить анализ учебного журнала и показать полноту проверки."""
    args = parse_args()
    try:
        settings = load_config(args.config)
    except (OSError, ValueError, TypeError, KeyError):
        logging.error("Проверьте config.example.json.")
        return 1
    configure_logging(ROOT / settings["log_file"])
    if args.config == ROOT / "config.json" and not args.config.exists():
        logging.info("Используются настройки по умолчанию")
    if args.test_telegram:
        bot = create_bot(settings["request_timeout"])
        text = "✅ Threat Monitoring · Проверка связи. Бот подключен."
        if not bot:
            return 1
        with bot.session:
            return 0 if bot.send_message(text) else 1

    logging.info("Запуск анализа Suricata")
    for name in ("log_path", "top_limit", "min_alerts"):
        value = getattr(args, name)
        if value is not None:
            settings[name] = value
    try:
        validate(settings)
    except ValueError:
        logging.error("Проверьте параметры запуска.")
        return 1
    key = "" if args.no_api else read_key()
    if args.no_api:
        logging.info("Режим без запросов к API")
    elif not key:
        logging.info("Ключ VirusTotal не задан. Анализ только по логам.")
    try:
        counts, categories = summarize_alerts(ROOT / settings["log_path"])
    except OSError:
        logging.error("Не удалось прочитать %s", settings["log_path"])
        return 1
    if counts.empty:
        logging.warning("Нет входящих предупреждений. Отчет не изменен.")
        return 1
    logging.info("Входящих событий: %s, IP: %s", counts.sum(), len(counts))

    with VirusTotalSession(settings) as session:
        session.headers["x-apikey"] = key
        api = session if key else None
        results = analyze(counts, categories, api, settings)
    checked = sum(row["malicious"] is not None for row in results)
    total = min(settings["top_limit"], len(results))
    logging.info("Проверено через VirusTotal: %s из %s IP.", checked, total)
    directory = report_directory(settings, args.output_dir, checked, total)
    try:
        save_report(results, directory, args.format)
    except OSError:
        logging.error("Невозможно записать результаты в %s", directory)
        return 1
    logging.info("Отчет и графики сохранены в %s", directory)
    options = settings["telegram"]
    enabled = options["enabled"] and not args.no_api and not args.no_telegram
    if args.telegram or enabled:
        bot = create_bot(settings["request_timeout"])
        if bot:
            with bot.session:
                sent = send_notifications(
                    bot, results, options, directory,
                    counts.attrs["records"],
                )
            if not sent:
                logging.warning("Не все уведомления подтверждены")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
