"""Уведомления о результатах анализа через Telegram Bot API."""

import logging
import re
import time
import traceback
from pathlib import Path
from typing import Optional

import requests

from config import read_secret
from risk import ACTIONS

LEVELS = tuple(ACTIONS)
ICONS = dict(zip(LEVELS, ("🟢", "🟡", "🟠", "🔴")))


def failed_handshake(error: Exception) -> bool:
    """Определить сбой до отправки HTTP без вывода URL с токеном."""
    while error is not None:
        frames = traceback.extract_tb(error.__traceback__)
        if any(frame.name == "do_handshake" for frame in frames):
            return True
        error = error.__context__
    return False


class TelegramBot:
    """Отправлять уведомления в один настроенный чат."""

    def __init__(self, token: str, chat_id: str, timeout: int):
        """Сохранить параметры подключения без записи секретов в журнал."""
        self.token = token
        self.chat_id = chat_id
        self.timeout = timeout
        self.session = requests.Session()

    def send(self, method: str, data: dict, files=None) -> bool:
        """Проверить подтверждение Telegram для выбранного чата."""
        url = f"https://api.telegram.org/bot{self.token}/{method}"
        try:
            for attempt in range(5):
                try:
                    response = self.session.post(
                        url, data={"chat_id": self.chat_id, **data},
                        files=files, timeout=self.timeout,
                        allow_redirects=False,
                    )
                    break
                except (requests.ConnectTimeout,
                        requests.exceptions.SSLError) as error:
                    handshake = failed_handshake(error)
                    if attempt == 4 or not (
                        handshake or isinstance(error, requests.ConnectTimeout)
                    ):
                        raise
                    time.sleep(1)
            if response.status_code != 200:
                errors = {
                    400: "проверьте Chat ID и параметры сообщения",
                    401: "проверьте токен",
                    403: "боту запрещено писать в чат",
                    429: "превышен лимит запросов",
                }
                logging.warning(
                    "Telegram: HTTP %s, %s", response.status_code,
                    errors.get(response.status_code, "запрос отклонен"),
                )
                return False
            body = response.json()
            message = body["result"]
            if (body["ok"] is True and message["message_id"]
                    and str(message["chat"]["id"]) == self.chat_id):
                logging.info("Telegram подтвердил %s", method)
                return True
        except (requests.RequestException, ValueError, TypeError,
                KeyError) as error:
            logging.warning("Сбой Telegram: %s", type(error).__name__)
            return False
        logging.warning("Нет подтверждения Telegram")
        return False

    def send_photo(self, path: Path, caption: str) -> bool:
        """Отправить график с подписью из локального PNG."""
        try:
            photo = ("risk_levels.png", path.read_bytes(), "image/png")
        except OSError:
            logging.warning("Не удалось прочитать график")
            return False
        return self.send("sendPhoto", {"caption": caption}, {"photo": photo})

    def send_message(self, text: str) -> bool:
        """Отправить текст без разметки и предпросмотра ссылок."""
        return self.send("sendMessage", {
            "text": text,
            "disable_web_page_preview": "true",
        })


def create_bot(timeout: int) -> Optional[TelegramBot]:
    """Проверить наличие токена и числового идентификатора чата."""
    token = read_secret("TELEGRAM_BOT_TOKEN")
    chat_id = read_secret("TELEGRAM_CHAT_ID")
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
        logging.warning("Проверьте TELEGRAM_BOT_TOKEN в .env")
        return None
    if not re.fullmatch(r"-?[1-9][0-9]*", chat_id):
        logging.warning("Проверьте TELEGRAM_CHAT_ID в .env")
        return None
    return TelegramBot(token, chat_id, timeout)


def format_alerts(results: list, minimum: str) -> list:
    """Сгруппировать адреса выше порога, начиная с наибольшего риска."""
    header = "🚨 Threat Monitoring · Учебный анализ Suricata"
    packets = []
    text = header
    for row in sorted(results, key=lambda r: r["risk_score"], reverse=True):
        level = row["risk_level"]
        if LEVELS.index(level) < LEVELS.index(minimum):
            continue
        vt = row["malicious"]
        reputation = "нет данных" if vt is None else str(vt)
        block = (
            f"\n\n{ICONS[level]} {level} риск · {row['risk_score']}/100\n"
            f"IP: {row['ip']} · Событий: {row['alerts']}\n"
            f"VirusTotal (malicious): {reputation}\n"
            f"Категория: {row['category'][:250]}"
        )
        if level in ("Высокий", "Критический"):
            block += f"\n{ACTIONS[level]}"
        if len(text) + len(block) > 2000:
            packets.append(text)
            text = header
        text += block
    if text != header:
        packets.append(text)
    return packets


def format_summary(results: list, records: int) -> str:
    """Составить сводку из тех же данных, что и локальный отчет."""
    total = sum(row["alerts"] for row in results)
    checked = sum(row["malicious"] is not None for row in results)
    selected = sum(row["selected_for_api"] for row in results)
    lines = [
        "📊 Threat Monitoring · Анализ завершен",
        f"Записей в журнале: {records}",
        f"Входящих предупреждений: {total}",
        f"Внешних IP: {len(results)}",
        f"Проверено в VirusTotal: {checked}/{selected}",
        f"Предварительных оценок: {len(results) - checked}",
        "",
    ]
    for level in LEVELS:
        count = sum(row["risk_level"] == level for row in results)
        lines.append(f"{ICONS[level]} {level}: {count}")
    critical = sum(row["risk_level"] == "Критический" for row in results)
    lines.append(f"\nIP, рекомендованных к блокировке после проверки: {critical}")
    lines.append("Отчет сохранен локально.")
    return "\n".join(lines)


def send_notifications(bot, results, options, directory, records):
    """Отправить предупреждения и сводку после сохранения результатов."""
    packets = format_alerts(results, options["min_risk_level"])
    for index, text in enumerate(packets):
        if index:
            time.sleep(1)
        if not bot.send_message(text):
            return False
    if options["send_summary"]:
        if packets:
            time.sleep(1)
        summary = format_summary(results, records)
        if options["send_chart"]:
            path = directory / "risk_levels.png"
            if path.is_file():
                return bot.send_photo(path, summary)
            logging.warning("Нет графика. Отправляется текстовая сводка")
        return bot.send_message(summary)
    return True
