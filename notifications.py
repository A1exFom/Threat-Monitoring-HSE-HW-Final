"""Уведомления о результатах анализа через Telegram Bot API."""

import logging
import re
from typing import Optional

import requests

from config import read_secret
from risk import ACTIONS

LEVELS = tuple(ACTIONS)
ICONS = dict(zip(LEVELS, ("🟢", "🟡", "🟠", "🔴")))


class TelegramBot:
    """Отправлять уведомления в один настроенный чат."""

    def __init__(self, token: str, chat_id: str, timeout: int):
        """Сохранить параметры подключения без записи секретов в журнал."""
        self.token = token
        self.chat_id = chat_id
        self.timeout = timeout

    def send(self, method: str, data: dict, files=None) -> bool:
        """Проверить подтверждение Telegram для выбранного чата."""
        url = f"https://api.telegram.org/bot{self.token}/{method}"
        try:
            for attempt in range(4):
                try:
                    response = requests.post(
                        url, data={"chat_id": self.chat_id, **data},
                        files=files, timeout=self.timeout,
                        allow_redirects=False,
                    )
                    break
                except requests.exceptions.SSLError as error:
                    if attempt == 3 or "handshake" not in str(error).lower():
                        raise
            if response.status_code != 200:
                logging.warning("Telegram: HTTP %s", response.status_code)
                return False
            body = response.json()
            message = body["result"]
            if (body["ok"] is True and message["message_id"]
                    and str(message["chat"]["id"]) == self.chat_id):
                logging.info("Telegram подтвердил %s", method)
                return True
        except (requests.RequestException, ValueError, TypeError, KeyError):
            logging.warning("Ошибка соединения или ответа Telegram")
            return False
        logging.warning("Нет подтверждения Telegram")
        return False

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
        if level == "Критический":
            block += "\nДействие: имитация блокировки IP"
        if len(text) + len(block) > 2000:
            packets.append(text)
            text = header
        text += block
    if text != header:
        packets.append(text)
    return packets


def send_notifications(bot, results, options):
    """Отправить объединенные предупреждения о выбранных угрозах."""
    for text in format_alerts(results, options["min_risk_level"]):
        if not bot.send_message(text):
            return False
    return True
