"""Автономные проверки Telegram без обращения к боту."""

from unittest.mock import Mock, patch

import pytest
import requests

import main
import notifications as n


@pytest.fixture
def bot():
    """Подменить HTTP-запрос тестовым ответом Telegram."""
    client = n.TelegramBot("123:test", "456", 10)
    response = Mock(status_code=200)
    response.json.return_value = {
        "ok": True, "result": {"message_id": 1, "chat": {"id": 456}},
    }
    client.session.post = Mock(return_value=response)
    return client


@pytest.fixture
def rows():
    """Создать по одной записи каждого уровня."""
    return [
        dict(ip=f"192.0.2.{i}", risk_level=level, risk_score=i * 25,
             alerts=3, category="Example", malicious=None,
             selected_for_api=True)
        for i, level in enumerate(n.LEVELS)
    ]


def test_alerts(rows):
    """Проверить порог и порядок предупреждений."""
    text, = n.format_alerts(rows, "Высокий")
    assert text.index("Критический") < text.index("Высокий")
    assert "Средний" not in text and "Низкий" not in text
    assert "нет данных" in text
    assert not n.format_alerts(rows[:2], "Высокий")


def test_long_text(rows):
    """Разделить длинный текст без потери адресов."""
    packets = n.format_alerts(rows * 50, "Критический")
    assert len(packets) > 1
    assert all(len(text) <= 2000 for text in packets)
    assert sum(text.count("192.0.2.3") for text in packets) == 50


def test_photo(bot, rows, settings, tmp_path):
    """Проверить отправку двух сообщений и подписи PNG."""
    (tmp_path / "risk_levels.png").write_bytes(b"image")
    with patch("notifications.time.sleep"):
        assert n.send_notifications(
            bot, rows, settings["telegram"], tmp_path, 15
        )
    first, last = bot.session.post.call_args_list
    assert first.args[0].endswith("/sendMessage")
    assert last.args[0].endswith("/sendPhoto")
    assert last.kwargs["files"]["photo"][1] == b"image"
    assert "Записей в журнале: 15" in last.kwargs["data"]["caption"]


def test_summary_only(bot, rows, settings, tmp_path):
    """Отправить текст вместо графика при отключении изображений."""
    options = dict(settings["telegram"], send_chart=False)
    assert n.send_notifications(bot, rows[:1], options, tmp_path, 2)
    bot.session.post.assert_called_once()
    data = bot.session.post.call_args.kwargs["data"]
    assert "Анализ завершен" in data["text"]


@pytest.mark.parametrize("code", [400, 401, 403, 429, 500])
def test_errors(bot, code, caplog):
    """Не раскрывать токен и идентификатор чата при HTTP-ошибках."""
    bot.session.post.return_value.status_code = code
    assert not bot.send_message("test")
    assert bot.token not in caplog.text
    assert bot.chat_id not in caplog.text


def test_timeout(bot, caplog):
    """Не дублировать сообщение при потере ответа сервера."""
    bot.session.post.side_effect = requests.ReadTimeout(bot.token)
    assert not bot.send_message("test")
    bot.session.post.assert_called_once()
    assert bot.token not in caplog.text


def test_connect_retry(bot):
    """Повторить запрос после тайм-аута подключения."""
    post = bot.session.post
    post.side_effect = [requests.ConnectTimeout(), post.return_value]
    with patch("notifications.time.sleep"):
        assert bot.send_message("test")
    assert post.call_count == 2


def test_wrong_chat(bot):
    """Не подтверждать отправку при несовпадении получателя."""
    bot.chat_id = "1234"
    assert not bot.send_message("test")


@pytest.mark.parametrize("token, chat", [("", "123"), ("123:abc", "bad")])
def test_credentials(token, chat):
    """Отключить отправку при неполных настройках."""
    with patch("notifications.read_secret", side_effect=[token, chat]):
        assert n.create_bot(10) is None


def test_options():
    """Запретить противоречивые параметры запуска."""
    with pytest.raises(SystemExit):
        main.parse_args(["--telegram", "--no-telegram"])


def test_offline(tmp_path, settings, monkeypatch):
    """Не обращаться в Telegram при автономной проверке."""
    settings["telegram"]["enabled"] = True
    args = main.parse_args(["--no-api", "--output", str(tmp_path)])
    monkeypatch.setattr(main, "parse_args", lambda: args)
    monkeypatch.setattr(main, "load_config", lambda path: settings)
    monkeypatch.setattr(main, "configure_logging", lambda path: None)
    with patch("main.create_bot") as create:
        assert main.main() == 0
        create.assert_not_called()
    assert (tmp_path / "report.json").is_file()


def test_cli_failure(tmp_path, settings, monkeypatch):
    """Сохранить отчет даже при отказе Telegram."""
    args = main.parse_args([
        "--no-api", "--telegram", "--output", str(tmp_path),
    ])
    monkeypatch.setattr(main, "parse_args", lambda: args)
    monkeypatch.setattr(main, "load_config", lambda path: settings)
    monkeypatch.setattr(main, "configure_logging", lambda path: None)
    with patch("main.create_bot"), patch("main.send_notifications") as send:
        send.return_value = False
        assert main.main() == 0
        send.assert_called_once()
        assert send.call_args.args[-1] == 2641
    assert (tmp_path / "report.json").is_file()
    assert (tmp_path / "risk_levels.png").is_file()


def test_recommendations(rows):
    """Рекомендовать блокировку только для критического риска."""
    text, = n.format_alerts(rows, "Высокий")
    assert text.count("заблокировать IP") == 1
    assert "срочно проверить события" in text
    assert "к блокировке после проверки: 1" in n.format_summary(rows, 10)
