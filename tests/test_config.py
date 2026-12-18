"""Проверки настроек и параметров запуска."""

import pytest

from config import load_config
from main import parse_args


@pytest.mark.parametrize("data", ["{", "[]", '{"top_limit": -1}'])
def test_fallback(tmp_path, settings, data):
    """При ошибке файла применить пример настроек."""
    path = tmp_path / "custom.json"
    path.write_text(data, encoding="utf8")
    assert load_config(path) == settings


def test_bad_limit():
    """Отклонить нулевой размер выборки."""
    with pytest.raises(SystemExit) as exc:
        parse_args(["--top", "0"])
    assert exc.value.code == 2
