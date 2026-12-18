"""Общие настройки для автономных тестов."""

import pytest

from config import EXAMPLE, load_config


@pytest.fixture
def settings():
    """Вернуть независимые настройки без локальных данных пользователя."""
    return load_config(EXAMPLE)
