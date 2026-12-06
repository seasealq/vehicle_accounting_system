"""Тесты первоначальной версии приложения."""

import pytest

from app.main import build_startup_message, main


def test_startup_message_contains_application_name() -> None:
    """Стартовое сообщение содержит название приложения."""
    message = build_startup_message("Система учета транспортных средств", "testing")

    assert "Система учета транспортных средств" in message


def test_startup_message_contains_environment() -> None:
    """Стартовое сообщение содержит название режима работы."""
    message = build_startup_message("Система учета транспортных средств", "testing")

    assert "testing" in message


def test_startup_message_does_not_contain_secret() -> None:
    """Секретное значение не попадает в стартовое сообщение."""
    secret = "секретное_значение_1234567890"
    message = build_startup_message("Система учета транспортных средств", "testing")

    assert secret not in message


@pytest.mark.parametrize("data_key", [None, "abc"])
def test_main_reports_invalid_data_key_without_traceback(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    data_key: str | None,
) -> None:
    """Неверный ключ даёт краткую ошибку конфигурации без traceback."""
    monkeypatch.setenv("APP_SECRET_KEY", "a" * 32)
    if data_key is None:
        monkeypatch.delenv("PR9_DATA_KEY_HEX", raising=False)
    else:
        monkeypatch.setenv("PR9_DATA_KEY_HEX", data_key)

    assert main() == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Ошибка конфигурации: PR9_DATA_KEY_HEX отсутствует или имеет неверный формат\n"
    assert "Traceback" not in captured.err
    assert data_key is None or data_key not in captured.err
