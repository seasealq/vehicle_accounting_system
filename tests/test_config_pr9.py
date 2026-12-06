"""Проверка обязательной конфигурации ключа v0.9."""

import pytest

from app.config import load_settings


def set_base_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_NAME", "Учебная система")
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("APP_SECRET_KEY", "a" * 32)


def test_settings_accepts_32_byte_hex_key(monkeypatch: pytest.MonkeyPatch) -> None:
    set_base_environment(monkeypatch)
    monkeypatch.setenv("PR9_DATA_KEY_HEX", "ab" * 32)
    settings = load_settings()
    assert settings.pr9_data_key == bytes.fromhex("ab" * 32)
    assert ("ab" * 32) not in repr(settings)


@pytest.mark.parametrize("value", [None, "", "0" * 63, "z" * 64, "0" * 66])
def test_settings_refuses_missing_or_invalid_data_key(
    monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    set_base_environment(monkeypatch)
    if value is None:
        monkeypatch.delenv("PR9_DATA_KEY_HEX", raising=False)
    else:
        monkeypatch.setenv("PR9_DATA_KEY_HEX", value)
    with pytest.raises(RuntimeError, match="PR9_DATA_KEY_HEX"):
        load_settings()
