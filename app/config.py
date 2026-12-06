"""Загрузка и проверка конфигурации приложения."""

import os
from dataclasses import dataclass, field

from dotenv import load_dotenv

from app.crypto_fields import parse_key_hex


@dataclass(frozen=True)
class Settings:
    """Проверенные настройки приложения."""

    app_name: str
    app_env: str
    secret_key: str
    pr9_data_key: bytes = field(repr=False)
    audit_log_path: str = "logs/security.jsonl"


def load_settings() -> Settings:
    """Загрузить настройки из переменных окружения и проверить их."""
    load_dotenv()

    app_name = os.getenv("APP_NAME", "Система учета транспортных средств").strip()
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    secret_key = os.getenv("APP_SECRET_KEY", "")
    data_key_hex = os.getenv("PR9_DATA_KEY_HEX", "")
    audit_log_path = os.getenv("AUDIT_LOG_PATH", "logs/security.jsonl").strip()
    allowed_environments = {"development", "testing", "production"}

    if not app_name:
        raise RuntimeError("Название приложения не может быть пустым")
    if not audit_log_path:
        raise RuntimeError("AUDIT_LOG_PATH не может быть пустым")
    if app_env not in allowed_environments:
        raise RuntimeError("Недопустимое значение APP_ENV")
    if len(secret_key) < 32:
        raise RuntimeError("APP_SECRET_KEY должен содержать не менее 32 символов")
    try:
        pr9_data_key = parse_key_hex(data_key_hex)
    except ValueError:
        raise RuntimeError("PR9_DATA_KEY_HEX отсутствует или имеет неверный формат") from None

    return Settings(
        app_name=app_name,
        app_env=app_env,
        secret_key=secret_key,
        pr9_data_key=pr9_data_key,
        audit_log_path=audit_log_path,
    )
