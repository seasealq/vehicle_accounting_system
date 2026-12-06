"""Точка запуска системы учета транспортных средств."""

import sys

from app.config import load_settings
from app.audit.audit_log import AuditLog, AuditUnavailable


def build_startup_message(app_name: str, app_env: str) -> str:
    """Сформировать сообщение без раскрытия конфиденциальных данных."""
    return f"{app_name}: приложение запущено в режиме {app_env}"


def main() -> int:
    """Запустить приложение."""
    try:
        settings = load_settings()
    except RuntimeError as error:
        print(f"Ошибка конфигурации: {error}", file=sys.stderr)
        return 2
    try:
        audit = AuditLog(settings.audit_log_path)
    except AuditUnavailable:
        print("AUDIT_OPEN_FAILED", file=sys.stderr)
        return 2
    try:
        print(build_startup_message(settings.app_name, settings.app_env))
    finally:
        audit.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
