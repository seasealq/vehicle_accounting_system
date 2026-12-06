"""Структурированный безопасный журнал событий ЛР10."""
from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from uuid import uuid4

EVENTS = {
    "AUTH_OK": (logging.INFO, "success"),
    "AUTH_REJECT": (logging.WARNING, "denied"),
    "READ_OK": (logging.INFO, "success"),
    "ACCESS_REJECT": (logging.WARNING, "denied"),
    "DATA_INTEGRITY_ERROR": (logging.ERROR, "failure"),
    "INTERNAL_ERROR": (logging.ERROR, "failure"),
}
REASONS = frozenset({"BAD_CREDENTIALS", "POLICY_DENIED", "INVALID_DATA"})
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
REQUEST_RE = re.compile(r"[0-9a-f]{32}\Z")


class AuditUnavailable(RuntimeError):
    """Аудит не может гарантировать регистрацию события."""


class CheckedFileHandler(RotatingFileHandler):
    def _open(self):
        stream = super()._open()
        if os.name == "posix":
            os.chmod(self.baseFilename, 0o600)
        return stream

    def emit(self, record: logging.LogRecord) -> None:
        try:
            super().emit(record)
        except OSError:
            raise AuditUnavailable("AUDIT_WRITE_FAILED") from None

    def handleError(self, record: logging.LogRecord) -> None:
        raise AuditUnavailable("AUDIT_WRITE_FAILED") from None


class AuditLog:
    def __init__(self, path: str | Path, min_level: int = logging.INFO,
                 max_bytes: int = 65_536, backup_count: int = 3):
        self.logger = logging.Logger(f"audit.{uuid4().hex}", level=min_level)
        self.logger.propagate = False
        try:
            target = Path(path)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.handler = CheckedFileHandler(target, maxBytes=max_bytes,
                                              backupCount=backup_count, encoding="utf-8")
            self.handler.setFormatter(logging.Formatter("%(message)s"))
            self.logger.addHandler(self.handler)
        except OSError:
            raise AuditUnavailable("AUDIT_OPEN_FAILED") from None

    @staticmethod
    def _safe_id(value: str | None) -> str | None:
        return value if value is None or (type(value) is str and ID_RE.fullmatch(value)) else "[invalid]"

    def emit(self, event_code: str, request_id: str, *, actor_id: str | None = None,
             resource_id: str | None = None, details: dict | None = None) -> str:
        if event_code not in EVENTS:
            raise ValueError("UNKNOWN_EVENT")
        if type(request_id) is not str or not REQUEST_RE.fullmatch(request_id):
            raise ValueError("INVALID_REQUEST_ID")
        level, outcome = EVENTS[event_code]
        details = details or {}
        safe_details = {}
        if "reason_code" in details:
            reason = details["reason_code"]
            safe_details["reason_code"] = reason if type(reason) is str and reason in REASONS else "UNSPECIFIED"
        if "email" in details:
            safe_details["email"] = "[masked]"
        event_id = uuid4().hex
        event = {"schema_version": 1, "timestamp": datetime.now(timezone.utc).isoformat(),
                 "event_id": event_id, "request_id": request_id, "event_code": event_code,
                 "level": logging.getLevelName(level), "outcome": outcome,
                 "actor_id": self._safe_id(actor_id), "resource_id": self._safe_id(resource_id),
                 "details": safe_details}
        self.logger.log(level, json.dumps(event, ensure_ascii=True, separators=(",", ":")))
        return event_id

    def close(self) -> None:
        self.logger.removeHandler(self.handler)
        self.handler.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
