"""Контролируемый ответ для чтения защищённого поля."""
from __future__ import annotations
import sys
from uuid import uuid4

from app.audit.audit_log import AuditLog, AuditUnavailable
from app.authorization import AccessDenied
from app.crypto_fields import ProtectedFieldError


def run_read(audit: AuditLog, operation, *, actor_id: str | None, resource_id: str):
    request_id = uuid4().hex
    try:
        data = operation(request_id)
        status, event = 200, "READ_OK"
    except AccessDenied:
        data, status, event = None, 403, "ACCESS_REJECT"
    except ProtectedFieldError:
        data, status, event = None, 500, "DATA_INTEGRITY_ERROR"
    except Exception:
        data, status, event = None, 500, "INTERNAL_ERROR"
    try:
        audit.emit(event, request_id, actor_id=actor_id, resource_id=resource_id)
    except AuditUnavailable:
        print(f"AUDIT_WRITE_FAILED request_id={request_id}", file=sys.stderr)
        return 503, {"code": "SERVICE_UNAVAILABLE", "request_id": request_id}
    if status == 200:
        return status, {"request_id": request_id, "data": data}
    codes = {403: "ACCESS_DENIED", 500: "REQUEST_FAILED"}
    return status, {"code": codes[status], "request_id": request_id}
