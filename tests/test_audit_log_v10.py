import json
import logging
import os
import stat
from uuid import uuid4

import pytest

from app.audit.audit_log import AuditLog
from experiment_pr10 import rotation


def test_audit_is_jsonl_and_filters_unapproved_details(tmp_path):
    path = tmp_path / "audit.jsonl"
    with AuditLog(path) as audit:
        audit.emit("AUTH_REJECT", uuid4().hex, details={"email": "person@example.test", "password": "PW_PR10_571", "reason_code": "BAD_CREDENTIALS"})
    raw = path.read_text()
    assert raw.count("\n") == 1
    assert "PW_PR10_571" not in raw
    event = json.loads(raw)
    assert event["details"] == {"reason_code": "BAD_CREDENTIALS", "email": "[masked]"}
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_invalid_request_id_is_rejected(tmp_path):
    with AuditLog(tmp_path / "a.jsonl") as audit:
        with pytest.raises(ValueError, match="INVALID_REQUEST_ID"):
            audit.emit("READ_OK", "bad\nforged")


def test_rotation_inventory_is_complete_and_valid_jsonl(tmp_path):
    result = rotation(tmp_path, 1200)
    assert result["submitted"] == 1200
    assert len(result["files"]) > 1
    assert all(json.loads(line)["event_code"] == "READ_OK"
               for file in tmp_path.glob("security.jsonl*")
               for line in file.read_text().splitlines())


def test_rotation_keeps_unique_operation_ids(tmp_path):
    rotation(tmp_path, 1200)
    events = [json.loads(line) for file in tmp_path.glob("security.jsonl*")
              for line in file.read_text().splitlines()]
    assert len({event["request_id"] for event in events}) == len(events)
    assert len({event["event_id"] for event in events}) == len(events)


def test_warning_threshold_excludes_info_events(tmp_path):
    path = tmp_path / "levels.jsonl"
    with AuditLog(path, min_level=logging.WARNING) as audit:
        for code in ("AUTH_OK", "AUTH_REJECT", "READ_OK", "ACCESS_REJECT", "DATA_INTEGRITY_ERROR", "INTERNAL_ERROR"):
            audit.emit(code, uuid4().hex)
    observed = [json.loads(line)["event_code"] for line in path.read_text().splitlines()]
    assert len(observed) == 4
    assert "AUTH_OK" not in observed and "READ_OK" not in observed
