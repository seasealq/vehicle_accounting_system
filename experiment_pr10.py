"""Воспроизводимые измерения журнала и ротации ЛР10."""
import csv
import argparse
import json
import logging
import tempfile
from pathlib import Path
from uuid import uuid4

from app.audit.audit_log import AuditLog, EVENTS


def rotation(directory: Path, count: int = 1200) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "security.jsonl"
    with AuditLog(path) as audit:
        for _ in range(count):
            audit.emit("READ_OK", uuid4().hex, actor_id="U-01", resource_id="R-01")
    inventory = []
    for file in sorted(directory.glob("security.jsonl*")):
        lines = file.read_text(encoding="utf-8").splitlines()
        events = [json.loads(line) for line in lines]
        inventory.append({"file": file.name, "bytes": file.stat().st_size,
                          "records": len(events), "codes": {code: sum(e["event_code"] == code for e in events) for code in EVENTS}})
    return {"submitted": count, "retained": sum(x["records"] for x in inventory), "files": inventory}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--quiet', action='store_true')
    args = parser.parse_args()
    out = Path("reports/lab10")
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pr10-rotation-") as temp:
        result = rotation(Path(temp))
    (out / "rotation.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if not args.quiet:
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
