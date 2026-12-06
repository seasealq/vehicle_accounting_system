"""Воспроизводимые серии A/B и OpenSSL C для практического занятия 9."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from app.crypto_fields import ProtectedFieldError, decrypt_private_note, encrypt_private_note
CSV_PATH = ROOT / "reports/lab9/experiments.csv"
PROTOCOL_PATH = ROOT / "reports/lab9/protocol.json"
OPENSSL = os.environ.get("PR9_OPENSSL", "/opt/homebrew/bin/openssl")


def protected(action, detail: str) -> tuple[str, str]:
    try:
        action()
        return "accepted", detail
    except (ProtectedFieldError, ValueError):
        return "rejected", detail


def run_ab(key: bytes, rows: list[dict[str, object]]) -> None:
    originals = [f"quota={number}".encode("ascii") for number in (10, 20, 30)]
    hmac_key = os.urandom(32)  # намеренно только в памяти
    for trial, original in enumerate(originals, start=1):
        reference = subprocess.run(
            [OPENSSL, "dgst", "-sha256"], input=original, capture_output=True, check=True
        ).stdout.decode().split("= ")[-1].strip()
        digest = hashlib.sha256(original).hexdigest()
        rows.append({"series": "A0", "trial": trial, "outcome": "equal" if digest == reference else "different", "detail": f"sha256={digest}"})

        modified = original[:-1] + bytes([original[-1] ^ 1])
        changed_hash = hashlib.sha256(modified).hexdigest()
        rows.append({"series": "A1", "trial": trial, "outcome": "different" if changed_hash != reference else "equal", "detail": f"sha256={changed_hash}"})
        own_reference = hashlib.sha256(modified).hexdigest()
        rows.append({"series": "A2", "trial": trial, "outcome": "equal" if changed_hash == own_reference else "different", "detail": f"sha256={changed_hash}"})

        signature = hmac.new(hmac_key, original, hashlib.sha256).digest()
        ok = hmac.compare_digest(hmac.new(hmac_key, original, hashlib.sha256).digest(), signature)
        rows.append({"series": "A3", "trial": trial, "outcome": "accepted" if ok else "rejected", "detail": "HMAC-SHA-256"})
        bad = hmac.compare_digest(hmac.new(hmac_key, modified, hashlib.sha256).digest(), signature)
        rows.append({"series": "A4", "trial": trial, "outcome": "rejected" if not bad else "accepted", "detail": "HMAC-SHA-256"})

    note = "Учебная заметка № 1"  # синтетические данные из методики
    record_id = 9001
    for trial in range(1, 6):
        stored = encrypt_private_note(note, record_id, "lab-k1", key)
        prefix, key_id, encoded = stored.split(".", 2)
        payload = bytearray(base64.b64decode(encoded))
        nonce = bytes(payload[:12])
        text_bytes = len(note.encode("utf-8"))
        rows.append({"series": "B0", "trial": trial, "outcome": "restored" if decrypt_private_note(stored, record_id, {"lab-k1": key}) == note else "wrong_value", "detail": f"nonce_hex={nonce.hex()}", "plain_bytes": text_bytes, "stored_chars": len(stored)})

        def mutate(pos: int) -> str:
            changed = payload.copy()
            changed[pos] ^= 1
            return f"{prefix}.{key_id}.{base64.b64encode(changed).decode('ascii')}"

        cases = {
            "B1": lambda: decrypt_private_note(mutate(12), record_id, {"lab-k1": key}),
            "B2": lambda: decrypt_private_note(stored, record_id + 1, {"lab-k1": key}),
            "B3": lambda: decrypt_private_note(stored, record_id, {"lab-k1": bytes([key[0] ^ 1]) + key[1:]}),
            "B4": lambda: decrypt_private_note(mutate(0), record_id, {"lab-k1": key}),
            "B5": lambda: decrypt_private_note(mutate(len(payload) - 1), record_id, {"lab-k1": key}),
        }
        for series, attempt in cases.items():
            outcome, detail = protected(attempt, "AES-256-GCM authenticated decryption")
            rows.append({"series": series, "trial": trial, "outcome": outcome, "detail": detail})


def run_certificates() -> dict[str, object]:
    results: dict[str, object] = {"openssl_version": subprocess.run([OPENSSL, "version"], capture_output=True, text=True, check=True).stdout.strip(), "controls": []}
    with tempfile.TemporaryDirectory(prefix="pr9-x509-") as temp:
        root = Path(temp)
        ext = root / "leaf.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:app.lab.test\n", encoding="ascii")
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(root / "ca.key"), "-out", str(root / "ca.pem"), "-days", "30", "-subj", "/CN=PR9 Test Root", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"], capture_output=True, check=True)
        subprocess.run([OPENSSL, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(root / "leaf.key"), "-out", str(root / "leaf.csr"), "-subj", "/CN=app.lab.test"], capture_output=True, check=True)
        subprocess.run([OPENSSL, "x509", "-req", "-in", str(root / "leaf.csr"), "-CA", str(root / "ca.pem"), "-CAkey", str(root / "ca.key"), "-CAcreateserial", "-out", str(root / "leaf.pem"), "-days", "2", "-extfile", str(ext)], capture_output=True, check=True)
        dates = subprocess.run([OPENSSL, "x509", "-in", str(root / "leaf.pem"), "-noout", "-startdate", "-enddate"], capture_output=True, text=True, check=True).stdout
        not_before = dates.splitlines()[0].split("=", 1)[1].strip()
        start = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        metadata = subprocess.run(
            [OPENSSL, "x509", "-in", str(root / "leaf.pem"), "-noout", "-subject", "-issuer", "-dates", "-sha256", "-fingerprint", "-ext", "subjectAltName"],
            capture_output=True,
            text=True,
            check=True,
        )
        results["certificate_metadata"] = metadata.stdout.strip()
        controls = [
            ("C0", ["verify", "-no-CApath", "-no-CAstore", "-CAfile", str(root / "ca.pem"), "-purpose", "sslserver", "-verify_hostname", "app.lab.test", str(root / "leaf.pem")]),
            ("C1", ["verify", "-no-CApath", "-no-CAstore", "-CAfile", str(root / "ca.pem"), "-purpose", "sslserver", "-verify_hostname", "wrong.lab.test", str(root / "leaf.pem")]),
            ("C2", ["verify", "-no-CAfile", "-no-CApath", "-no-CAstore", "-purpose", "sslserver", "-verify_hostname", "app.lab.test", str(root / "leaf.pem")]),
            ("C3", ["verify", "-no-CApath", "-no-CAstore", "-CAfile", str(root / "ca.pem"), "-purpose", "sslserver", "-verify_hostname", "app.lab.test", "-attime", str(int(start.timestamp()) + 3 * 86400), str(root / "leaf.pem")]),
        ]
        for name, args in controls:
            proc = subprocess.run([OPENSSL, *args], capture_output=True, text=True)
            results["controls"].append({
                "id": name,
                "command": [arg.replace(str(root), "$TMPDIR/pr9-x509") for arg in [OPENSSL, *args]],
                "exit_code": proc.returncode,
                "stdout": proc.stdout.replace(str(root), "$TMPDIR/pr9-x509").strip(),
                "stderr": proc.stderr.replace(str(root), "$TMPDIR/pr9-x509").strip(),
            })
        results["validity"] = dates.strip().splitlines()
    return results


def main() -> None:
    key_hex = os.environ.get("PR9_DATA_KEY_HEX", "")
    from app.crypto_fields import parse_key_hex
    key = parse_key_hex(key_hex)
    rows: list[dict[str, object]] = []
    run_ab(key, rows)
    CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    with CSV_PATH.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=("series", "trial", "outcome", "detail", "plain_bytes", "stored_chars"))
        writer.writeheader()
        writer.writerows(rows)
    cert_results = run_certificates()
    b0_nonces = [row["detail"].removeprefix("nonce_hex=") for row in rows if row["series"] == "B0"]
    collision_pairs = sum(b0_nonces[left] == b0_nonces[right] for left in range(len(b0_nonces)) for right in range(left + 1, len(b0_nonces)))
    protocol = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "python": os.sys.version,
        "cryptography": __import__("cryptography").__version__,
        "openssl": cert_results,
        "observations_excluding_header": len(rows),
        "series_counts": {series: sum(row["series"] == series for row in rows) for series in sorted({row["series"] for row in rows})},
        "b0_nonce_distinct_count": len(set(b0_nonces)),
        "b0_nonce_collision_pairs": collision_pairs,
    }
    PROTOCOL_PATH.write_text(json.dumps(protocol, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"observations={len(rows)}; csv={CSV_PATH}; protocol={PROTOCOL_PATH}")


if __name__ == "__main__":
    main()
