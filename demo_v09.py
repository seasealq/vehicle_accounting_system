"""Интерактивно-проверяемая демонстрация защиты поля ЛР9."""

from __future__ import annotations

import argparse
import base64
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
import secrets

from app.auth import AuthService
from app.authorization import AccessDenied, AccessService
from app.config import load_settings
from app.crypto_fields import ProtectedFieldError
from app.validation import ValidatedRequest


def run(mode: str) -> None:
    settings = load_settings()
    if mode == "restart-read":
        database = Path(os.environ["PR9_DEMO_DATABASE"])
        AccessService.initialize(database)
        auth = AuthService(database, rounds=1_000)
        token = auth.login(os.environ["PR9_DEMO_LOGIN"], os.environ["PR9_DEMO_PASSWORD"])
        if token is None:
            raise RuntimeError("Демонстрационный сеанс не создан")
        access = AccessService(database, auth.resolve, data_keys={"lab-k1": settings.pr9_data_key})
        request_id = int(os.environ["PR9_DEMO_REQUEST_ID"])
        print(access.read_private_note(token, request_id))
        return
    with tempfile.TemporaryDirectory(prefix="pr9-demo-") as temporary:
        database = Path(temporary) / "requests.sqlite3"
        AccessService.initialize(database)
        auth = AuthService(database, rounds=1_000)
        owner_password = secrets.token_urlsafe(24)
        other_password = secrets.token_urlsafe(24)
        auth.register("pr9_owner", owner_password)
        auth.register("pr9_other", other_password)
        with sqlite3.connect(database) as db:
            db.execute("UPDATE users SET role='admin' WHERE login='pr9_other'")
        owner_token = auth.login("pr9_owner", owner_password)
        if owner_token is None:
            raise RuntimeError("Демонстрационный сеанс не создан")
        other_token = auth.login("pr9_other", other_password)
        access = AccessService(database, auth.resolve, data_keys={"lab-k1": settings.pr9_data_key})
        request = ValidatedRequest(
            title="Учебная заметка",
            description="Синтетическое описание для демонстрации защиты поля.",
            category="other",
            priority=2,
        )
        request_id = access.create_request(
            owner_token, request, private_note="Синтетическая закрытая заметка"
        )
        with sqlite3.connect(database) as db:
            ciphertext = db.execute("SELECT private_note FROM requests WHERE id=?", (request_id,)).fetchone()[0]
        if mode in {"all", "crypto"}:
            print("ID учебной записи:", request_id)
            print("Сохранённый формат:", ciphertext.split(".", 2)[:2], "<base64 скрыт>")
            print("Текст после авторизованного чтения:", access.read_private_note(owner_token, request_id))
            print("В общем read_request поле отсутствует:", "private_note" not in access.read_request(owner_token, request_id))
            environment = os.environ.copy()
            environment.update({
                "PR9_DEMO_DATABASE": str(database),
                "PR9_DEMO_LOGIN": "pr9_owner",
                "PR9_DEMO_PASSWORD": owner_password,
                "PR9_DEMO_REQUEST_ID": str(request_id),
            })
            restarted = subprocess.run(
                [sys.executable, __file__, "--mode", "restart-read"],
                capture_output=True,
                text=True,
                env=environment,
                check=False,
            )
            if restarted.returncode != 0:
                raise RuntimeError("Не удалось проверить чтение после перезапуска")
            print("Новый процесс с тем же ключом прочитал после перезапуска:", restarted.stdout.strip())
        if mode in {"all", "rbac"}:
            try:
                access.read_private_note(other_token, request_id)
            except AccessDenied:
                print("Другой владелец: доступ запрещён до расшифрования")
        if mode in {"all", "tamper"}:
            prefix, key_id, encoded = ciphertext.split(".", 2)
            raw = bytearray(base64.b64decode(encoded))
            raw[-1] ^= 1
            damaged = f"{prefix}.{key_id}.{base64.b64encode(raw).decode('ascii')}"
            with sqlite3.connect(database) as db:
                db.execute("UPDATE requests SET private_note=? WHERE id=?", (damaged, request_id))
            try:
                access.read_private_note(owner_token, request_id)
            except ProtectedFieldError:
                print("Изменённый тег: расшифрование отклонено")
        if mode in {"all", "schema"}:
            with sqlite3.connect(database) as db:
                columns = {row[1] for row in db.execute("PRAGMA table_info(requests)")}
            print("Поле private_note есть в схеме:", "private_note" in columns)


def main() -> None:
    parser = argparse.ArgumentParser(description="Демонстрация ЛР9 на временных синтетических данных")
    parser.add_argument("--mode", choices=("all", "crypto", "rbac", "tamper", "schema", "restart-read"), default="all")
    args = parser.parse_args()
    run(args.mode)


if __name__ == "__main__":
    main()
