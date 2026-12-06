"""Защита конфиденциальных текстовых полей AES-256-GCM."""

from __future__ import annotations

import base64
import binascii
import re
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_KEY_ID = re.compile(r"[a-z0-9-]{1,24}\Z")
_PREFIX = "v1."
_NONCE_SIZE = 12
_KEY_SIZE = 32


class ProtectedFieldError(ValueError):
    """Зашифрованное поле отсутствует, повреждено или не прошло проверку."""


def parse_key_hex(value: str) -> bytes:
    """Проверить 64 шестнадцатеричных символа и вернуть 32 байта ключа."""
    if type(value) is not str or re.fullmatch(r"[0-9a-fA-F]{64}", value) is None:
        raise ValueError("PR9_DATA_KEY_HEX должен содержать ровно 64 шестнадцатеричных символа")
    return bytes.fromhex(value)


def _aad(key_id: str, record_id: int) -> bytes:
    if type(key_id) is not str or _KEY_ID.fullmatch(key_id) is None:
        raise ValueError("Недопустимый идентификатор ключа")
    if type(record_id) is not int or record_id <= 0:
        raise ValueError("Недопустимый идентификатор записи")
    return f"v1|{key_id}|requests.private_note|{record_id}".encode("ascii")


def encrypt_private_note(plaintext: str, record_id: int, key_id: str, key: bytes) -> str:
    """Зашифровать текст с контекстом серверной записи и случайным nonce."""
    if type(plaintext) is not str:
        raise TypeError("Значение должно быть текстом")
    if type(key) is not bytes or len(key) != _KEY_SIZE:
        raise ValueError("Ключ AES-256 должен содержать 32 байта")
    aad = _aad(key_id, record_id)
    nonce = secrets.token_bytes(_NONCE_SIZE)
    encrypted = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    payload = base64.b64encode(nonce + encrypted).decode("ascii")
    return f"{_PREFIX}{key_id}.{payload}"


def decrypt_private_note(value: str, record_id: int, keys: dict[str, bytes]) -> str:
    """Проверить формат и аутентичность, затем расшифровать текст."""
    try:
        if type(value) is not str or not value.startswith(_PREFIX):
            raise ProtectedFieldError("Защищенное поле недоступно")
        version, key_id, encoded = value.split(".", 2)
        if version != "v1":
            raise ProtectedFieldError("Защищенное поле недоступно")
        aad = _aad(key_id, record_id)
        key = keys[key_id]
        if type(key) is not bytes or len(key) != _KEY_SIZE:
            raise ProtectedFieldError("Защищенное поле недоступно")
        payload = base64.b64decode(encoded, validate=True)
        if len(payload) < _NONCE_SIZE + 16:
            raise ProtectedFieldError("Защищенное поле недоступно")
        plaintext = AESGCM(key).decrypt(payload[:_NONCE_SIZE], payload[_NONCE_SIZE:], aad)
        return plaintext.decode("utf-8")
    except (KeyError, ValueError, TypeError, InvalidTag, UnicodeDecodeError, binascii.Error):
        raise ProtectedFieldError("Защищенное поле недоступно") from None
