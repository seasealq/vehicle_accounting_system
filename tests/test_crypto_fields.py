"""Проверки формата и аутентифицированного шифрования v0.9."""

import base64

import pytest

from app.crypto_fields import (
    ProtectedFieldError,
    decrypt_private_note,
    encrypt_private_note,
    parse_key_hex,
)


KEY = bytes(range(32))


def test_aes_gcm_round_trip_and_fresh_nonce() -> None:
    first = encrypt_private_note("служебная заметка", 19, "lab-k1", KEY)
    second = encrypt_private_note("служебная заметка", 19, "lab-k1", KEY)
    assert first.startswith("v1.lab-k1.")
    assert first != second
    assert decrypt_private_note(first, 19, {"lab-k1": KEY}) == "служебная заметка"


@pytest.mark.parametrize("record_id", [20, 0])
def test_wrong_record_or_invalid_id_is_rejected(record_id: int) -> None:
    encrypted = encrypt_private_note("note", 19, "lab-k1", KEY)
    with pytest.raises(ProtectedFieldError):
        decrypt_private_note(encrypted, record_id, {"lab-k1": KEY})


def test_modified_ciphertext_nonce_tag_and_wrong_key_are_rejected() -> None:
    encrypted = encrypt_private_note("note", 19, "lab-k1", KEY)
    prefix, key_id, encoded = encrypted.split(".", 2)
    payload = bytearray(base64.b64decode(encoded))
    cases = []
    for position in (0, 12, len(payload) - 1):
        changed = payload.copy()
        changed[position] ^= 1
        cases.append(f"{prefix}.{key_id}.{base64.b64encode(changed).decode()}")
    for tampered in cases:
        with pytest.raises(ProtectedFieldError):
            decrypt_private_note(tampered, 19, {"lab-k1": KEY})
    with pytest.raises(ProtectedFieldError):
        decrypt_private_note(encrypted, 19, {"lab-k1": bytes(reversed(KEY))})


@pytest.mark.parametrize("value", ["", "a" * 63, "g" * 64, "0" * 65])
def test_invalid_external_key_format_is_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        parse_key_hex(value)


def test_valid_external_key_format() -> None:
    assert parse_key_hex("01" * 32) == bytes([1]) * 32
