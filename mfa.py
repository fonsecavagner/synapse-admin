# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Small dependency-free MFA primitives for Synapse Admin.

TOTP follows RFC 6238 with HMAC-SHA1, six digits and a 30-second step.
Recovery codes are high-entropy, one-time values stored only as SHA-256 digests.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from urllib.parse import quote


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret: str, timestamp: float | None = None, *, step: int = 30, digits: int = 6) -> str:
    if step <= 0 or digits < 6 or digits > 8:
        raise ValueError("Parâmetros TOTP inválidos.")
    normalized = "".join(str(secret).split()).upper()
    key = base64.b32decode(normalized + "=" * ((8 - len(normalized) % 8) % 8), casefold=True)
    counter = int((time.time() if timestamp is None else timestamp) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10 ** digits)).zfill(digits)


def verify_totp(secret: str, code: str, timestamp: float | None = None, *, valid_window: int = 1) -> bool:
    return matching_totp_counter(secret, code, timestamp, valid_window=valid_window) is not None


def matching_totp_counter(secret: str, code: str, timestamp: float | None = None, *, valid_window: int = 1) -> int | None:
    candidate = "".join(str(code or "").split())
    if not candidate.isdigit() or len(candidate) != 6:
        return None
    current = time.time() if timestamp is None else timestamp
    current_counter = int(current // 30)
    for offset in range(-valid_window, valid_window + 1):
        counter = current_counter + offset
        expected = totp_code(secret, counter * 30)
        if hmac.compare_digest(expected, candidate):
            return counter
    return None


def otpauth_uri(secret: str, username: str, issuer: str = "Synapse Admin") -> str:
    label = quote(f"{issuer}:{username}", safe="")
    return f"otpauth://totp/{label}?secret={quote(secret)}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def generate_recovery_codes(count: int = 8) -> list[str]:
    if count < 1 or count > 20:
        raise ValueError("Quantidade de códigos de recuperação inválida.")
    return [secrets.token_hex(8).upper() for _ in range(count)]


def recovery_digest(code: str) -> str:
    normalized = "".join(str(code or "").split()).upper()
    return hashlib.sha256(normalized.encode("ascii", errors="ignore")).hexdigest()


def encode_recovery_digests(codes: list[str]) -> str:
    return json.dumps([recovery_digest(code) for code in codes], separators=(",", ":"))


def consume_recovery_code(code: str, stored_json: str) -> tuple[bool, str]:
    try:
        digests = json.loads(stored_json or "[]")
    except (TypeError, json.JSONDecodeError):
        return False, stored_json or "[]"
    if not isinstance(digests, list):
        return False, "[]"
    candidate = recovery_digest(code)
    matched = next((index for index, item in enumerate(digests) if isinstance(item, str) and hmac.compare_digest(item, candidate)), None)
    if matched is None:
        return False, json.dumps(digests, separators=(",", ":"))
    digests.pop(matched)
    return True, json.dumps(digests, separators=(",", ":"))
