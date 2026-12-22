# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Bounded-memory authenticated encryption primitives for PostgreSQL backup archives."""
from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAGIC_POSTGRES = b"SYNAPSE-PG-ENC-v1\n"
SALT_BYTES = 16
NONCE_BYTES = 12
TAG_BYTES = 16
ITERATIONS = 600_000
CHUNK_BYTES = 1024 * 1024


def backup_database_limit_bytes() -> int:
    """Retained operational cap setting for PostgreSQL backup sizing."""
    raw = os.getenv("SYNAPSE_BACKUP_MAX_DATABASE_MB", "1024")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("SYNAPSE_BACKUP_MAX_DATABASE_MB must be an integer") from exc
    if not 64 <= value <= 8192:
        raise ValueError("SYNAPSE_BACKUP_MAX_DATABASE_MB must be between 64 and 8192")
    return value * 1024 * 1024


def _derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("Backup password must contain at least 12 characters")
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS, dklen=32)


def encrypt_file(source_path: str | Path, destination_path: str | Path, password: str,
                 magic: bytes = MAGIC_POSTGRES) -> Path:
    """Encrypt a file in bounded memory; output is magic + salt + nonce + ciphertext + GCM tag."""
    source, destination = Path(source_path), Path(destination_path)
    if not source.is_file() or source.is_symlink():
        raise ValueError("Encryption source must be a regular non-symlink file")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    salt, nonce = secrets.token_bytes(SALT_BYTES), secrets.token_bytes(NONCE_BYTES)
    if not isinstance(magic, bytes) or not magic or len(magic) > 64:
        raise ValueError("Invalid encryption format marker")
    header = magic + salt + nonce
    encryptor = Cipher(algorithms.AES(_derive_key(password, salt)), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as output, source.open("rb") as input_stream:
            output.write(header)
            while block := input_stream.read(CHUNK_BYTES):
                output.write(encryptor.update(block))
            output.write(encryptor.finalize())
            output.write(encryptor.tag)
            output.flush()
            os.fsync(output.fileno())
        return destination
    except Exception:
        destination.unlink(missing_ok=True)
        raise


def decrypt_file(source_path: str | Path, destination_path: str | Path, password: str,
                 magic: bytes = MAGIC_POSTGRES) -> Path:
    """Decrypt/authenticate a streaming file; destination is private and removed on failure."""
    source, destination = Path(source_path), Path(destination_path)
    if not source.is_file() or source.is_symlink():
        raise ValueError("Encrypted backup must be a regular non-symlink file")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    if not isinstance(magic, bytes) or not magic or len(magic) > 64:
        raise ValueError("Invalid encryption format marker")
    minimum = len(magic) + SALT_BYTES + NONCE_BYTES + TAG_BYTES
    total_size = source.stat().st_size
    if total_size < minimum:
        raise ValueError("Encrypted backup is truncated")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as stream:
        header = stream.read(len(magic) + SALT_BYTES + NONCE_BYTES)
        if not header.startswith(magic):
            raise ValueError("Unsupported backup format")
        salt = header[len(magic):len(magic) + SALT_BYTES]
        nonce = header[len(magic) + SALT_BYTES:]
        stream.seek(total_size - TAG_BYTES)
        tag = stream.read(TAG_BYTES)
        stream.seek(len(header))
        remaining = total_size - len(header) - TAG_BYTES
        decryptor = Cipher(algorithms.AES(_derive_key(password, salt)), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(header)
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as output:
                while remaining:
                    block = stream.read(min(CHUNK_BYTES, remaining))
                    if not block:
                        raise ValueError("Encrypted backup is truncated")
                    remaining -= len(block)
                    output.write(decryptor.update(block))
                output.write(decryptor.finalize())
                output.flush()
                os.fsync(output.fileno())
        except Exception:
            destination.unlink(missing_ok=True)
            raise
    return destination


