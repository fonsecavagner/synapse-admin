# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import base64
import hashlib
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_attachments import MAX_ATTACHMENT_BYTES, read_blob, remove_blob, store_blob, validate_upload


def test_validate_upload_enforces_size_and_safe_types():
    info = validate_upload("../notas.txt", b"hello")
    assert info["filename"] == "notas.txt"
    assert info["size"] == 5
    assert info["sha256"] == hashlib.sha256(b"hello").hexdigest()
    with pytest.raises(ValueError, match="não permitido"):
        validate_upload("payload.exe", b"no")
    with pytest.raises(ValueError, match="20 MiB"):
        validate_upload("big.txt", b"x" * (MAX_ATTACHMENT_BYTES + 1))


def test_image_requires_valid_content_matching_extension():
    with pytest.raises(ValueError, match="imagem"):
        validate_upload("fake.png", b"not an image")


def test_blob_dedup_and_integrity_use_private_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("TICKET_ATTACHMENT_DIR", str(tmp_path / "private"))
    payload = b"file content"
    digest = hashlib.sha256(payload).hexdigest()
    key = store_blob(payload, digest)
    assert key == digest + ".blob"
    assert store_blob(payload, digest) == key
    full_path = tmp_path / "private" / key
    assert full_path.stat().st_mode & 0o777 == 0o600
    assert read_blob(key, digest, len(payload)) == payload
    full_path.write_bytes(b"tampered data")
    with pytest.raises(ValueError, match="não é válido|integridade"):
        read_blob(key, digest, len(payload))
    remove_blob(key)
    assert not full_path.exists()
