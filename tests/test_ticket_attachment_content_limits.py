# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import io
import sys
import zipfile
from pathlib import Path

import pytest
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_attachments import MAX_ATTACHMENT_BYTES, MAX_SUBMISSION_BYTES, validate_upload, validate_uploads


def _png_bytes():
    buffer = io.BytesIO()
    Image.new("RGB", (2, 2), color="red").save(buffer, format="PNG")
    return buffer.getvalue()


def _zip_bytes():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("readme.txt", "valid archive")
    return buffer.getvalue()


def test_valid_content_and_extension_mismatch():
    png = _png_bytes()
    result = validate_upload("picture.png", png)
    assert result["is_image"] is True
    assert result["size"] == len(png)
    with pytest.raises(ValueError, match="extensão não corresponde"):
        validate_upload("picture.jpg", png)


def test_truncated_archive_rejected():
    valid = _zip_bytes()
    with pytest.raises(ValueError, match="compactado|truncado"):
        validate_upload("archive.zip", valid[:-8])


def test_submission_aggregate_limit():
    # Individual files remain below the per-file cap; their sum is above the submission cap.
    remainder = MAX_SUBMISSION_BYTES - 2 * MAX_ATTACHMENT_BYTES + 1
    with pytest.raises(ValueError, match="total de anexos"):
        validate_uploads([
            ("a.txt", b"a" * MAX_ATTACHMENT_BYTES),
            ("b.txt", b"b" * MAX_ATTACHMENT_BYTES),
            ("c.txt", b"c" * remainder),
        ])


def test_archive_signature_and_uncompressed_limits():
    with pytest.raises(ValueError, match="assinatura"):
        validate_upload("archive.zip", b"not a zip")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("[Content_Types].xml", "x")
        archive.writestr("word/document.xml", "x" * (20 * 1024 * 1024 + 1))
    # The compressed upload exceeds an entry bound or the 20 MiB upload bound, either of which rejects it.
    with pytest.raises(ValueError):
        validate_upload("oversized.docx", buffer.getvalue())
