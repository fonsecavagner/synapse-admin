# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Secure local file storage helpers for ticket attachments (never stores bytes in PostgreSQL).

Content checks validate format and resource bounds; they are not antimalware scanning.
Operational deployments should scan and quarantine uploads before making them available.
"""
from __future__ import annotations

import hashlib
import json
import os
import psycopg.sql as psycopg_sql
import re
import stat
import tempfile
import time
import zipfile
from io import BytesIO
from pathlib import Path
from typing import Any

MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024
MAX_SUBMISSION_BYTES = 50 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 1000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_ARCHIVE_ENTRY_BYTES = 20 * 1024 * 1024
ALLOWED_MIME_BY_EXTENSION = {
    ".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
    ".txt": "text/plain", ".csv": "text/csv", ".log": "text/plain",
    ".md": "text/markdown", ".json": "application/json", ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".odt": "application/vnd.oasis.opendocument.text",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet", ".zip": "application/zip",
}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
_GC_LAST_RUN = 0.0


def sanitize_original_filename(name: str) -> str:
    base = Path(str(name or "")).name.replace("\\", "_").replace("/", "_")
    base = "".join(ch for ch in base if ch.isprintable() and ch not in "\r\n\x00")
    base = re.sub(r"[^\w.()\- ]", "_", base, flags=re.UNICODE).strip(" .")
    if not base or base in {".", ".."}:
        raise ValueError("Nome de arquivo inválido.")
    return base[:180]


def _validate_archive(content: bytes, ext: str) -> None:
    if not content.startswith(b"PK\x03\x04"):
        raise ValueError("A assinatura do arquivo compactado é inválida.")
    try:
        with zipfile.ZipFile(BytesIO(content), "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ValueError("O arquivo compactado excede o limite de quantidade de itens.")
            total = 0
            names = set()
            for info in infos:
                # Reject path traversal and encrypted members; never extract members.
                normalized = info.filename.replace("\\", "/")
                if normalized.startswith("/") or any(part == ".." for part in normalized.split("/")):
                    raise ValueError("O arquivo compactado contém caminho inválido.")
                if info.flag_bits & 0x1:
                    raise ValueError("Arquivos compactados criptografados não são aceitos.")
                if info.file_size > MAX_ARCHIVE_ENTRY_BYTES:
                    raise ValueError("Um item do arquivo compactado excede o limite descompactado.")
                total += info.file_size
                if total > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                    raise ValueError("O conteúdo descompactado excede o limite permitido.")
                names.add(normalized)
            if ext == ".docx" and not {"[Content_Types].xml", "word/document.xml"}.issubset(names):
                raise ValueError("O conteúdo não corresponde a um documento DOCX.")
            if ext == ".xlsx" and not {"[Content_Types].xml", "xl/workbook.xml"}.issubset(names):
                raise ValueError("O conteúdo não corresponde a uma planilha XLSX.")
            if ext == ".odt" and "mimetype" not in names:
                raise ValueError("O conteúdo não corresponde a um documento ODT.")
            if ext == ".ods" and "mimetype" not in names:
                raise ValueError("O conteúdo não corresponde a uma planilha ODS.")
            # Reading every member forces CRC/stream validation without writing to disk.
            for info in infos:
                with archive.open(info, "r") as member:
                    while member.read(64 * 1024):
                        pass
    except ValueError:
        raise
    except (zipfile.BadZipFile, OSError, RuntimeError, EOFError) as exc:
        raise ValueError("O arquivo compactado está inválido ou truncado.") from exc


def _validate_content(ext: str, content: bytes) -> None:
    if ext in IMAGE_EXTENSIONS:
        try:
            from PIL import Image
            with Image.open(BytesIO(content)) as image:
                image.verify()
                detected = image.format
            expected = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".gif": "GIF", ".webp": "WEBP"}[ext]
            if detected != expected:
                raise ValueError("A extensão não corresponde ao formato real da imagem.")
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("O arquivo de imagem não pôde ser validado.") from exc
        return
    if ext in {".zip", ".docx", ".xlsx", ".odt", ".ods"}:
        _validate_archive(content, ext)
        return
    if ext == ".pdf":
        if not content.startswith(b"%PDF-") or b"%%EOF" not in content[-2048:]:
            raise ValueError("O conteúdo não corresponde a um PDF completo.")
        return
    try:
        text = content.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("O conteúdo do arquivo de texto não é UTF-8 válido.") from exc
    if "\x00" in text:
        raise ValueError("O conteúdo do arquivo de texto contém bytes inválidos.")
    if ext == ".json":
        try:
            json.loads(text)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError("O conteúdo não corresponde a JSON válido.") from exc


def validate_upload(name: str, content: bytes) -> dict:
    """Validate one file; the same rules apply to manual uploads and e-mail imports."""
    safe_name = sanitize_original_filename(name)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_MIME_BY_EXTENSION:
        raise ValueError("Tipo de arquivo não permitido. Use PDF, imagens comuns, texto/CSV/JSON, documentos ou ZIP.")
    if not isinstance(content, bytes) or not content:
        raise ValueError("O arquivo está vazio ou inválido.")
    if len(content) > MAX_ATTACHMENT_BYTES:
        raise ValueError("Cada anexo pode ter no máximo 20 MiB (20.971.520 bytes).")
    _validate_content(ext, content)
    is_image = ext in IMAGE_EXTENSIONS
    return {"filename": safe_name, "content": content, "size": len(content), "sha256": hashlib.sha256(content).hexdigest(), "mime_type": ALLOWED_MIME_BY_EXTENSION[ext], "is_image": is_image}


def validate_uploads(files) -> list[dict]:
    """Validate a submission represented by (filename, bytes) pairs and enforce its aggregate cap."""
    uploads = []
    total = 0
    for name, content in files:
        upload = validate_upload(name, content)
        total += upload["size"]
        if total > MAX_SUBMISSION_BYTES:
            raise ValueError(f"O total de anexos por submissão não pode exceder {MAX_SUBMISSION_BYTES // (1024 * 1024)} MiB.")
        uploads.append(upload)
    return uploads


def attachment_root() -> Path:
    configured = os.environ.get("TICKET_ATTACHMENT_DIR", "").strip()
    root = Path(configured).expanduser() if configured else Path(__file__).resolve().parent / "data" / "ticket_attachments"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        root.chmod(0o700)
    except OSError:
        pass
    resolved = root.resolve(strict=True)
    if not resolved.is_dir():
        raise RuntimeError("O diretório configurado para anexos não é um diretório.")
    return resolved


def storage_key_for_digest(digest: str) -> str:
    if not re.fullmatch(r"[a-f0-9]{64}", str(digest or "")):
        raise ValueError("Hash de anexo inválido.")
    return f"{digest}.blob"


def store_blob(content: bytes, digest: str) -> str:
    key = storage_key_for_digest(digest)
    if len(content) > MAX_ATTACHMENT_BYTES or hashlib.sha256(content).hexdigest() != digest:
        raise ValueError("O conteúdo não corresponde ao hash ou excede o limite permitido.")
    root = attachment_root()
    destination = root / key
    fd, temporary_name = tempfile.mkstemp(prefix=".upload-", dir=root)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary_name, destination, follow_symlinks=False)
        except FileExistsError:
            info = destination.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size != len(content):
                raise RuntimeError("O objeto de anexo existente não é válido.") from None
            if hashlib.sha256(destination.read_bytes()).hexdigest() != digest:
                raise RuntimeError("Falha na verificação de integridade do objeto já armazenado.") from None
    except Exception:
        raise
    finally:
        if fd >= 0:
            os.close(fd)
        Path(temporary_name).unlink(missing_ok=True)
    return key


def read_blob(storage_key: str, expected_sha256: str, expected_size: int) -> bytes:
    if not re.fullmatch(r"[a-f0-9]{64}\.blob", str(storage_key or "")) or storage_key != storage_key_for_digest(expected_sha256):
        raise ValueError("Referência de arquivo inválida.")
    root = attachment_root()
    path = root / storage_key
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size != int(expected_size) or info.st_size > MAX_ATTACHMENT_BYTES:
        raise ValueError("O arquivo armazenado não é válido.")
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != expected_sha256:
        raise ValueError("A verificação de integridade SHA-256 do anexo falhou.")
    return content


# client   → anexo enviado junto com uma resposta por e-mail ao solicitante
# received → anexo que chegou do solicitante por e-mail (nunca é enviado sozinho)
# internal → arquivo só do chamado (nunca sai por e-mail)
ATTACHMENT_SCOPES = {"client": "Vai ao cliente", "received": "Recebido do cliente", "internal": "Interno"}
ATTACHMENT_SCOPE_CODES = ("client", "internal", "received")

_SCOPE_COLUMN_SUPPORTED: bool | None = None
_SCOPE_CHECK_SUPPORTED: bool | None = None
_SCOPE_CHECK_NAME = "ticket_attachments_scope_check"
_SCOPE_CHECK_SQL = "CHECK (scope IN ('client','internal','received'))"


def _column_exists(conn, table: str, column: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=%s AND column_name=%s",
        (table, column),
    ).fetchone() is not None


def _row_value(row, index: int, name: str):
    try:
        return row[name]
    except (KeyError, TypeError, IndexError):
        return row[index]


def ensure_attachment_scope_values(conn) -> bool:
    """Make sure ticket_attachments.scope accepts 'received' (idempotent, cached per process).

    - Banco anterior à 1.6.21: a tabela não tem a coluna scope → coluna criada com
      DEFAULT 'internal' (anexos antigos ficam internos, como já eram tratados).
    - Banco 1.6.21–1.6.41: CHECK(scope IN ('client','internal')) → substituído sem
      tocar nas linhas.
    Falhas aqui não interrompem a importação de e-mail: o anexo fica como interno
    (nunca sai ao cliente) e o chamado é gravado normalmente.
    """
    global _SCOPE_CHECK_SUPPORTED, _SCOPE_COLUMN_SUPPORTED
    if _SCOPE_CHECK_SUPPORTED:
        return True
    exists = conn.execute("SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name='ticket_attachments'").fetchone()
    if not exists:
        return False  # tabela ainda não criada: o esquema principal usa o CHECK novo
    if not _column_exists(conn, "ticket_attachments", "scope"):
        conn.execute("ALTER TABLE ticket_attachments ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT 'internal'")
        _SCOPE_COLUMN_SUPPORTED = True
    checks = conn.execute(
        "SELECT c.conname, pg_get_constraintdef(c.oid) AS definition FROM pg_constraint c "
        "JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace "
        "WHERE n.nspname=current_schema() AND t.relname='ticket_attachments' AND c.contype='c' "
        "AND pg_get_constraintdef(c.oid) ILIKE '%%scope%%'"
    ).fetchall()
    definitions = [str(_row_value(row, 1, "definition")) for row in checks]
    if definitions and all("'received'" in definition for definition in definitions):
        _SCOPE_CHECK_SUPPORTED = True
        return True
    for row in checks:
        conn.execute(psycopg_sql.SQL("ALTER TABLE ticket_attachments DROP CONSTRAINT {}").format(psycopg_sql.Identifier(str(_row_value(row, 0, "conname")))))
    conn.execute(f"ALTER TABLE ticket_attachments ADD CONSTRAINT {_SCOPE_CHECK_NAME} {_SCOPE_CHECK_SQL}")
    _SCOPE_CHECK_SUPPORTED = True
    _SCOPE_COLUMN_SUPPORTED = True
    return True


def ticket_attachment_scope_supported(conn) -> bool:
    """True when ticket_attachments.scope exists (bancos criados antes da 1.6.21).

    O esquema novo já cria a coluna. Sem script de migração, bancos antigos
    continuam funcionando com todos os anexos tratados como internos.
    """
    global _SCOPE_COLUMN_SUPPORTED
    if _SCOPE_COLUMN_SUPPORTED is None:
        try:
            row = conn.execute(
                "SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='ticket_attachments' AND column_name='scope'"
            ).fetchone()
            _SCOPE_COLUMN_SUPPORTED = row is not None
        except Exception:
            _SCOPE_COLUMN_SUPPORTED = False
    return bool(_SCOPE_COLUMN_SUPPORTED)


def normalize_attachment_scope(scope: Any) -> str:
    """Only 'client', 'received' or 'internal'; anything else stays internal (never sent by e-mail)."""
    value = str(scope or "").strip().lower()
    return value if value in ATTACHMENT_SCOPES else "internal"


def attachment_scope_label(scope: Any) -> str:
    return ATTACHMENT_SCOPES[normalize_attachment_scope(scope)]


def persist_attachment(conn, ticket_id: int, upload: dict, username: str, scope: str = "internal", keep_existing_scope: bool = False) -> tuple[bool, int | None]:
    """Store bytes outside PG and link metadata in the caller's transaction.

    scope='client' marks files that may be sent with a reply e-mail; 'internal' files
    stay in the ticket only.

    keep_existing_scope=True (importação de anexos recebidos por e-mail): se o mesmo
    arquivo já está no chamado, nada muda. Sem isso, um PDF interno do técnico que o
    cliente devolve por e-mail passaria a "Recebido do cliente" (ou um "Vai ao
    cliente" viraria "Recebido"), com o nome de quem enviou originalmente. A troca de
    marcação vale só para ações do operador (upload pela tela).
    """
    scope = normalize_attachment_scope(scope)
    storage_key = store_blob(upload["content"], upload["sha256"])
    conn.execute(
        "INSERT INTO ticket_attachment_objects(sha256,storage_key,byte_size,mime_type,is_image) VALUES(%s,%s,%s,%s,%s) ON CONFLICT(sha256) DO NOTHING",
        (upload["sha256"], storage_key, upload["size"], upload["mime_type"], upload["is_image"]),
    )
    obj = conn.execute("SELECT id,storage_key,byte_size,mime_type FROM ticket_attachment_objects WHERE sha256=%s", (upload["sha256"],)).fetchone()
    if not obj or obj["storage_key"] != storage_key or int(obj["byte_size"]) != upload["size"]:
        raise RuntimeError("Metadados do objeto não correspondem ao arquivo enviado.")
    if ticket_attachment_scope_supported(conn):
        if keep_existing_scope:
            conflict = "DO NOTHING"
        else:
            conflict = "DO UPDATE SET scope=EXCLUDED.scope WHERE ticket_attachments.scope<>EXCLUDED.scope"
        row = conn.execute(
            "INSERT INTO ticket_attachments(ticket_id,object_id,original_filename,uploaded_by,scope) VALUES(%s,%s,%s,%s,%s) ON CONFLICT(ticket_id,object_id) " + conflict + " RETURNING id,scope",
            (int(ticket_id), int(obj["id"]), upload["filename"], str(username)[:200], scope),
        ).fetchone()
    else:
        row = conn.execute(
            "INSERT INTO ticket_attachments(ticket_id,object_id,original_filename,uploaded_by) VALUES(%s,%s,%s,%s) ON CONFLICT(ticket_id,object_id) DO NOTHING RETURNING id",
            (int(ticket_id), int(obj["id"]), upload["filename"], str(username)[:200]),
        ).fetchone()
        if row:
            row = dict(row, scope="internal")
    # Same file re-sent with another scope: the row comes back only when the scope changed.
    if row and str(row["scope"]) != scope:
        return True, int(row["id"])
    return bool(row), int(row["id"]) if row else None


def collect_orphaned_objects(conn) -> list[str]:
    """Delete metadata for objects orphaned for >24h; caller removes returned blobs after commit."""
    global _GC_LAST_RUN
    now = time.monotonic()
    if now - _GC_LAST_RUN < 86400:
        return []
    rows = conn.execute("DELETE FROM ticket_attachment_objects o WHERE o.created_at < CURRENT_TIMESTAMP - INTERVAL '1 day' AND NOT EXISTS (SELECT 1 FROM ticket_attachments a WHERE a.object_id=o.id) RETURNING o.storage_key").fetchall()
    _GC_LAST_RUN = now
    return [str(row["storage_key"]) for row in rows]


def remove_blob(storage_key: str) -> None:
    if not re.fullmatch(r"[a-f0-9]{64}\.blob", str(storage_key or "")):
        return
    path = attachment_root() / storage_key
    try:
        if stat.S_ISREG(path.lstat().st_mode):
            path.unlink(missing_ok=True)
    except FileNotFoundError:
        pass
