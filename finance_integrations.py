# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from __future__ import annotations

import base64
import html
import re
import smtplib
import ssl
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from email.message import EmailMessage
from email.utils import formataddr
from typing import Any

MAX_OFX_BYTES = 10 * 1024 * 1024
# Defensive cap on unique transactions returned by one import. Larger statements
# must be split by the caller; 50,000 is ample for typical statements while
# bounding parser memory and the response payload.
MAX_OFX_TRANSACTIONS = 50_000
MAX_SIGNATURE_IMAGE_BYTES = 4 * 1024 * 1024

# Modos de autenticação SMTP oferecidos em "Envios por e-mail" (Email do sistema).
# Os modos OAuth2 de provedor trazem servidor, porta, TLS, endpoint de token e
# escopo padrão; o administrador informa apenas client ID/secret e refresh token.
SMTP_AUTH_PRESETS: dict[str, dict[str, Any]] = {
    "password": {
        "label": "Senha/token de aplicativo",
        "auth_mode": "password",
        "host": "", "port": 587, "security": "starttls",
        "token_url": "", "scope": "", "configuration_name": "",
        "help": "Use a senha SMTP do provedor ou uma senha de aplicativo gerada por ele.",
    },
    "oauth2": {
        "label": "OAuth2 genérico",
        "auth_mode": "oauth2",
        "host": "", "port": 587, "security": "starttls",
        "token_url": "", "scope": "", "configuration_name": "",
        "help": "Informe endpoint HTTPS compatível com grant_type=refresh_token (XOAUTH2) e o escopo exigido.",
    },
    "microsoft365": {
        "label": "Microsoft 365 (OAuth2)",
        "auth_mode": "oauth2",
        "host": "smtp.office365.com", "port": 587, "security": "starttls",
        "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "scope": "https://outlook.office.com/SMTP.Send offline_access",
        "configuration_name": "Microsoft 365",
        "help": (
            "Microsoft Entra ID: registre um aplicativo, crie um segredo de cliente e adicione a permissão "
            "delegada SMTP.Send (Microsoft Graph). Autorize a conta com o escopo "
            "https://outlook.office.com/SMTP.Send offline_access para obter o refresh token. "
            "A caixa precisa ter SMTP AUTH habilitado (Microsoft 365 admin > Configurações > Aplicativos de e-mail)."
        ),
    },
    "google": {
        "label": "Google (OAuth2)",
        "auth_mode": "oauth2",
        "host": "smtp.gmail.com", "port": 587, "security": "starttls",
        "token_url": "https://oauth2.googleapis.com/token",
        "scope": "https://mail.google.com/ offline_access",
        "configuration_name": "Google Workspace",
        "help": (
            "Google Cloud Console: crie um cliente OAuth (aplicativo da Web ou de computador) e autorize a conta "
            "com o escopo https://mail.google.com/ offline_access para obter o refresh token. "
            "Para Workspace, publique o app ou inclua a conta como usuário de teste."
        ),
    },
}
SMTP_AUTH_DEFAULT = "password"
SMTP_AUTH_ORDER = ("password", "oauth2", "microsoft365", "google")


def smtp_auth_preset(provider: str | None) -> dict[str, Any]:
    """Return a copy of the preset for a provider key, falling back to the default mode."""
    return dict(SMTP_AUTH_PRESETS.get(str(provider or ""), SMTP_AUTH_PRESETS[SMTP_AUTH_DEFAULT]))


def smtp_auth_provider_from_config(config: dict[str, Any] | None) -> str:
    """Resolve the selector value for a saved configuration."""
    config = config or {}
    saved = str(config.get("smtp_provider") or "").strip()
    if saved in SMTP_AUTH_PRESETS:
        return saved
    return "oauth2" if str(config.get("smtp_auth_mode") or "").lower() == "oauth2" else SMTP_AUTH_DEFAULT


def validate_signature_image(data: bytes, declared_mime: str = "") -> tuple[str, str]:
    """Accept real raster image payloads only; never trust the uploaded MIME type."""
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_SIGNATURE_IMAGE_BYTES:
        raise ValueError("A imagem da assinatura deve ter até 4 MiB.")
    formats = {"PNG": ("image/png", "png"), "JPEG": ("image/jpeg", "jpg"), "GIF": ("image/gif", "gif"), "WEBP": ("image/webp", "webp")}
    try:
        from PIL import Image
        import io
        with Image.open(io.BytesIO(bytes(data))) as image:
            kind = image.format
            image.verify()
    except Exception as exc:
        raise ValueError("Formato de imagem inválido; SVG e HTML não são permitidos.") from exc
    if kind not in formats:
        raise ValueError("Formato de imagem inválido; SVG e HTML não são permitidos.")
    mime, extension = formats[kind]
    if declared_mime and declared_mime.lower().split(";", 1)[0].strip() not in {mime, "application/octet-stream"}:
        raise ValueError("O tipo MIME declarado não corresponde à imagem enviada.")
    return mime, extension


def render_signature_html(signature: dict | None) -> tuple[str, tuple[str, bytes] | None]:
    """Render signature fields with HTML escaping and optional CID image."""
    if not signature:
        return "", None
    values = [signature.get(key, "") for key in ("name", "title", "organization", "phone", "email", "text")]
    content = "<br>".join(html.escape(str(value or ""), quote=True) for value in values if value)
    inline = None
    encoded = signature.get("image_data")
    if encoded:
        try:
            raw = base64.b64decode(encoded, validate=True) if isinstance(encoded, str) else bytes(encoded)
            mime, _ = validate_signature_image(raw, signature.get("image_mime", ""))
        except (ValueError, TypeError) as exc:
            raise ValueError("Imagem da assinatura inválida.") from exc
        content += '<br><img alt="Assinatura" src="cid:signature-image">'
        inline = (mime, raw)
    return (f'<div style="font-family:Arial,sans-serif">{content}</div>' if content else ""), inline


def _decode_ofx(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("O arquivo OFX precisa ser enviado como bytes.")
    if len(data) > MAX_OFX_BYTES:
        raise ValueError("O arquivo OFX excede o limite de 10 MB.")
    for encoding in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            return bytes(data).decode(encoding)
        except UnicodeDecodeError:
            continue
    raise ValueError("Não foi possível ler a codificação do OFX.")


def _ofx_tag(block: str, name: str) -> str:
    match = re.search(rf"(?is)<{re.escape(name)}(?:\s[^>]*)?>([^<\r\n]*)", block)
    return re.sub(r"[\x00-\x1f\x7f]", "", match.group(1)).strip() if match else ""


def _ofx_date(value: str) -> str:
    digits = re.sub(r"\D", "", value or "")
    if len(digits) < 8:
        raise ValueError("O OFX contém uma transação sem data válida.")
    year, month, day = int(digits[:4]), int(digits[4:6]), int(digits[6:8])
    from datetime import date

    try:
        return date(year, month, day).isoformat()
    except ValueError as exc:
        raise ValueError("O OFX contém uma transação com data inválida.") from exc


def parse_ofx(data: bytes) -> dict[str, Any]:
    """Parse OFX 1.x SGML or OFX 2.x XML transactions without storing raw account data."""
    text = _decode_ofx(data)
    block_pattern = re.compile(r"(?is)<STMTTRN(?:\s[^>]*)?>(.*?)(?=<STMTTRN(?:\s|>)|</BANKTRANLIST|</STMTRS|</CCSTMTRS|\Z)")
    blocks = block_pattern.finditer(text)
    transactions = []
    seen_ids: set[str] = set()
    found_block = False
    for match in blocks:
        found_block = True
        block = match.group(1)
        fitid = _ofx_tag(block, "FITID")
        if not fitid:
            raise ValueError("Há transação sem FITID; não é seguro evitar importação duplicada.")
        if fitid in seen_ids:
            continue
        if len(seen_ids) >= MAX_OFX_TRANSACTIONS:
            raise ValueError(f"O OFX excede o limite de {MAX_OFX_TRANSACTIONS:,} transações únicas por importação.")
        seen_ids.add(fitid)
        raw_amount = _ofx_tag(block, "TRNAMT").replace(",", ".")
        try:
            amount = Decimal(raw_amount).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        except (InvalidOperation, ValueError) as exc:
            raise ValueError("O OFX contém valor de transação inválido.") from exc
        if not amount.is_finite():
            raise ValueError("O OFX contém valor de transação inválido.")
        posted = _ofx_tag(block, "DTPOSTED") or _ofx_tag(block, "DTUSER")
        description = " · ".join(x for x in (_ofx_tag(block, "NAME"), _ofx_tag(block, "MEMO")) if x)
        description = description[:500] or _ofx_tag(block, "TRNTYPE") or "Transação importada"
        transactions.append({
            "fitid": fitid[:200],
            "date": _ofx_date(posted),
            "amount": float(amount),
            "entry_type": "entrada" if amount >= 0 else "saida",
            "description": description,
            "transaction_type": _ofx_tag(block, "TRNTYPE")[:40],
        })
    if not found_block:
        raise ValueError("Nenhuma transação STMTTRN foi encontrada no OFX.")
    if not transactions:
        raise ValueError("O arquivo OFX não contém transações para importar.")
    return {"transactions": transactions, "count": len(transactions)}


def _fetch_oauth_access_token(config: dict[str, str], timeout: int = 20) -> str:
    token_url = (config.get("oauth_token_url") or "").strip()
    parsed = urllib.parse.urlparse(token_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("O endereço do token OAuth2 deve usar HTTPS.")
    payload = {
        "grant_type": "refresh_token",
        "refresh_token": config.get("oauth_refresh_token", ""),
        "client_id": config.get("oauth_client_id", ""),
        "client_secret": config.get("oauth_client_secret", ""),
    }
    if config.get("oauth_scope"):
        payload["scope"] = config["oauth_scope"]
    request = urllib.request.Request(
        token_url,
        data=urllib.parse.urlencode(payload).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=ssl.create_default_context()) as response:
            import json
            result = json.loads(response.read(256 * 1024).decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("Não foi possível obter token OAuth2 para o servidor de e-mail.") from exc
    token = str(result.get("access_token", "")).strip() if isinstance(result, dict) else ""
    if not token:
        raise RuntimeError("O servidor OAuth2 não retornou um token de acesso.")
    return token


def smtp_failure_detail(exc: BaseException, limit: int = 220) -> str:
    """Short, single-line reason for an SMTP failure (no credentials, no passwords)."""
    text = ""
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        codes = sorted({int(code) for code, _ in exc.recipients.values()}) if isinstance(getattr(exc, "recipients", None), dict) else []
        text = "o servidor recusou o destinatário" + (f" (código {codes[0]})" if codes else "")
    elif isinstance(exc, smtplib.SMTPSenderRefused):
        text = f"o servidor recusou o remetente (código {exc.smtp_code})"
    elif isinstance(exc, smtplib.SMTPDataError):
        text = f"o servidor recusou a mensagem (código {exc.smtp_code})"
    elif isinstance(exc, smtplib.SMTPConnectError):
        text = f"o servidor recusou a conexão (código {exc.smtp_code})"
    else:
        text = str(exc or "")
    text = re.sub(r"[\r\n\t]+", " ", text).strip()
    text = re.sub(r"(?i)(pass(word)?|token|bearer)\s*[:=]\s*\S+", r"\1: ***", text)
    return text[:limit] or "erro desconhecido"


def validate_configured_email(config: dict[str, str], timeout: int = 20) -> None:
    """Connect and authenticate using SMTP settings without sending any message."""
    host = (config.get("smtp_host") or "").strip()
    sender = (config.get("from_email") or config.get("smtp_username") or "").strip()
    username = (config.get("smtp_username") or sender).strip()
    try:
        port = int(config.get("smtp_port", "587"))
    except (TypeError, ValueError) as exc:
        raise ValueError("A porta SMTP precisa ser numérica.") from exc
    if not host or not sender or not username or not 1 <= port <= 65535:
        raise ValueError("Configure host, porta e conta de e-mail válidos.")
    mode = (config.get("smtp_auth_mode") or "password").strip().lower()
    if mode == "password" and not config.get("smtp_password"):
        raise ValueError("Configure uma senha ou token de aplicativo SMTP.")
    if mode == "oauth2" and not all(config.get(key) for key in ("oauth_token_url", "oauth_client_id", "oauth_client_secret", "oauth_refresh_token")):
        raise ValueError("Informe URL do token, client ID/secret e refresh token OAuth2.")
    if mode not in {"password", "oauth2"}:
        raise ValueError("O modo de autenticação SMTP não é reconhecido.")
    use_ssl = str(config.get("smtp_security", "starttls")).lower() == "ssl"
    context = ssl.create_default_context()
    client = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) if use_ssl else smtplib.SMTP(host, port, timeout=timeout)
    try:
        client.ehlo()
        if not use_ssl:
            client.starttls(context=context)
            client.ehlo()
        if mode == "oauth2":
            access_token = _fetch_oauth_access_token(config, timeout)
            xoauth = f"user={username}\x01auth=Bearer {access_token}\x01\x01"
            encoded = base64.b64encode(xoauth.encode("utf-8")).decode("ascii")
            code, _ = client.docmd("AUTH", "XOAUTH2 " + encoded)
            if code not in (235, 503):
                raise RuntimeError("O servidor SMTP recusou a autenticação OAuth2.")
        elif mode == "password":
            client.login(username, config["smtp_password"])
        code, _ = client.noop()
        if int(code) >= 400:
            raise RuntimeError("O servidor SMTP recusou a validação da conexão.")
    except smtplib.SMTPAuthenticationError as exc:
        raise RuntimeError("O servidor SMTP recusou as credenciais configuradas.") from exc
    except (smtplib.SMTPException, OSError) as exc:
        raise RuntimeError("Não foi possível validar a conexão com o servidor SMTP.") from exc
    finally:
        try:
            client.quit()
        except Exception:
            pass


def send_configured_email(config: dict[str, str], recipient: str, subject: str, body: str, timeout: int = 20, attachments: list[tuple[str, str, bytes]] | None = None, signature: dict | None = None) -> None:
    """Send one message via SMTP with TLS and password/app-token or OAuth2 XOAUTH2."""
    host = (config.get("smtp_host") or "").strip()
    sender = (config.get("from_email") or config.get("smtp_username") or "").strip()
    username = (config.get("smtp_username") or sender).strip()
    recipient = (recipient or "").strip()
    try:
        port = int(config.get("smtp_port", "587"))
    except (TypeError, ValueError) as exc:
        raise ValueError("A porta SMTP precisa ser numérica.") from exc
    if not host or not sender or not username or not recipient or not (1 <= port <= 65535):
        raise ValueError("Configure host, porta, conta de e-mail e destinatário válidos.")
    mode = (config.get("smtp_auth_mode") or "password").strip().lower()
    use_ssl = str(config.get("smtp_security", "starttls")).lower() == "ssl"
    message = EmailMessage()
    sender_name = re.sub(r"[\r\n]+", " ", str(config.get("sender_name") or "")).strip()[:160]
    message["From"] = formataddr((sender_name, sender)) if sender_name else sender
    message["To"] = recipient
    message["Subject"] = re.sub(r"[\r\n]+", " ", str(subject or ""))[:200]
    plain_body = str(body or "")[:10000]
    html_body, inline_image = render_signature_html(signature)
    message.set_content(plain_body)
    if html_body:
        safe_body_html = html.escape(plain_body, quote=True).replace("\n", "<br>")
        message.add_alternative(f"<div>{safe_body_html}</div><br>{html_body}", subtype="html")
        if inline_image:
            mime, raw = inline_image
            message.get_payload()[-1].add_related(raw, maintype=mime.split("/", 1)[0], subtype=mime.split("/", 1)[1], cid="<signature-image>", filename="signature-image")
    if attachments:
        if len(attachments) > 5:
            raise ValueError("O envio aceita até cinco anexos por e-mail.")
        total_bytes = 0
        for filename, content_type, data in attachments:
            if not isinstance(data, (bytes, bytearray)):
                raise ValueError("Os anexos SMTP precisam ser fornecidos como bytes.")
            attachment_bytes = bytes(data)
            total_bytes += len(attachment_bytes)
            if total_bytes > 12 * 1024 * 1024:
                raise ValueError("O tamanho total dos anexos excede 12 MB.")
            try:
                maintype, subtype = str(content_type).split("/", 1)
            except ValueError as exc:
                raise ValueError("O tipo de conteúdo do anexo é inválido.") from exc
            safe_filename = re.sub(r"[^A-Za-z0-9._-]", "_", str(filename or "anexo"))[:150] or "anexo"
            message.add_attachment(attachment_bytes, maintype=maintype, subtype=subtype, filename=safe_filename)
    context = ssl.create_default_context()
    client = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) if use_ssl else smtplib.SMTP(host, port, timeout=timeout)
    try:
        client.ehlo()
        if not use_ssl:
            client.starttls(context=context)
            client.ehlo()
        if mode == "oauth2":
            access_token = _fetch_oauth_access_token(config, timeout)
            xoauth = f"user={username}\x01auth=Bearer {access_token}\x01\x01"
            encoded = base64.b64encode(xoauth.encode("utf-8")).decode("ascii")
            code, response = client.docmd("AUTH", "XOAUTH2 " + encoded)
            if code not in (235, 503):
                raise RuntimeError("O servidor SMTP recusou a autenticação OAuth2.")
        elif mode == "password":
            password = config.get("smtp_password", "")
            if not password:
                raise ValueError("Configure uma senha ou token de aplicativo SMTP.")
            client.login(username, password)
        else:
            raise ValueError("O modo de autenticação SMTP não é reconhecido.")
        client.send_message(message)
    except smtplib.SMTPAuthenticationError as exc:
        raise RuntimeError("O servidor SMTP recusou as credenciais configuradas.") from exc
    except (smtplib.SMTPException, OSError) as exc:
        raise RuntimeError("Não foi possível enviar a mensagem pelo servidor SMTP: " + smtp_failure_detail(exc)) from exc
    finally:
        try:
            client.quit()
        except Exception:
            pass
