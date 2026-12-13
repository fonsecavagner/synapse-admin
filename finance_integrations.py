from __future__ import annotations

import base64
import re
import smtplib
import ssl
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from email.message import EmailMessage
from typing import Any

MAX_OFX_BYTES = 10 * 1024 * 1024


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
    blocks = re.findall(r"(?is)<STMTTRN(?:\s[^>]*)?>(.*?)(?=<STMTTRN(?:\s|>)|</BANKTRANLIST|</STMTRS|</CCSTMTRS|\Z)", text)
    if not blocks:
        raise ValueError("Nenhuma transação STMTTRN foi encontrada no OFX.")
    transactions = []
    seen_ids: set[str] = set()
    for block in blocks:
        fitid = _ofx_tag(block, "FITID")
        if not fitid:
            raise ValueError("Há transação sem FITID; não é seguro evitar importação duplicada.")
        if fitid in seen_ids:
            continue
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


def send_configured_email(config: dict[str, str], recipient: str, subject: str, body: str, timeout: int = 20, attachments: list[tuple[str, str, bytes]] | None = None) -> None:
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
        raise ValueError("Configure host, porta, remetente, usuário e destinatário SMTP válidos.")
    mode = (config.get("smtp_auth_mode") or "password").strip().lower()
    use_ssl = str(config.get("smtp_security", "starttls")).lower() == "ssl"
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject[:200]
    message.set_content(body[:10000])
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
        raise RuntimeError("Não foi possível enviar a mensagem pelo servidor SMTP.") from exc
    finally:
        try:
            client.quit()
        except Exception:
            pass
