"""Utilities for deterministic client-domain triage and read-only IMAP intake."""
from __future__ import annotations

import email
import hashlib
import html
import imaplib
import ipaddress
import re
import ssl
from email import policy
from email.utils import parseaddr
from urllib.parse import urlsplit

from finance_integrations import _fetch_oauth_access_token

MAX_MESSAGE_BYTES = 1_000_000
MAX_BODY_CHARS = 8_000
MAX_EMAILS_PER_SYNC = 100


def normalize_domain(value: str) -> str:
    raw = (value or "").strip().lower().rstrip(".")
    if raw.startswith("@"):
        raw = raw[1:]
    if not raw or len(raw) > 253 or any(ch.isspace() for ch in raw) or any(ch in raw for ch in "/:@"):
        raise ValueError(f"Domínio inválido: {value!r}")
    try:
        ascii_domain = raw.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Domínio inválido: {value!r}") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels):
        raise ValueError(f"Domínio inválido: {value!r}")
    return ascii_domain


def normalize_client_domains(value: str) -> list[str]:
    domains = []
    for candidate in re.split(r"[\s,;]+", (value or "").strip()):
        if candidate:
            normalized = normalize_domain(candidate)
            if normalized not in domains:
                domains.append(normalized)
    if len(domains) > 50:
        raise ValueError("Cada cliente pode cadastrar no máximo 50 domínios.")
    return domains


def sender_domain(address: str) -> str:
    _, parsed = parseaddr(address or "")
    if parsed.count("@") != 1:
        return ""
    try:
        return normalize_domain(parsed.rsplit("@", 1)[1])
    except ValueError:
        return ""


def match_client_domain(sender: str, clients: list[dict]) -> tuple[int | None, str]:
    domain = sender_domain(sender)
    if not domain:
        return None, "Sem categorização"
    matched_ids = set()
    for client in clients:
        for configured in client.get("domains", []):
            try:
                normalized = normalize_domain(configured)
            except ValueError:
                continue
            if domain == normalized or domain.endswith("." + normalized):
                matched_ids.add(int(client["id"]))
    if len(matched_ids) == 1:
        return next(iter(matched_ids)), "Automática por domínio"
    if len(matched_ids) > 1:
        return None, "Ambígua"
    return None, "Sem categorização"


def _safe_message_id(value, *, limit=500) -> str:
    """Accept one bounded RFC-style message identifier; reject header injection/noise."""
    raw = str(value or "").strip()
    if len(raw) > limit or any(ord(ch) < 33 or ord(ch) > 126 for ch in raw):
        return ""
    match = re.fullmatch(r"<?([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,250}@[A-Za-z0-9.-]{1,240})>?", raw)
    if not match:
        return ""
    return "<" + match.group(1) + ">"


def persist_incoming_tickets(conn, messages: list[dict], mailbox_key: str, clients: list[dict], timestamp: str, actor: str, audit_callback, movement_audit_callback=None) -> dict:
    """Persist parsed email as tickets in the caller's transaction; do not expose message bodies to audit."""
    if len(messages) > MAX_EMAILS_PER_SYNC:
        raise ValueError(f"A sincronização aceita no máximo {MAX_EMAILS_PER_SYNC} mensagens por execução.")
    created = duplicates = moved = 0
    created_tickets = []
    movements = []
    history_columns = {row[1] for row in conn.execute("PRAGMA table_info(ticket_history)")}
    has_entry_kind = "entry_kind" in history_columns
    ticket_columns = {row[1] for row in conn.execute("PRAGMA table_info(tickets)")}
    has_updated_at = "updated_at" in ticket_columns
    for message in messages:
        message_id = _safe_message_id(message.get("message_id"), limit=500) or str(message.get("message_id", "")).strip()
        if not message_id:
            raise ValueError("Mensagem sem identificador para deduplicação.")
        if conn.execute("SELECT 1 FROM ticket_email_messages WHERE mailbox_key=? AND message_id=?", (mailbox_key, message_id)).fetchone():
            duplicates += 1
            continue
        # Only identifiers already indexed in this mailbox can establish a thread.
        ancestors = []
        candidate_ids = []
        in_reply_to = _safe_message_id(message.get("in_reply_to"))
        if in_reply_to:
            candidate_ids.append(in_reply_to)
        refs = message.get("references", [])
        if isinstance(refs, (list, tuple)):
            candidate_ids.extend(_safe_message_id(item) for item in refs[:20])
        elif isinstance(refs, str):
            candidate_ids.extend(_safe_message_id(item) for item in re.findall(r"<[^<>\s]{1,500}>", refs)[:20])
        for candidate in dict.fromkeys(item for item in candidate_ids if item):
            row = conn.execute("SELECT ticket_id FROM ticket_email_messages WHERE mailbox_key=? AND message_id=?", (mailbox_key, candidate)).fetchone()
            if row:
                ancestors.append(int(row[0]))
        ancestor_tickets = set(ancestors)
        if len(ancestor_tickets) == 1:
            ticket_id = next(iter(ancestor_tickets))
            body = str(message.get("body", ""))[:MAX_BODY_CHARS]
            conn.execute("INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id,received_at) VALUES(?,?,?,?)", (mailbox_key, message_id[:500], ticket_id, timestamp))
            if has_entry_kind:
                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Comentário','',?,?,?,'comment')", (ticket_id, body, actor, timestamp))
            else:
                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at) VALUES(?,'Comentário','',?,?,?)", (ticket_id, body, actor, timestamp))
            if has_updated_at:
                # Preserva status, resolved_at e arquivamento; atualiza apenas a marca de movimentação.
                conn.execute("UPDATE tickets SET updated_at=? WHERE id=?", (timestamp, ticket_id))
            mid_hash = hashlib.sha256(message_id.encode("utf-8")).hexdigest()[:16]
            if movement_audit_callback:
                movement_audit_callback(ticket_id, mid_hash, len(body))
            movements.append({"ticket_id": ticket_id})
            moved += 1
            continue
        client_id, categorization = match_client_domain(message.get("sender_email", ""), clients)
        ancestry_conflict = len(ancestor_tickets) > 1
        if ancestry_conflict:
            client_id, categorization = None, "Ambígua"
        subject = str(message.get("subject", "(sem assunto)")).strip()[:200] or "(sem assunto)"
        body = str(message.get("body", ""))[:MAX_BODY_CHARS]
        ticket = conn.execute("""INSERT INTO tickets(client_id,requester_name,requester_email,subject,description,status,priority,source,categorization,categorization_note,created_by,created_at,updated_at)
            VALUES(?,?,?,?,?,'Novo','Normal','E-mail',?,?,?, ?,?)""", (client_id, str(message.get("sender_name", ""))[:200], str(message.get("sender_email", ""))[:320], subject, body, categorization, "Conflito entre chamados ancestrais indexados." if ancestry_conflict else "Correspondência ambígua entre domínios cadastrados." if categorization == "Ambígua" else "", "email", timestamp, timestamp))
        ticket_id = ticket.lastrowid
        conn.execute("INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id,received_at) VALUES(?,?,?,?)", (mailbox_key, message_id[:500], ticket_id, timestamp))
        if has_entry_kind:
            conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Criação','',?,?,?,'system')", (ticket_id, f"Chamado recebido por e-mail; categorização: {categorization}", actor, timestamp))
        else:
            conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at) VALUES(?,'Criação','',?,?,?)", (ticket_id, f"Chamado recebido por e-mail; categorização: {categorization}", actor, timestamp))
        audit_callback(ticket_id, client_id, categorization, hashlib.sha256(message_id.encode("utf-8")).hexdigest()[:16])
        created_tickets.append({"ticket_id": ticket_id})
        created += 1
    return {"created": created, "duplicates": duplicates, "tickets": created_tickets, "movements": movements, "moved": moved}


def _decode_part(part) -> str:
    try:
        value = part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        value = payload.decode(charset, errors="replace")
    return str(value or "")


def _message_body(message) -> str:
    part = message.get_body(preferencelist=("plain", "html")) if message.is_multipart() else message
    if part is None or part.get_content_type() not in ("text/plain", "text/html"):
        return ""
    text = _decode_part(part)
    if part.get_content_type() == "text/html":
        text = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", text)
        text = re.sub(r"(?s)<[^>]*>", " ", text)
        text = html.unescape(text)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()[:MAX_BODY_CHARS]


def parse_email(raw: bytes) -> dict:
    if not raw or len(raw) > MAX_MESSAGE_BYTES:
        raise ValueError("Mensagem vazia ou maior que o limite de 1 MB.")
    message = email.message_from_bytes(raw, policy=policy.default)
    sender_name, sender_address = parseaddr(str(message.get("From", "")))
    subject = str(message.get("Subject", "")).strip()[:200] or "(sem assunto)"
    message_id = _safe_message_id(message.get("Message-ID", ""), limit=500)
    if not message_id:
        import hashlib
        message_id = "sha256:" + hashlib.sha256(raw).hexdigest()
    in_reply_to = _safe_message_id(message.get("In-Reply-To", ""))
    references = []
    for raw_id in re.findall(r"<[^<>\s]{1,500}>", str(message.get("References", "")))[:20]:
        parsed_id = _safe_message_id(raw_id)
        if parsed_id and parsed_id not in references:
            references.append(parsed_id)
    return {
        "message_id": message_id,
        "in_reply_to": in_reply_to,
        "references": references,
        "sender_name": sender_name[:200],
        "sender_email": sender_address[:320],
        "subject": subject,
        "body": _message_body(message),
    }


def _oauth_config(config: dict) -> dict[str, str]:
    return {
        "oauth_token_url": config.get("token_url", ""),
        "oauth_client_id": config.get("client_id", ""),
        "oauth_client_secret": config.get("client_secret", ""),
        "oauth_refresh_token": config.get("refresh_token", ""),
        "oauth_scope": config.get("oauth_scope", ""),
    }


def validate_mailbox_settings(config: dict, *, require_credentials: bool = False) -> None:
    """Validate saved IMAP settings locally; never contacts the provider."""
    provider = str(config.get("provider", "Conta comum de e-mail")).strip()
    mode = str(config.get("auth_mode", "password")).strip().lower()
    supported = {"Conta comum de e-mail": "password", "Google": "oauth2", "Microsoft 365": "oauth2", "OAuth2 genérico": "oauth2"}
    if provider not in supported or mode != supported[provider]:
        raise ValueError("Selecione um provedor e um tipo de autenticação compatíveis.")
    host = str(config.get("host", "")).strip().rstrip(".")
    username = str(config.get("username", "")).strip()
    folder = str(config.get("folder", "INBOX")).strip() or "INBOX"
    try:
        port = int(config.get("port", 993))
    except (TypeError, ValueError) as exc:
        raise ValueError("A porta IMAP precisa ser numérica.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("A porta IMAP deve estar entre 1 e 65535.")
    if host:
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            if any(ch in host for ch in "/:@?#") or any(ch.isspace() or ord(ch) < 32 for ch in host):
                raise ValueError("Informe somente o nome do servidor IMAP, sem URL ou caminho.")
            try:
                ascii_host = host.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise ValueError("O nome do servidor IMAP não é válido.") from exc
            labels = ascii_host.split(".")
            if len(labels) < 2 or any(not label or len(label) > 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label) for label in labels):
                raise ValueError("O nome do servidor IMAP não é válido.")
    if len(username) > 320 or any(ord(ch) < 32 for ch in username):
        raise ValueError("O usuário da caixa IMAP não é válido.")
    if len(folder) > 200 or any(ord(ch) < 32 for ch in folder):
        raise ValueError("O nome da pasta IMAP não é válido.")
    if require_credentials and (not host or not username):
        raise ValueError("Informe servidor IMAP e endereço/usuário da caixa.")
    if provider == "Google" and host and host.casefold() != "imap.gmail.com":
        raise ValueError("Para Google, o servidor IMAP deve ser imap.gmail.com.")
    if provider == "Microsoft 365" and host and host.casefold() != "outlook.office365.com":
        raise ValueError("Para Microsoft 365, o servidor IMAP deve ser outlook.office365.com.")

    if mode == "password":
        password = str(config.get("password", ""))
        if require_credentials and not password:
            raise ValueError("Informe uma senha ou token de aplicativo para a conta de e-mail.")
        return

    token_url = str(config.get("token_url", "")).strip()
    client_id = str(config.get("client_id", "")).strip()
    client_secret = str(config.get("client_secret", ""))
    refresh_token = str(config.get("refresh_token", ""))
    scope = str(config.get("oauth_scope", "")).strip()
    if require_credentials and not all((token_url, client_id, client_secret, refresh_token, scope)):
        raise ValueError("Para OAuth2, informe URL do token, client ID/segredo, refresh token e escopo.")
    parsed = None
    if token_url:
        try:
            parsed = urlsplit(token_url)
            valid_url = parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password and not parsed.fragment
        except ValueError:
            valid_url = False
        if not valid_url:
            raise ValueError("A URL do token OAuth2 deve usar HTTPS e não pode conter usuário, senha ou fragmento.")
        scope_tokens = set(scope.split())
        if provider == "Google" and (parsed.hostname.casefold() != "oauth2.googleapis.com" or parsed.path != "/token"):
            raise ValueError("Confira o endpoint e o escopo IMAP OAuth2 do Google.")
    scope_tokens = set(scope.split())
    if provider == "Google" and scope and "https://mail.google.com/" not in scope_tokens:
        raise ValueError("O escopo do Google deve incluir https://mail.google.com/.")
    if provider == "Microsoft 365" and token_url:
        assert parsed is not None
        tenant_path = re.fullmatch(r"/(?:common|organizations|consumers|[0-9a-fA-F-]{36})/oauth2/v2\.0/token", parsed.path)
        if parsed.hostname.casefold() != "login.microsoftonline.com" or not tenant_path:
            raise ValueError("Confira o endpoint OAuth2 do tenant Microsoft.")
    if provider == "Microsoft 365" and scope:
        required_scopes = {"https://outlook.office.com/IMAP.AccessAsUser.All", "offline_access"}
        if not required_scopes.issubset(scope_tokens):
            raise ValueError("O escopo da Microsoft deve incluir IMAP.AccessAsUser.All e offline_access.")


def _connect(config: dict, timeout: int):
    host = str(config.get("host", "")).strip()
    username = str(config.get("username", "")).strip()
    try:
        port = int(config.get("port", 993))
    except (TypeError, ValueError) as exc:
        raise ValueError("A porta IMAP precisa ser numérica.") from exc
    if not host or not username or not 1 <= port <= 65535:
        raise ValueError("Configure servidor, porta e endereço da caixa IMAP.")
    client = imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=timeout)
    mode = config.get("auth_mode", "password")
    try:
        if mode == "oauth2":
            access_token = _fetch_oauth_access_token(_oauth_config(config), timeout)
            auth_string = f"user={username}\x01auth=Bearer {access_token}\x01\x01"
            client.authenticate("XOAUTH2", lambda _: auth_string.encode("utf-8"))
        elif mode == "password":
            password = str(config.get("password", ""))
            if not password:
                raise ValueError("Configure uma senha ou token de aplicativo IMAP.")
            client.login(username, password)
        else:
            raise ValueError("O modo de autenticação da caixa não é válido.")
    except Exception:
        try:
            client.logout()
        except Exception:
            pass
        raise
    return client


def fetch_recent_emails(config: dict, *, limit: int = MAX_EMAILS_PER_SYNC, timeout: int = 20) -> list[dict]:
    """Read (never mark seen/delete) at most the newest messages from one IMAP folder."""
    if limit < 1 or limit > MAX_EMAILS_PER_SYNC:
        raise ValueError(f"A sincronização aceita de 1 a {MAX_EMAILS_PER_SYNC} mensagens por execução.")
    folder = str(config.get("folder", "INBOX")).strip() or "INBOX"
    if len(folder) > 200 or any(ord(ch) < 32 for ch in folder):
        raise ValueError("Nome de pasta IMAP inválido.")
    client = _connect(config, timeout)
    try:
        status, _ = client.select(folder, readonly=True)
        if status != "OK":
            raise RuntimeError("Não foi possível abrir a pasta IMAP configurada em modo somente leitura.")
        status, data = client.uid("search", None, "ALL")
        if status != "OK" or not data or not data[0]:
            return []
        uids = data[0].split()[-limit:]
        results = []
        for uid in uids:
            status, fetched = client.uid("fetch", uid, "(BODY.PEEK[] RFC822.SIZE)")
            if status != "OK":
                continue
            raw = next((item[1] for item in fetched if isinstance(item, tuple) and isinstance(item[1], bytes)), None)
            if raw is None:
                continue
            results.append({**parse_email(raw), "uid": uid.decode("ascii", "ignore")})
        return results
    except (imaplib.IMAP4.error, OSError, ssl.SSLError) as exc:
        raise RuntimeError("Não foi possível ler a caixa IMAP. Confira rede, servidor, pasta e autenticação.") from exc
    finally:
        try:
            client.logout()
        except Exception:
            pass


def test_mailbox_connection(config: dict, *, timeout: int = 15) -> None:
    """Authenticate and check folder access read-only, without searching or fetching mail."""
    validate_mailbox_settings(config, require_credentials=True)
    folder = str(config.get("folder", "INBOX")).strip() or "INBOX"
    client = None
    try:
        client = _connect(config, timeout)
        status, _ = client.select(folder, readonly=True)
        if status != "OK":
            raise RuntimeError("Pasta IMAP indisponível.")
    except Exception:
        raise RuntimeError("Falha no teste de conexão. Confira servidor, TLS, pasta e credenciais.") from None
    finally:
        if client is not None:
            try:
                client.logout()
            except Exception:
                pass


# This production helper has a ``test_`` prefix for UI/API compatibility; it
# is imported by test modules and must not be mistaken for a pytest test.
test_mailbox_connection.__test__ = False
