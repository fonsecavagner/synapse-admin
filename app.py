from __future__ import annotations

import base64
import calendar
import hashlib
import hmac
import ipaddress
import json
import html as html_lib
import math
import os
import re
import secrets
import sqlite3
import socket
import ssl
import stat
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone, date, time as dt_time
from io import BytesIO
from pathlib import Path
from crm import CRM_ACTIVITY_TYPES, CRM_SOURCES, CRM_STAGES, CRM_STAGE_PROBABILITY, crm_user_can_edit, money_to_cents, parse_br_date, render_crm_page, validate_activity, validate_opportunity
from finance_integrations import parse_ofx, send_configured_email
from proposals import render_proposals_page, render_public_acceptance_page
from mfa import consume_recovery_code, encode_recovery_digests, generate_recovery_codes, generate_totp_secret, matching_totp_counter, otpauth_uri, verify_totp
from ticket_email import fetch_recent_emails, match_client_domain, normalize_client_domains, persist_incoming_tickets, test_mailbox_connection, validate_mailbox_settings
from ticket_notifications import format_ticket_notification, send_telegram_message, validate_telegram_settings
from ticket_worker import start_background_worker
from record_locks import acquire_record_lock, check_record_lock, ensure_lock_schema, get_record_lock, release_record_lock, release_session_locks, renew_record_lock
from record_locks import (
    DEFAULT_EDIT_LOCK_TIMEOUT_MINUTES,
    MAX_EDIT_LOCK_TIMEOUT_MINUTES,
    MIN_EDIT_LOCK_TIMEOUT_MINUTES,
    normalize_edit_lock_timeout_minutes,
    purge_expired_locks,
    validate_edit_lock_timeout_minutes,
)
from backup_worker import DEFAULT_AUTO_BACKUP_CONFIG, folder_usage_bytes, next_run as next_backup_run, purge_expired_audit_logs, run_once as run_auto_backup_once, validate_config as validate_auto_backup_config
from client_scope import ensure_client_scope_schema, get_allowed_client_ids, get_user_client_scope, is_client_allowed, set_user_client_scope, sql_client_filter
from telemetry import (
    AGENT_INTERVAL_LABELS,
    AGENT_INTERVAL_OPTIONS,
    DEFAULT_INTERVAL_SECONDS,
    MONITORING_MODE_LABELS,
    MONITORING_MODES,
    SNMP_V3_AUTH_PROTOCOLS,
    SNMP_V3_PRIV_PROTOCOLS,
    SNMP_V3_SECURITY_LEVELS,
    SNMP_VERSIONS,
    configure_machine_monitoring,
    decrypt_machine_snmp_config,
    ensure_monitoring_schema,
    list_mib_profiles,
    list_snmp_collector_agents,
)
from monitoring_ui import render_monitoring_page
from monitoring_reports import load_monitoring_snapshot_for_reports, render_monitoring_reports_ui

import pandas as pd
import qrcode
import streamlit as st
from streamlit_cookies_controller import CookieController
from PIL import Image as PILImage
from dotenv import load_dotenv
from cryptography import x509
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.platypus import Image as ReportImage, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env", override=False)
DB_PATH = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "dados_clientes.sqlite3")))
TLS_CERT_PATH = Path(os.getenv("TLS_CERT_PATH", str(BASE_DIR / "tls" / "server.crt")))
TLS_KEY_PATH = Path(os.getenv("TLS_KEY_PATH", str(BASE_DIR / "tls" / "server.key")))
PUBLIC_APP_URL = os.getenv("PUBLIC_APP_URL", "").strip()
MAX_NOTES = 5000
MAX_ACTIVITY_DESCRIPTION = 1000
MAX_REPORT_LOGO_BYTES = 2 * 1024 * 1024
MAX_REPORT_MACHINE_ROWS = 5000
SESSION_TIMEOUT_OPTIONS = (5, 10, 15, 20, 25, 30, 35)
TICKET_POLL_INTERVAL_OPTIONS = (1, 5, 10, 15, 30)
MODULE_PERMISSION_OPTIONS = ("none", "view", "edit")
MODULE_PERMISSION_LABELS = {"none": "Sem acesso", "view": "Visualizar", "edit": "Criar/editar"}
APP_MODULES = {
    "clients": "Clientes",
    "machines": "Máquinas",
    "accesses": "Acessos",
    "reports": "Relatórios",
    "crm": "CRM",
    "proposals": "Propostas",
    "finance": "Financeiro",
    "tickets": "Chamados",
    "monitoring": "Monitoramento",
}
AUTH_COOKIE_NAME = "controle_clientes_session_v1"
AUTH_COOKIE_CONTROLLER_KEY = "controle_clientes_cookie_controller"
BACKUP_MAGIC = b"CLIENTESDB-ENC-v1\n"
BACKUP_KDF_ITERATIONS = 600_000
INTERFACE_PALETTES = {
    "Escuro": {
        "Azul ártico": {"background": "#0E1117", "surface": "#161B22", "text": "#E6EDF3", "muted": "#A7B3C2", "accent": "#55C2E8", "border": "#303B49"},
        "Violeta noturno": {"background": "#100D18", "surface": "#1A1625", "text": "#F0EAF8", "muted": "#B7ACC8", "accent": "#B79CFF", "border": "#3A304A"},
        "Verde profundo": {"background": "#0C1512", "surface": "#14221C", "text": "#E5F3EA", "muted": "#A7C0B0", "accent": "#53D69A", "border": "#2B4638"},
        "Rubi": {"background": "#111015", "surface": "#1D1920", "text": "#F4EDF0", "muted": "#C1AAB2", "accent": "#F27A92", "border": "#45313A"},
        "Âmbar noturno": {"background": "#14110B", "surface": "#201B10", "text": "#F5EFDE", "muted": "#C7B98F", "accent": "#E5B94B", "border": "#49402A"},
        "Oceano": {"background": "#07151A", "surface": "#10242C", "text": "#E3F5FA", "muted": "#A6C4CE", "accent": "#48D7E8", "border": "#24424B"},
    },
    "Claro": {
        "Azul claro": {"background": "#F3F7FB", "surface": "#FFFFFF", "text": "#1B2935", "muted": "#536575", "accent": "#146C94", "border": "#CBD7E2"},
        "Areia": {"background": "#FAF7F0", "surface": "#FFFEFA", "text": "#332B20", "muted": "#6B5E4E", "accent": "#996B24", "border": "#DED4C2"},
        "Lavanda": {"background": "#F7F5FC", "surface": "#FFFFFF", "text": "#2D2738", "muted": "#625A70", "accent": "#7252B5", "border": "#D8D0E8"},
        "Menta": {"background": "#F1F8F4", "surface": "#FFFFFF", "text": "#17342A", "muted": "#526D60", "accent": "#26734F", "border": "#C9DDD1"},
        "Coral": {"background": "#FFF5F2", "surface": "#FFFFFF", "text": "#3B231F", "muted": "#73514A", "accent": "#AD4738", "border": "#E7D0CB"},
        "Céu": {"background": "#F1F7FF", "surface": "#FFFFFF", "text": "#1E2F49", "muted": "#52677F", "accent": "#2D5FA5", "border": "#CDDAEC"},
    },
}

st.set_page_config(page_title="Synapse Admin", page_icon="🧠", layout="wide")


def _pem_certificate(pem: bytes) -> x509.Certificate:
    match = re.search(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    if not match:
        raise ValueError("O arquivo não contém um certificado PEM válido.")
    return x509.load_pem_x509_certificate(match.group(0))


def _cert_public_key_bytes(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _certificate_covers_host(cert: x509.Certificate, hostname: str) -> bool:
    try:
        host_ip = ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        host_ip = None
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    if host_ip is not None:
        return host_ip in san.get_values_for_type(x509.IPAddress)
    host = hostname.rstrip(".").lower()
    for candidate in san.get_values_for_type(x509.DNSName):
        candidate = candidate.rstrip(".").lower()
        if candidate == host:
            return True
        if candidate.startswith("*.") and host.endswith(candidate[1:]) and host.count(".") == candidate.count("."):
            return True
    return False


def _write_tls_files(cert_pem: bytes, key_pem: bytes):
    for path in (TLS_CERT_PATH, TLS_KEY_PATH):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path.parent, 0o700)
    cert_tmp = TLS_CERT_PATH.with_name(TLS_CERT_PATH.name + ".tmp")
    key_tmp = TLS_KEY_PATH.with_name(TLS_KEY_PATH.name + ".tmp")
    try:
        cert_tmp.write_bytes(cert_pem)
        key_tmp.write_bytes(key_pem)
        os.chmod(cert_tmp, 0o600)
        os.chmod(key_tmp, 0o600)
        os.replace(cert_tmp, TLS_CERT_PATH)
        os.replace(key_tmp, TLS_KEY_PATH)
    finally:
        cert_tmp.unlink(missing_ok=True)
        key_tmp.unlink(missing_ok=True)


def current_tls_certificate():
    cert_exists, key_exists = TLS_CERT_PATH.is_file(), TLS_KEY_PATH.is_file()
    if not cert_exists and not key_exists:
        return None
    if not cert_exists or not key_exists:
        raise ValueError("Há somente um dos dois arquivos TLS. Envie novamente certificado e chave privada.")
    cert_pem = TLS_CERT_PATH.read_bytes()
    cert = _pem_certificate(cert_pem)
    key = serialization.load_pem_private_key(TLS_KEY_PATH.read_bytes(), password=None)
    if _cert_public_key_bytes(cert.public_key()) != _cert_public_key_bytes(key.public_key()):
        raise ValueError("A chave privada instalada não corresponde ao certificado.")
    return cert


def certificate_dates(cert: x509.Certificate):
    start = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=timezone.utc)
    end = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=timezone.utc)
    return start, end


def certificate_host_hint(cert: x509.Certificate) -> str:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName)
        if names:
            return names[0]
        ips = san.get_values_for_type(x509.IPAddress)
        if ips:
            return str(ips[0])
    except x509.ExtensionNotFound:
        pass
    return ""


def install_uploaded_certificate(cert_pem: bytes, key_pem: bytes, key_password: str, hostname: str):
    if len(cert_pem) > 1_000_000 or len(key_pem) > 1_000_000:
        raise ValueError("Certificado e chave devem ter menos de 1 MB cada.")
    cert = _pem_certificate(cert_pem)
    try:
        private_key = serialization.load_pem_private_key(key_pem, password=key_password.encode("utf-8") if key_password else None)
    except (TypeError, ValueError) as exc:
        raise ValueError("Não foi possível abrir a chave privada. Confira o arquivo e a senha da chave, se houver.") from exc
    if _cert_public_key_bytes(cert.public_key()) != _cert_public_key_bytes(private_key.public_key()):
        raise ValueError("A chave privada não corresponde ao certificado enviado.")
    valid_from, valid_until = certificate_dates(cert)
    now_utc = datetime.now(timezone.utc)
    if valid_from > now_utc or valid_until <= now_utc:
        raise ValueError("O certificado ainda não é válido ou já expirou. Envie um certificado atualmente válido.")
    if not hostname.strip():
        raise ValueError("Informe o hostname ou IP usado para acessar o painel, para validar o certificado.")
    if not _certificate_covers_host(cert, hostname.strip()):
        raise ValueError("O certificado não inclui o nome DNS/IP informado nos Subject Alternative Names (SAN).")
    unencrypted_key = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    _write_tls_files(cert_pem, unencrypted_key)
    return cert


def generate_self_signed_certificate(hostname: str):
    hostname = hostname.strip().rstrip(".")
    if not hostname or any(char.isspace() for char in hostname) or "/" in hostname or "://" in hostname:
        raise ValueError("Informe um nome DNS (por exemplo, painel.exemplo.com) ou um endereço IP sem protocolo/porta.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    try:
        san_name = x509.IPAddress(ipaddress.ip_address(hostname.strip("[]")))
    except ValueError:
        if len(hostname) > 253 or not re.fullmatch(r"[A-Za-z0-9.-]+", hostname):
            raise ValueError("Nome DNS inválido.")
        san_name = x509.DNSName(hostname.encode("idna").decode("ascii"))
    now_utc = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now_utc - timedelta(minutes=1)).not_valid_after(now_utc + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([san_name]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    _write_tls_files(cert_pem, key_pem)
    return cert


def _report_escape(value) -> str:
    text = "—" if value is None or value == "" else str(value)
    return html_lib.escape(text).replace("\n", "<br/>")


def prepare_report_logo(raw_bytes: bytes) -> bytes:
    if len(raw_bytes) > MAX_REPORT_LOGO_BYTES:
        raise ValueError("O logo deve ter no máximo 2 MB.")
    try:
        with PILImage.open(BytesIO(raw_bytes)) as image:
            if image.format not in ("PNG", "JPEG"):
                raise ValueError("Use um logo em formato PNG ou JPEG.")
            if image.width * image.height > 16_000_000:
                raise ValueError("A resolução do logo é muito alta; use uma imagem de até 16 megapixels.")
            image.verify()
        with PILImage.open(BytesIO(raw_bytes)) as image:
            image.thumbnail((1600, 1000))
            if image.mode in ("RGBA", "LA") or "transparency" in image.info:
                rgba = image.convert("RGBA")
                background = PILImage.new("RGB", rgba.size, "white")
                background.paste(rgba, mask=rgba.getchannel("A"))
                normalized = background
            else:
                normalized = image.convert("RGB")
            output = BytesIO()
            normalized.save(output, format="PNG", optimize=True)
            return output.getvalue()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("O arquivo enviado não é uma imagem PNG/JPEG válida.") from exc


def build_horizontal_bar_chart(entries: list[tuple[str, int]]):
    """Build a compact vector bar chart suitable for an A4 landscape PDF."""
    entries = sorted(entries, key=lambda item: (-item[1], item[0].casefold()))[:12]
    if not entries:
        return None
    width = 515
    label_width = 150
    right_margin = 42
    row_height = 19
    top_margin = 15
    bottom_margin = 12
    height = top_margin + bottom_margin + row_height * len(entries)
    plot_width = width - label_width - right_margin
    maximum = max(1, max(count for _, count in entries))
    drawing = Drawing(width, height)
    drawing.add(Line(label_width, bottom_margin - 2, width - right_margin, bottom_margin - 2, strokeColor=colors.HexColor("#8b9aa6"), strokeWidth=0.6))
    for index, (label, count) in enumerate(entries):
        y = height - top_margin - (index + 1) * row_height + 4
        shown_label = label if len(label) <= 30 else label[:27] + "..."
        drawing.add(String(label_width - 8, y + 3, shown_label, fontName="Helvetica", fontSize=7, fillColor=colors.HexColor("#293b49"), textAnchor="end"))
        bar_width = max(2, plot_width * count / maximum)
        drawing.add(Rect(label_width, y, bar_width, 11, strokeColor=None, fillColor=colors.HexColor("#2878a9")))
        drawing.add(String(label_width + bar_width + 4, y + 2, str(count), fontName="Helvetica-Bold", fontSize=8, fillColor=colors.HexColor("#17212b")))
    return drawing


def build_report_artifacts(title: str, summary: list[str], sections: list[dict], company_name: str = "", logo_bytes: bytes | None = None):
    """Return PDF bytes generated from report sections, optional charts and branding."""
    output = BytesIO()
    page_size = landscape(A4)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=18, leading=22, alignment=TA_CENTER, spaceAfter=8)
    summary_style = ParagraphStyle("ReportSummary", parent=styles["BodyText"], fontName="Helvetica", fontSize=9, leading=13, spaceAfter=2)
    section_style = ParagraphStyle("ReportSection", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12, leading=15, spaceBefore=10, spaceAfter=5)
    cell_style = ParagraphStyle("ReportCell", parent=styles["BodyText"], fontName="Helvetica", fontSize=7, leading=9, wordWrap="CJK")
    header_style = ParagraphStyle("ReportHeader", parent=cell_style, fontName="Helvetica-Bold", textColor=colors.white)
    story = []
    if logo_bytes:
        logo_image = ReportImage(BytesIO(logo_bytes), width=42 * mm, height=22 * mm, kind="proportional")
        logo_image.hAlign = "CENTER"
        story.extend([logo_image, Spacer(1, 2 * mm)])
    if company_name.strip():
        story.append(Paragraph(_report_escape(company_name.strip()), ParagraphStyle("ReportCompany", parent=summary_style, fontName="Helvetica-Bold", fontSize=11, alignment=TA_CENTER, spaceAfter=4)))
    story.extend([Paragraph(_report_escape(title), title_style), Paragraph(f"Gerado em {datetime.now().astimezone().strftime('%d/%m/%Y %H:%M %Z')}", summary_style), Spacer(1, 3 * mm)])
    for item in summary:
        story.append(Paragraph(_report_escape(item), summary_style))
    for section in sections:
        section_title = section["title"]
        headers = section["headers"]
        rows = section["rows"]
        story.append(Paragraph(_report_escape(section_title), section_style))
        if section.get("chart") is not None:
            story.append(section["chart"])
            story.append(Spacer(1, 2 * mm))
        if section.get("description"):
            story.append(Paragraph(_report_escape(section["description"]), summary_style))
        if headers:
            data = [[Paragraph(_report_escape(head), header_style) for head in headers]]
            shown_rows = rows or [["Nenhum registro."] + [""] * (len(headers) - 1)]
            for row in shown_rows:
                normalized = list(row) + [""] * max(0, len(headers) - len(row))
                data.append([Paragraph(_report_escape(value), cell_style) for value in normalized[:len(headers)]])
            table = Table(data, colWidths=[(page_size[0] - 24 * mm) / len(headers)] * len(headers), repeatRows=1, hAlign="LEFT")
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#245579")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa7b2")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f6f8")]),
            ]))
            story.extend([table, Spacer(1, 3 * mm)])
        elif not section.get("description"):
            story.append(Paragraph("Nenhum dado cadastrado.", summary_style))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#52606d"))
        canvas.drawRightString(page_size[0] - 12 * mm, 7 * mm, f"Página {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(output, pagesize=page_size, rightMargin=12 * mm, leftMargin=12 * mm, topMargin=12 * mm, bottomMargin=14 * mm, title=title, author="Synapse Admin")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()


def get_fernet() -> Fernet:
    key = os.getenv("APP_ENCRYPTION_KEY", "").strip()
    if not key:
        st.error("Chave de criptografia não configurada. Gere uma chave e defina APP_ENCRYPTION_KEY conforme o README.")
        st.stop()
    try:
        return Fernet(key.encode("utf-8"))
    except Exception as exc:
        st.error(f"APP_ENCRYPTION_KEY inválida: {exc}")
        st.stop()


@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        if os.name == "posix":
            for candidate in (DB_PATH, Path(str(DB_PATH) + "-wal"), Path(str(DB_PATH) + "-shm"), Path(str(DB_PATH) + "-journal")):
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass
        yield conn
        conn.commit()
    finally:
        if os.name == "posix":
            for candidate in (DB_PATH, Path(str(DB_PATH) + "-wal"), Path(str(DB_PATH) + "-shm"), Path(str(DB_PATH) + "-journal")):
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass
        conn.close()


def load_interface_preferences(user_id):
    with db() as conn:
        conn.execute("INSERT OR IGNORE INTO user_interface_preferences(user_id,theme_mode,palette) VALUES(?,'Escuro','Azul ártico')", (user_id,))
        row = conn.execute("SELECT theme_mode,palette FROM user_interface_preferences WHERE user_id=?", (user_id,)).fetchone()
    mode = row["theme_mode"] if row and row["theme_mode"] in INTERFACE_PALETTES else "Escuro"
    palette = row["palette"] if row and row["palette"] in INTERFACE_PALETTES[mode] else next(iter(INTERFACE_PALETTES[mode]))
    return mode, palette


def save_interface_preferences(user_id, mode, palette):
    if mode not in INTERFACE_PALETTES or palette not in INTERFACE_PALETTES[mode]:
        return
    with db() as conn:
        conn.execute("""INSERT INTO user_interface_preferences(user_id,theme_mode,palette) VALUES(?,?,?)
            ON CONFLICT(user_id) DO UPDATE SET theme_mode=excluded.theme_mode,palette=excluded.palette""", (user_id, mode, palette))


def save_ui_mode_change():
    user = current_user()
    mode = st.session_state.get("ui_theme_mode_control", "Escuro")
    palette = st.session_state.get("ui_palette_control", "")
    if palette not in INTERFACE_PALETTES.get(mode, {}):
        palette = next(iter(INTERFACE_PALETTES[mode]))
        st.session_state["ui_palette_control"] = palette
    if user:
        save_interface_preferences(user["id"], mode, palette)


def save_ui_palette_change():
    user = current_user()
    mode = st.session_state.get("ui_theme_mode_control", "Escuro")
    palette = st.session_state.get("ui_palette_control", "")
    if user:
        save_interface_preferences(user["id"], mode, palette)


def apply_interface_theme(mode, palette_name):
    palette = INTERFACE_PALETTES.get(mode, INTERFACE_PALETTES["Escuro"]).get(palette_name, next(iter(INTERFACE_PALETTES["Escuro"].values())))
    primary_text = "#101820" if mode == "Escuro" else "#FFFFFF"
    css = f"""
    <style>
    :root {{ color-scheme:{'dark' if mode == 'Escuro' else 'light'}; --syn-bg:{palette['background']}; --syn-surface:{palette['surface']}; --syn-text:{palette['text']}; --syn-muted:{palette['muted']}; --syn-accent:{palette['accent']}; --syn-border:{palette['border']}; --background-color:{palette['background']}; --secondary-background-color:{palette['surface']}; --text-color:{palette['text']}; --primary-color:{palette['accent']}; }}
    html, body, .stApp, [data-testid="stAppViewContainer"], section.main {{ background:var(--syn-bg) !important; color:var(--syn-text) !important; color-scheme:{'dark' if mode == 'Escuro' else 'light'}; }}
    [data-testid="stHeader"] {{ background:var(--syn-bg); }}
    [data-testid="stSidebar"] {{ background:var(--syn-surface); border-right:1px solid var(--syn-border); color:var(--syn-text); }}
    [data-testid="stSidebar"] :is(p,span,label,div,h1,h2,h3,h4,li) {{ color:var(--syn-text); }}
    .stApp :is(h1,h2,h3,h4,h5,p,li,label,legend,summary,strong,em) {{ color:var(--syn-text); }}
    [data-testid="stMarkdownContainer"], [data-testid="stMarkdownContainer"] :is(p,li,strong,em,blockquote) {{ color:var(--syn-text); }}
    [data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] * {{ color:var(--syn-muted) !important; }}
    [data-testid="stMetric"] {{ background:var(--syn-surface); border:1px solid var(--syn-border); border-radius:12px; padding:14px; }}
    [data-testid="stMetricLabel"], [data-testid="stMetricLabel"] *, [data-testid="stMetricValue"], [data-testid="stMetricDelta"] {{ color:var(--syn-text) !important; }}
    [data-testid="stTextInput"] input, [data-testid="stNumberInput"] input, [data-testid="stTextArea"] textarea, [data-testid="stSelectbox"] [data-baseweb="select"] > div, [data-testid="stDateInput"] input, [data-testid="stTimeInput"] input {{ background:var(--syn-surface) !important; color:var(--syn-text) !important; border-color:var(--syn-border) !important; }}
    input::placeholder, textarea::placeholder {{ color:var(--syn-muted) !important; opacity:1; }}
    [data-baseweb="popover"], [data-baseweb="menu"], [role="listbox"], [role="option"], [data-testid="stPopover"] {{ background:var(--syn-surface) !important; color:var(--syn-text) !important; }}
    [role="option"] *, [data-baseweb="menu"] * {{ color:var(--syn-text) !important; }}
    [data-testid="stCheckbox"] label, [data-testid="stRadio"] label, [data-testid="stMultiSelect"] label {{ color:var(--syn-text) !important; }}
    [data-testid="stDataFrame"], [data-testid="stTable"], [data-testid="stDataEditor"] {{ background:var(--syn-surface); color:var(--syn-text); border:1px solid var(--syn-border); border-radius:8px; color-scheme:{'dark' if mode == 'Escuro' else 'light'}; }}
    [data-testid="stExpander"], [data-testid="stForm"], [data-testid="stDialog"] {{ border-color:var(--syn-border); }}
    [data-testid="stExpander"] summary, [data-testid="stExpander"] details {{ color:var(--syn-text); }}
    [data-testid="stTabs"] button {{ color:var(--syn-text); }}
    [data-testid="stButton"] button, [data-testid="stDownloadButton"] button, [data-testid="stFormSubmitButton"] button {{ background:var(--syn-surface); border:1px solid var(--syn-border); color:var(--syn-text); }}
    [data-testid="stButton"] button:hover, [data-testid="stDownloadButton"] button:hover {{ border-color:var(--syn-accent); color:var(--syn-accent); }}
    [data-testid="stButton"] button[kind="primary"], [data-testid="stFormSubmitButton"] button[kind="primary"] {{ background:var(--syn-accent) !important; border-color:var(--syn-accent) !important; color:{primary_text} !important; font-weight:650; }}
    [data-testid="stAlert"] {{ background:var(--syn-surface); border-color:var(--syn-border); }}
    [data-testid="stAlert"] :is(p,span,div) {{ color:var(--syn-text); }}
    hr {{ border-color:var(--syn-border); }}
    a {{ color:var(--syn-accent) !important; }}
    </style>
    """
    st.markdown(css, unsafe_allow_html=True)


def migrate_ticket_activity_schema(conn):
    """Add structured ticket work logs and a discriminator without rebuilding history."""
    history_columns = {row[1] for row in conn.execute("PRAGMA table_info(ticket_history)")}
    if "entry_kind" not in history_columns:
        conn.execute("ALTER TABLE ticket_history ADD COLUMN entry_kind TEXT NOT NULL DEFAULT 'system'")
        conn.execute("UPDATE ticket_history SET entry_kind='comment' WHERE event_type IN ('Comentário','Comentário recebido por e-mail','Resposta por e-mail')")
        conn.execute("UPDATE ticket_history SET entry_kind='activity' WHERE event_type IN ('Atividade registrada','Atividade do chamado')")
    conn.execute("""CREATE TABLE IF NOT EXISTS ticket_activities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
        activity_date TEXT NOT NULL,
        start_time TEXT NOT NULL,
        end_time TEXT NOT NULL,
        description TEXT NOT NULL CHECK(length(description) BETWEEN 1 AND 1000),
        created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ticket_activities_ticket_date ON ticket_activities(ticket_id,activity_date DESC,start_time DESC,id DESC)")


def init_db():
    with db() as conn:
        payment_methods_table_existed = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='financial_payment_methods'").fetchone() is not None
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS provider_company (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                trade_name TEXT NOT NULL DEFAULT '',
                legal_name TEXT DEFAULT '',
                cnpj TEXT DEFAULT '',
                state_registration TEXT DEFAULT '',
                municipal_registration TEXT DEFAULT '',
                tax_regime TEXT DEFAULT '',
                service_description TEXT DEFAULT '',
                contact_name TEXT DEFAULT '',
                email TEXT DEFAULT '',
                phone TEXT DEFAULT '',
                whatsapp TEXT DEFAULT '',
                website TEXT DEFAULT '',
                zip_code TEXT DEFAULT '',
                street TEXT DEFAULT '',
                address_number TEXT DEFAULT '',
                address_complement TEXT DEFAULT '',
                neighborhood TEXT DEFAULT '',
                city TEXT DEFAULT '',
                state TEXT DEFAULT '',
                country TEXT DEFAULT 'Brasil',
                notes TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS report_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                report_title TEXT NOT NULL DEFAULT '',
                company_name TEXT NOT NULL DEFAULT '',
                logo_png BLOB,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS system_control (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                maintenance_enabled INTEGER NOT NULL DEFAULT 0 CHECK(maintenance_enabled IN (0,1)),
                edit_lock_timeout_minutes INTEGER NOT NULL DEFAULT 15 CHECK(edit_lock_timeout_minutes BETWEEN 1 AND 15),
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS login_rate_limits (
                client_key TEXT PRIMARY KEY,
                window_started REAL NOT NULL,
                failure_count INTEGER NOT NULL DEFAULT 0,
                blocked_until REAL NOT NULL DEFAULT 0,
                updated_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
                password_hash TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                can_delete_clients INTEGER NOT NULL DEFAULT 0,
                can_delete_machines INTEGER NOT NULL DEFAULT 0,
                can_access_reports INTEGER NOT NULL DEFAULT 0,
                can_view_access_passwords INTEGER NOT NULL DEFAULT 0,
                email TEXT NOT NULL DEFAULT '',
                telegram_chat_id TEXT NOT NULL DEFAULT '',
                can_receive_payment_alerts INTEGER NOT NULL DEFAULT 0,
                can_access_finance INTEGER NOT NULL DEFAULT 0,
                finance_access_level TEXT NOT NULL DEFAULT 'none',
                idle_timeout_minutes INTEGER NOT NULL DEFAULT 15 CHECK(idle_timeout_minutes IN (5,10,15,20,25,30,35)),
                mfa_enabled INTEGER NOT NULL DEFAULT 0 CHECK(mfa_enabled IN (0,1)),
                mfa_exempt INTEGER NOT NULL DEFAULT 0 CHECK(mfa_exempt IN (0,1)),
                mfa_secret_encrypted BLOB,
                mfa_recovery_hashes TEXT NOT NULL DEFAULT '[]',
                mfa_last_counter INTEGER NOT NULL DEFAULT -1,
                can_access_tickets INTEGER NOT NULL DEFAULT 0 CHECK(can_access_tickets IN (0,1)),
                can_log_ticket_activity INTEGER NOT NULL DEFAULT 0 CHECK(can_log_ticket_activity IN (0,1)),
                can_delete_tickets INTEGER NOT NULL DEFAULT 0 CHECK(can_delete_tickets IN (0,1)),
                module_permissions TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                created_by TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS auth_sessions (
                session_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                last_activity REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS user_interface_preferences (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                theme_mode TEXT NOT NULL DEFAULT 'Escuro',
                palette TEXT NOT NULL DEFAULT 'Azul ártico'
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT NOT NULL DEFAULT 'system',
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL DEFAULT '',
                entity_id TEXT DEFAULT '',
                details TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                company TEXT DEFAULT '',
                email TEXT DEFAULT '',
                phone TEXT DEFAULT '',
                document_type TEXT DEFAULT '',
                document_number TEXT DEFAULT '',
                contract_type TEXT DEFAULT '',
                contract_expiration TEXT DEFAULT '',
                sla TEXT DEFAULT '',
                monthly_fee REAL DEFAULT 0,
                payment_type TEXT DEFAULT '',
                invoice_name TEXT DEFAULT '',
                invoice_document TEXT DEFAULT '',
                invoice_email TEXT DEFAULT '',
                invoice_municipal_registration TEXT DEFAULT '',
                invoice_service_code TEXT DEFAULT '',
                invoice_notes TEXT DEFAULT '',
                invoice_due_day INTEGER,
                client_domains TEXT NOT NULL DEFAULT '[]',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS client_emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                description TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS machines (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                client_machine_number INTEGER,
                name TEXT NOT NULL,
                hostname TEXT DEFAULT '',
                category TEXT DEFAULT '',
                operating_system TEXT DEFAULT '',
                ip_address TEXT DEFAULT '',
                serial_number TEXT DEFAULT '',
                services TEXT DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                virtualization_role TEXT NOT NULL DEFAULT '',
                virtualization_platform TEXT NOT NULL DEFAULT '',
                virtualization_host_id INTEGER REFERENCES machines(id) ON DELETE SET NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS accesses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
                service_name TEXT NOT NULL,
                username TEXT DEFAULT '',
                password_encrypted BLOB NOT NULL,
                url TEXT DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS machine_activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
                activity_date TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT NOT NULL,
                description TEXT NOT NULL CHECK(length(description) <= 1000),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tickets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
                machine_id INTEGER REFERENCES machines(id) ON DELETE SET NULL,
                requester_name TEXT NOT NULL DEFAULT '',
                requester_email TEXT NOT NULL DEFAULT '',
                subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 200),
                description TEXT NOT NULL DEFAULT '' CHECK(length(description) <= 8000),
                status TEXT NOT NULL DEFAULT 'Novo' CHECK(status IN ('Novo','Em triagem','Em andamento','Aguardando cliente','Resolvido','Fechado')),
                priority TEXT NOT NULL DEFAULT 'Normal' CHECK(priority IN ('Baixa','Normal','Alta','Urgente')),
                source TEXT NOT NULL DEFAULT 'Manual' CHECK(source IN ('Manual','E-mail')),
                categorization TEXT NOT NULL DEFAULT 'Sem categorização',
                categorization_note TEXT NOT NULL DEFAULT '',
                assigned_to INTEGER REFERENCES users(id) ON DELETE SET NULL,
                activity_id INTEGER REFERENCES machine_activities(id) ON DELETE SET NULL,
                created_by TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                resolved_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS ticket_email_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_key TEXT NOT NULL,
                message_id TEXT NOT NULL,
                ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                received_at TEXT NOT NULL,
                UNIQUE(mailbox_key,message_id)
            );
            CREATE TABLE IF NOT EXISTS ticket_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                event_type TEXT NOT NULL,
                old_value TEXT NOT NULL DEFAULT '',
                new_value TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                entry_kind TEXT NOT NULL DEFAULT 'system'
            );
            CREATE TABLE IF NOT EXISTS ticket_activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                activity_date TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT NOT NULL,
                description TEXT NOT NULL CHECK(length(description) BETWEEN 1 AND 1000),
                created_by TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS financial_invoices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                invoice_type TEXT NOT NULL CHECK(invoice_type IN ('Fatura','NFS-e')),
                description TEXT NOT NULL DEFAULT '',
                amount_cents INTEGER NOT NULL CHECK(amount_cents >= 0),
                due_date TEXT NOT NULL,
                competence_month TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Rascunho' CHECK(status IN ('Rascunho','A emitir manualmente','Emitida','Paga','Cancelada')),
                recipient_name TEXT NOT NULL DEFAULT '',
                recipient_document TEXT NOT NULL DEFAULT '',
                recipient_email TEXT NOT NULL DEFAULT '',
                recipient_municipal_registration TEXT NOT NULL DEFAULT '',
                service_code TEXT NOT NULL DEFAULT '',
                bank_provider TEXT NOT NULL DEFAULT 'Manual',
                bank_reference TEXT NOT NULL DEFAULT '',
                charge_url TEXT NOT NULL DEFAULT '',
                barcode TEXT NOT NULL DEFAULT '',
                pix_copy_paste TEXT NOT NULL DEFAULT '',
                payment_method TEXT NOT NULL DEFAULT '',
                nfse_number TEXT NOT NULL DEFAULT '',
                nfse_access_key TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS financial_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
                entry_type TEXT NOT NULL CHECK(entry_type IN ('Entrada','Saída')),
                category TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                amount_cents INTEGER NOT NULL CHECK(amount_cents >= 0),
                payment_method TEXT NOT NULL DEFAULT '',
                entry_date TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'Manual',
                bank_provider TEXT NOT NULL DEFAULT '',
                account_fingerprint TEXT NOT NULL DEFAULT '',
                external_fitid TEXT,
                external_reference TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS financial_payment_methods (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS financial_reconciliations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                bank_entry_id INTEGER NOT NULL UNIQUE REFERENCES financial_entries(id) ON DELETE CASCADE,
                invoice_id INTEGER REFERENCES financial_invoices(id) ON DELETE CASCADE,
                target_entry_id INTEGER REFERENCES financial_entries(id) ON DELETE CASCADE,
                amount_cents INTEGER NOT NULL CHECK(amount_cents > 0),
                reconciled_at TEXT NOT NULL,
                reconciled_by TEXT NOT NULL DEFAULT '',
                CHECK((invoice_id IS NULL) != (target_entry_id IS NULL))
            );
            CREATE TABLE IF NOT EXISTS user_notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                dedupe_key TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                target_page TEXT NOT NULL DEFAULT 'Financeiro',
                created_at TEXT NOT NULL,
                last_reminded_on TEXT NOT NULL,
                read_at TEXT NOT NULL DEFAULT '',
                email_sent_on TEXT NOT NULL DEFAULT '',
                email_attempted_on TEXT NOT NULL DEFAULT '',
                UNIQUE(user_id,dedupe_key)
            );
            CREATE TABLE IF NOT EXISTS crm_opportunities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 200),
                company_name TEXT NOT NULL CHECK(length(company_name) BETWEEN 1 AND 200),
                client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
                contact_name TEXT NOT NULL DEFAULT '' CHECK(length(contact_name) <= 150),
                contact_email TEXT NOT NULL DEFAULT '' CHECK(length(contact_email) <= 254),
                contact_phone TEXT NOT NULL DEFAULT '' CHECK(length(contact_phone) <= 50),
                source TEXT NOT NULL DEFAULT 'Outro' CHECK(source IN ('Indicação','E-mail','Site','Chamado','Outro')),
                stage TEXT NOT NULL DEFAULT 'Novo' CHECK(stage IN ('Novo','Qualificação','Proposta','Negociação','Ganho','Perdido')),
                probability INTEGER NOT NULL DEFAULT 10 CHECK(probability BETWEEN 0 AND 100),
                expected_value_cents INTEGER NOT NULL DEFAULT 0 CHECK(expected_value_cents >= 0),
                expected_close_date TEXT NOT NULL DEFAULT '',
                assigned_to INTEGER REFERENCES users(id) ON DELETE SET NULL,
                notes TEXT NOT NULL DEFAULT '' CHECK(length(notes) <= 5000),
                lost_reason TEXT NOT NULL DEFAULT '' CHECK(length(lost_reason) <= 500),
                is_archived INTEGER NOT NULL DEFAULT 0 CHECK(is_archived IN (0,1)),
                archived_at TEXT NOT NULL DEFAULT '',
                archived_by TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS crm_activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                opportunity_id INTEGER NOT NULL REFERENCES crm_opportunities(id) ON DELETE CASCADE,
                activity_type TEXT NOT NULL CHECK(activity_type IN ('Tarefa','Ligação','Reunião','E-mail','Nota')),
                summary TEXT NOT NULL CHECK(length(summary) BETWEEN 1 AND 200),
                details TEXT NOT NULL DEFAULT '' CHECK(length(details) <= 2000),
                due_date TEXT NOT NULL DEFAULT '',
                assigned_to INTEGER REFERENCES users(id) ON DELETE SET NULL,
                status TEXT NOT NULL DEFAULT 'Pendente' CHECK(status IN ('Pendente','Concluída')),
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT '',
                completed_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS proposals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
                current_revision_id INTEGER,
                status TEXT NOT NULL DEFAULT 'Draft' CHECK(status IN ('Draft','Sent','Accepted','Archived')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS proposal_revisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                proposal_id INTEGER NOT NULL REFERENCES proposals(id) ON DELETE CASCADE,
                revision_number INTEGER NOT NULL CHECK(revision_number > 0),
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64),
                logo_png BLOB,
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT '',
                UNIQUE(proposal_id,revision_number)
            );
            CREATE TABLE IF NOT EXISTS proposal_acceptance_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                proposal_id INTEGER NOT NULL REFERENCES proposals(id) ON DELETE CASCADE,
                revision_id INTEGER NOT NULL REFERENCES proposal_revisions(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
                recipient_email TEXT NOT NULL CHECK(length(recipient_email)<=254),
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','sent','accepted','invalidated','failed')),
                used_at TEXT NOT NULL DEFAULT '',
                accepted_at TEXT NOT NULL DEFAULT '',
                signer_name TEXT NOT NULL DEFAULT '' CHECK(length(signer_name)<=200),
                signer_title TEXT NOT NULL DEFAULT '' CHECK(length(signer_title)<=150),
                signer_email TEXT NOT NULL DEFAULT '' CHECK(length(signer_email)<=254)
            );
            CREATE TABLE IF NOT EXISTS proposal_settings (
                id INTEGER PRIMARY KEY CHECK(id=1),
                default_heading TEXT NOT NULL DEFAULT 'Proposta Comercial' CHECK(length(default_heading)<=120),
                default_validity_days INTEGER NOT NULL DEFAULT 30 CHECK(default_validity_days BETWEEN 1 AND 365),
                default_orientation TEXT NOT NULL DEFAULT 'portrait' CHECK(default_orientation IN ('portrait','landscape')),
                default_intro TEXT NOT NULL DEFAULT '' CHECK(length(default_intro)<=2000),
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS integration_settings (
                setting_key TEXT PRIMARY KEY,
                value_encrypted BLOB NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT ''
            );
        """)
        # Migra instalações existentes adicionando somente campos ausentes.
        user_columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        mfa_was_missing = "mfa_enabled" not in user_columns or "mfa_exempt" not in user_columns
        if "can_access_reports" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN can_access_reports INTEGER NOT NULL DEFAULT 0")
        if "can_view_access_passwords" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN can_view_access_passwords INTEGER NOT NULL DEFAULT 0")
        if "idle_timeout_minutes" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN idle_timeout_minutes INTEGER NOT NULL DEFAULT 15 CHECK(idle_timeout_minutes IN (5,10,15,20,25,30,35))")
        user_migrations = {
            "email": "TEXT NOT NULL DEFAULT ''",
            "telegram_chat_id": "TEXT NOT NULL DEFAULT ''",
            "can_receive_payment_alerts": "INTEGER NOT NULL DEFAULT 0",
            "can_access_finance": "INTEGER NOT NULL DEFAULT 0",
            "finance_access_level": "TEXT NOT NULL DEFAULT 'none'",
            "mfa_enabled": "INTEGER NOT NULL DEFAULT 0 CHECK(mfa_enabled IN (0,1))",
            "mfa_exempt": "INTEGER NOT NULL DEFAULT 0 CHECK(mfa_exempt IN (0,1))",
            "mfa_secret_encrypted": "BLOB",
            "mfa_recovery_hashes": "TEXT NOT NULL DEFAULT '[]'",
            "mfa_last_counter": "INTEGER NOT NULL DEFAULT -1",
            "can_access_tickets": "INTEGER NOT NULL DEFAULT 0 CHECK(can_access_tickets IN (0,1))",
            "can_log_ticket_activity": "INTEGER NOT NULL DEFAULT 0 CHECK(can_log_ticket_activity IN (0,1))",
            "can_delete_tickets": "INTEGER NOT NULL DEFAULT 0 CHECK(can_delete_tickets IN (0,1))",
            "module_permissions": "TEXT NOT NULL DEFAULT '{}'",
        }
        finance_level_was_missing = "finance_access_level" not in user_columns
        for column, definition in user_migrations.items():
            if column not in user_columns:
                conn.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")
        for legacy_user in conn.execute("SELECT id,role,can_access_reports,can_view_access_passwords,finance_access_level,can_access_finance,can_access_tickets FROM users WHERE module_permissions='{}'").fetchall():
            permissions = {
                "clients": "edit" if legacy_user["role"] == "operator" else "view" if legacy_user["role"] == "viewer" else "edit",
                "machines": "edit" if legacy_user["role"] == "operator" else "view" if legacy_user["role"] == "viewer" else "edit",
                "accesses": "view" if legacy_user["can_view_access_passwords"] else "none",
                "reports": "view" if legacy_user["can_access_reports"] else "none",
                "crm": "none",
                "finance": "edit" if legacy_user["finance_access_level"] == "full" or legacy_user["can_access_finance"] else "view" if legacy_user["finance_access_level"] == "view" else "none",
                "tickets": "edit" if legacy_user["can_access_tickets"] else "none",
            }
            conn.execute("UPDATE users SET module_permissions=? WHERE id=?", (json.dumps(permissions, separators=(",", ":")), legacy_user["id"]))
        for permission_row in conn.execute("SELECT id,module_permissions FROM users WHERE module_permissions<>'{}'").fetchall():
            try:
                permissions = json.loads(permission_row["module_permissions"] or "{}")
            except (TypeError, json.JSONDecodeError):
                permissions = {}
            if not isinstance(permissions, dict):
                permissions = {}
            normalized_permissions = {
                module: ("edit" if module == "finance" and permissions.get(module) == "full" else permissions.get(module) if permissions.get(module) in MODULE_PERMISSION_OPTIONS else "none")
                for module in APP_MODULES
            }
            encoded_permissions = json.dumps(normalized_permissions, separators=(",", ":"))
            if encoded_permissions != permission_row["module_permissions"]:
                conn.execute("UPDATE users SET module_permissions=? WHERE id=?", (encoded_permissions, permission_row["id"]))
        if mfa_was_missing:
            revoked_sessions = conn.execute("DELETE FROM auth_sessions").rowcount
            if revoked_sessions:
                conn.execute("INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(NULL,'system','MFA_ENFORCEMENT_MIGRATION','auth_sessions','',?,?)", (json.dumps({"revoked_sessions": revoked_sessions}, separators=(",", ":")), now()))
        if finance_level_was_missing:
            conn.execute("UPDATE users SET finance_access_level=CASE WHEN role='admin' OR can_access_finance=1 THEN 'full' ELSE 'none' END")
        invoice_columns = {row[1] for row in conn.execute("PRAGMA table_info(financial_invoices)")}
        if "payment_method" not in invoice_columns:
            conn.execute("ALTER TABLE financial_invoices ADD COLUMN payment_method TEXT NOT NULL DEFAULT ''")
        entry_columns = {row[1] for row in conn.execute("PRAGMA table_info(financial_entries)")}
        if "payment_method" not in entry_columns:
            conn.execute("ALTER TABLE financial_entries ADD COLUMN payment_method TEXT NOT NULL DEFAULT ''")
        notification_columns = {row[1] for row in conn.execute("PRAGMA table_info(user_notifications)")}
        if "email_attempted_on" not in notification_columns:
            conn.execute("ALTER TABLE user_notifications ADD COLUMN email_attempted_on TEXT NOT NULL DEFAULT ''")
        system_control_columns = {row[1] for row in conn.execute("PRAGMA table_info(system_control)")}
        if "edit_lock_timeout_minutes" not in system_control_columns:
            conn.execute(
                "ALTER TABLE system_control ADD COLUMN edit_lock_timeout_minutes "
                "INTEGER NOT NULL DEFAULT 15 CHECK(edit_lock_timeout_minutes BETWEEN 1 AND 15)"
            )
        client_columns = {row[1] for row in conn.execute("PRAGMA table_info(clients)")}
        migrations = {
            "document_type": "TEXT DEFAULT ''", "document_number": "TEXT DEFAULT ''",
            "contract_type": "TEXT DEFAULT ''", "contract_expiration": "TEXT DEFAULT ''",
            "sla": "TEXT DEFAULT ''", "monthly_fee": "REAL DEFAULT 0", "payment_type": "TEXT DEFAULT ''",
            "invoice_name": "TEXT DEFAULT ''", "invoice_document": "TEXT DEFAULT ''",
            "invoice_email": "TEXT DEFAULT ''", "invoice_municipal_registration": "TEXT DEFAULT ''",
            "invoice_service_code": "TEXT DEFAULT ''", "invoice_notes": "TEXT DEFAULT ''",
                "invoice_due_day": "INTEGER", "client_domains": "TEXT NOT NULL DEFAULT '[]'",
            "ticket_notify_channels": "TEXT NOT NULL DEFAULT '[]'",
            "ticket_telegram_chat_id": "TEXT NOT NULL DEFAULT ''",
        }
        for column, definition in migrations.items():
            if column not in client_columns:
                conn.execute(f"ALTER TABLE clients ADD COLUMN {column} {definition}")
        ticket_columns = {row[1] for row in conn.execute("PRAGMA table_info(tickets)")}
        if "categorization" not in ticket_columns:
            conn.execute("ALTER TABLE tickets ADD COLUMN categorization TEXT NOT NULL DEFAULT 'Sem categorização'")
        if "categorization_note" not in ticket_columns:
            conn.execute("ALTER TABLE tickets ADD COLUMN categorization_note TEXT NOT NULL DEFAULT ''")
        if "is_archived" not in ticket_columns:
            conn.execute("ALTER TABLE tickets ADD COLUMN is_archived INTEGER NOT NULL DEFAULT 0 CHECK(is_archived IN (0,1))")
        if "archived_at" not in ticket_columns:
            conn.execute("ALTER TABLE tickets ADD COLUMN archived_at TEXT NOT NULL DEFAULT ''")
        if "archived_by" not in ticket_columns:
            conn.execute("ALTER TABLE tickets ADD COLUMN archived_by TEXT NOT NULL DEFAULT ''")
        migrate_ticket_activity_schema(conn)
        machine_columns = {row[1] for row in conn.execute("PRAGMA table_info(machines)")}
        if "client_machine_number" not in machine_columns:
            conn.execute("ALTER TABLE machines ADD COLUMN client_machine_number INTEGER")
        virtualization_migrations = {
            "virtualization_role": "TEXT NOT NULL DEFAULT ''",
            "virtualization_platform": "TEXT NOT NULL DEFAULT ''",
            "virtualization_host_id": "INTEGER REFERENCES machines(id) ON DELETE SET NULL",
        }
        for column, definition in virtualization_migrations.items():
            if column not in machine_columns:
                conn.execute(f"ALTER TABLE machines ADD COLUMN {column} {definition}")
        unnumbered = conn.execute("SELECT id,client_id FROM machines WHERE client_machine_number IS NULL ORDER BY client_id,id").fetchall()
        next_numbers = {}
        used_numbers = {}
        for row in unnumbered:
            client_id = row["client_id"]
            if client_id not in next_numbers:
                used_numbers[client_id] = {r[0] for r in conn.execute("SELECT client_machine_number FROM machines WHERE client_id=? AND client_machine_number IS NOT NULL", (client_id,))}
                next_numbers[client_id] = 1
            while next_numbers[client_id] in used_numbers[client_id]:
                next_numbers[client_id] += 1
            number = next_numbers[client_id]
            if number > 9999:
                raise RuntimeError(f"O cliente interno #{client_id} possui mais de 9.999 máquinas; não foi possível numerá-las.")
            conn.execute("UPDATE machines SET client_machine_number=? WHERE id=?", (number, row["id"]))
            used_numbers[client_id].add(number)
            next_numbers[client_id] = number + 1
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_machines_client_number ON machines(client_id,client_machine_number)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_machines_client ON machines(client_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_clients_contract_expiration ON clients(contract_expiration)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_accesses_machine ON accesses(machine_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_machine_activities_machine_date ON machine_activities(machine_id,activity_date)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_client_emails_client ON client_emails(client_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(username)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_login_limits_updated ON login_rate_limits(updated_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_financial_invoice_due ON financial_invoices(due_date,status,client_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_financial_entry_date ON financial_entries(entry_date,entry_type)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_financial_entry_client ON financial_entries(client_id,entry_date)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_financial_reconciliation_invoice ON financial_reconciliations(invoice_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_financial_reconciliation_target_entry ON financial_reconciliations(target_entry_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_status_updated ON tickets(status,updated_at DESC,id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_client_updated ON tickets(client_id,updated_at DESC,id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_machine_updated ON tickets(machine_id,updated_at DESC,id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ticket_history_ticket ON ticket_history(ticket_id,created_at DESC,id DESC)")
        ensure_lock_schema(conn)
        ensure_client_scope_schema(conn)
        ensure_monitoring_schema(conn)
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_financial_entry_ofx_fitid ON financial_entries(account_fingerprint,external_fitid) WHERE external_fitid IS NOT NULL")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_user_notifications_unread ON user_notifications(user_id,read_at,created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_crm_opportunities_stage_updated ON crm_opportunities(is_archived,stage,updated_at DESC,id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_crm_opportunities_client ON crm_opportunities(client_id,updated_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_crm_activities_opportunity_due ON crm_activities(opportunity_id,status,due_date,id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_proposals_client_updated ON proposals(client_id,updated_at DESC,id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_proposal_revisions_proposal ON proposal_revisions(proposal_id,revision_number DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_proposal_tokens_status_expiry ON proposal_acceptance_tokens(status,expires_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_proposal_tokens_proposal ON proposal_acceptance_tokens(proposal_id,revision_id,status)")
        conn.execute("INSERT OR IGNORE INTO report_settings(id,report_title,company_name,logo_png,updated_at) VALUES(1,'','',NULL,?)", (now(),))
        conn.execute("INSERT OR IGNORE INTO proposal_settings(id,default_heading,default_validity_days,default_orientation,default_intro,updated_at,updated_by) VALUES(1,'Proposta Comercial',30,'portrait','',?,'system')", (now(),))
        if not payment_methods_table_existed:
            for method in ("Boleto", "Transferência", "PIX", "Cartão", "Débito automático", "Outro"):
                conn.execute("INSERT OR IGNORE INTO financial_payment_methods(name,active,created_at,created_by) VALUES(?,1,?,'system')", (method, now()))
        conn.execute("INSERT OR IGNORE INTO system_control(id,maintenance_enabled,updated_at,updated_by) VALUES(1,0,?,'system')", (now(),))
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        bootstrap_password = os.getenv("ADMIN_PASSWORD", "")
        if user_count == 0 and len(bootstrap_password) >= 12:
            bootstrap_username = os.getenv("BOOTSTRAP_ADMIN_USERNAME", "admin").strip() or "admin"
            cursor = conn.execute("INSERT INTO users(username,full_name,role,password_hash,active,can_delete_clients,can_delete_machines,can_access_reports,can_view_access_passwords,created_at,created_by) VALUES(?,?,'admin',?,1,1,1,1,1,?,'system')", (bootstrap_username, os.getenv("BOOTSTRAP_ADMIN_NAME", "Administrador").strip() or "Administrador", hash_password(bootstrap_password), now()))
            conn.execute("INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(?,?,'BOOTSTRAP_ADMIN_CREATED','user',?,'{}',?)", (cursor.lastrowid, bootstrap_username, str(cursor.lastrowid), now()))
    migrate_ticket_status_constraint()


def migrate_ticket_status_constraint():
    """Rebuild only the tickets table to extend its CHECK while retaining dependent rows."""
    conn = sqlite3.connect(DB_PATH, timeout=30)
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        current_sql = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tickets'").fetchone()
        if not current_sql or "Cancelado" in current_sql[0]:
            return
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""CREATE TABLE tickets_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
            machine_id INTEGER REFERENCES machines(id) ON DELETE SET NULL,
            requester_name TEXT NOT NULL DEFAULT '', requester_email TEXT NOT NULL DEFAULT '',
            subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 200),
            description TEXT NOT NULL DEFAULT '' CHECK(length(description) <= 8000),
            status TEXT NOT NULL DEFAULT 'Novo' CHECK(status IN ('Novo','Em triagem','Em andamento','Aguardando cliente','Resolvido','Fechado','Cancelado')),
            priority TEXT NOT NULL DEFAULT 'Normal' CHECK(priority IN ('Baixa','Normal','Alta','Urgente')),
            source TEXT NOT NULL DEFAULT 'Manual' CHECK(source IN ('Manual','E-mail')),
            categorization TEXT NOT NULL DEFAULT 'Sem categorização', categorization_note TEXT NOT NULL DEFAULT '',
            assigned_to INTEGER REFERENCES users(id) ON DELETE SET NULL,
            activity_id INTEGER REFERENCES machine_activities(id) ON DELETE SET NULL,
            created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            resolved_at TEXT NOT NULL DEFAULT '', is_archived INTEGER NOT NULL DEFAULT 0 CHECK(is_archived IN (0,1)),
            archived_at TEXT NOT NULL DEFAULT '', archived_by TEXT NOT NULL DEFAULT ''
        )""")
        conn.execute("""INSERT INTO tickets_new(id,client_id,machine_id,requester_name,requester_email,subject,description,status,priority,source,categorization,categorization_note,assigned_to,activity_id,created_by,created_at,updated_at,resolved_at,is_archived,archived_at,archived_by)
            SELECT id,client_id,machine_id,requester_name,requester_email,subject,description,status,priority,source,categorization,categorization_note,assigned_to,activity_id,created_by,created_at,updated_at,resolved_at,is_archived,archived_at,archived_by FROM tickets""")
        conn.execute("DROP TABLE tickets")
        conn.execute("ALTER TABLE tickets_new RENAME TO tickets")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_status_updated ON tickets(status,updated_at DESC,id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_client_updated ON tickets(client_id,updated_at DESC,id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_machine_updated ON tickets(machine_id,updated_at DESC,id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ticket_history_ticket ON ticket_history(ticket_id,created_at DESC,id DESC)")
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise sqlite3.IntegrityError("A migração dos chamados produziria referências inválidas.")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.close()


def _migrate_table_check(table, check_sql, check_pattern, transform=None):
    """Rebuild a small SQLite settings/account table transactionally, preserving rows."""
    if table not in {"users", "proposal_settings"}:
        raise ValueError("Migração de tabela não permitida.")
    conn = sqlite3.connect(DB_PATH, timeout=30)
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
        if not row or not row[0]:
            return
        original = row[0]
        compact = re.sub(r"\s+", "", original).casefold()
        expected = re.sub(r"\s+", "", check_sql).casefold()
        if expected in compact:
            return
        rewritten = re.sub(check_pattern, check_sql, original, count=1, flags=re.IGNORECASE)
        if rewritten == original:
            rewritten = original.rstrip().rstrip(";")[:-1] + f", {check_sql})"
        rewritten, substitutions = re.subn(
            r"^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"`\[]?" + re.escape(table) + r"[\"`\]]?",
            f"CREATE TABLE {table}_migration", rewritten, count=1, flags=re.IGNORECASE,
        )
        if substitutions != 1:
            raise RuntimeError(f"Não foi possível preparar a migração segura de {table}.")
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(rewritten)
        columns = [item[1] for item in conn.execute(f'PRAGMA table_info("{table}")')]
        quoted = ",".join('"' + name.replace('"', '""') + '"' for name in columns)
        expressions = []
        for name in columns:
            escaped = '"' + name.replace('"', '""') + '"'
            if transform:
                expressions.append(transform(name, escaped))
            else:
                expressions.append(escaped)
        conn.execute(f"INSERT INTO {table}_migration ({quoted}) SELECT {','.join(expressions)} FROM {table}")
        conn.execute(f"DROP TABLE {table}")
        conn.execute(f"ALTER TABLE {table}_migration RENAME TO {table}")
        conn.commit()
        conn.execute("PRAGMA foreign_keys=ON")
    except Exception:
        conn.rollback()
        raise
    finally:
        try:
            conn.execute("PRAGMA foreign_keys=ON")
        except sqlite3.Error:
            pass
        conn.close()


def migrate_user_idle_timeout_constraint():
    allowed = ",".join(str(value) for value in SESSION_TIMEOUT_OPTIONS)
    check = f"CHECK(idle_timeout_minutes IN ({allowed}))"
    pattern = r"CHECK\s*\(\s*idle_timeout_minutes\s+IN\s*\([^)]*\)\s*\)"
    def map_legacy_timeout(name, expression):
        if name == "idle_timeout_minutes":
            return f"CASE WHEN {expression}=3 THEN 5 WHEN {expression} NOT IN ({allowed}) THEN 15 ELSE {expression} END"
        return expression
    _migrate_table_check("users", check, pattern, map_legacy_timeout)


def migrate_proposal_default_intro_constraint():
    check = "CHECK(length(default_intro)<=2000)"
    pattern = r"CHECK\s*\(\s*length\s*\(\s*default_intro\s*\)\s*<=\s*\d+\s*\)"
    _migrate_table_check("proposal_settings", check, pattern)


def recreate_database(backup_password):
    """Save an encrypted pre-reset copy, then clear business data while preserving accounts and audit history."""
    backup_path = DB_PATH.with_name(f"{DB_PATH.stem}.pre-reset-{datetime.now().strftime('%Y%m%d-%H%M%S')}.enc")
    backup_path.write_bytes(create_encrypted_backup(backup_password))
    os.chmod(backup_path, 0o600)
    with db() as conn:
        conn.execute("DELETE FROM user_notifications")
        conn.execute("DELETE FROM financial_invoices")
        conn.execute("DELETE FROM financial_entries")
        conn.execute("DROP TABLE IF EXISTS proposal_acceptance_tokens")
        conn.execute("DROP TABLE IF EXISTS proposal_revisions")
        conn.execute("DROP TABLE IF EXISTS proposals")
        conn.execute("DROP TABLE IF EXISTS proposal_settings")
        conn.execute("DROP TABLE IF EXISTS accesses")
        conn.execute("DROP TABLE IF EXISTS machine_activities")
        conn.execute("DROP TABLE IF EXISTS machines")
        conn.execute("DROP TABLE IF EXISTS client_emails")
        conn.execute("DROP TABLE IF EXISTS clients")
        conn.execute("DROP TABLE IF EXISTS provider_company")
        conn.execute("DROP TABLE IF EXISTS report_settings")
    init_db()
    audit_event("DATABASE_RECREATED", "database", details={"encrypted_backup": backup_path.name})
    return backup_path if backup_path.exists() else None


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def clean_notes(text: str) -> str:
    text = text or ""
    if len(text) > MAX_NOTES:
        raise ValueError(f"As observações podem ter no máximo {MAX_NOTES} caracteres.")
    return text


def _document_chars(value: str) -> str:
    return re.sub(r"[^0-9A-Z]", "", (value or "").upper())


def infer_document_type(value: str) -> str:
    length = len(_document_chars(value))
    return "CPF" if length == 11 else "CNPJ" if length == 14 else ""


def format_document(value: str, doc_type: str = "") -> str:
    raw = _document_chars(value)
    kind = doc_type or infer_document_type(raw)
    if kind == "CPF" and len(raw) == 11 and raw.isdigit():
        return f"{raw[:3]}.{raw[3:6]}.{raw[6:9]}-{raw[9:]}"
    if kind == "CNPJ" and len(raw) == 14:
        return f"{raw[:2]}.{raw[2:5]}.{raw[5:8]}/{raw[8:12]}-{raw[12:]}"
    return value or ""


def normalize_document(value: str, doc_type: str) -> str:
    raw = _document_chars(value)
    if not raw:
        return ""
    if doc_type == "CPF":
        if len(raw) != 11 or not raw.isdigit() or len(set(raw)) == 1:
            raise ValueError("CPF inválido: informe 11 dígitos válidos.")
        digits = [int(c) for c in raw]
        first = (sum(d * w for d, w in zip(digits[:9], range(10, 1, -1))) * 10) % 11 % 10
        second = (sum(d * w for d, w in zip(digits[:9] + [first], range(11, 1, -1))) * 10) % 11 % 10
        if digits[9:] != [first, second]:
            raise ValueError("CPF inválido: os dígitos verificadores não conferem.")
        return raw
    if doc_type == "CNPJ":
        if len(raw) != 14 or not raw[:12].isalnum() or not raw[-2:].isdigit() or len(set(raw)) == 1:
            raise ValueError("CNPJ inválido: informe 14 caracteres válidos.")
        base = [ord(c) - 48 for c in raw[:12]]
        weights1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
        remainder = sum(a * b for a, b in zip(base, weights1)) % 11
        first = 0 if remainder < 2 else 11 - remainder
        weights2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
        remainder = sum(a * b for a, b in zip(base + [first], weights2)) % 11
        second = 0 if remainder < 2 else 11 - remainder
        if raw[-2:] != f"{first}{second}":
            raise ValueError("CNPJ inválido: os dígitos verificadores não conferem.")
        return raw
    raise ValueError("Selecione CPF ou CNPJ para validar o documento.")


def display_date(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    for fmt in ("%Y-%m-%d", "%d/%m/%Y"):
        try:
            return datetime.strptime(value, fmt).strftime("%d/%m/%Y")
        except ValueError:
            pass
    return value


def normalize_date(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    for fmt in ("%d/%m/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).date().isoformat()
        except ValueError:
            pass
    raise ValueError("Data inválida. Informe uma data real no formato DD/MM/AAAA.")


def money_to_cents(value) -> int:
    from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
    try:
        amount = Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError) as exc:
        raise ValueError("Informe um valor monetário válido.") from exc
    if not amount.is_finite() or amount < 0:
        raise ValueError("O valor precisa ser positivo ou zero.")
    return int(amount * 100)


def money_from_cents(value) -> float:
    return int(value or 0) / 100.0


def format_brl(value) -> str:
    return "R$ " + f"{float(value or 0):,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


def previous_calendar_month(today: date | None = None) -> tuple[date, date]:
    """Return the first and last calendar day of the month before today."""
    reference = today or date.today()
    current_month_start = reference.replace(day=1)
    previous_month_end = current_month_start - timedelta(days=1)
    return previous_month_end.replace(day=1), previous_month_end


def next_monthly_due(today: date, due_day: int) -> date:
    due_day = min(max(int(due_day), 1), 31)
    year, month = today.year, today.month
    target_day = min(due_day, calendar.monthrange(year, month)[1])
    candidate = date(year, month, target_day)
    if candidate < today:
        if month == 12:
            year, month = year + 1, 1
        else:
            month += 1
        target_day = min(due_day, calendar.monthrange(year, month)[1])
        candidate = date(year, month, target_day)
    return candidate


def save_integration_setting(setting_key: str, payload: dict):
    encrypted = get_fernet().encrypt(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    with db() as conn:
        conn.execute("""INSERT INTO integration_settings(setting_key,value_encrypted,updated_at,updated_by) VALUES(?,?,?,?)
            ON CONFLICT(setting_key) DO UPDATE SET value_encrypted=excluded.value_encrypted,updated_at=excluded.updated_at,updated_by=excluded.updated_by""",
            (setting_key, encrypted, now(), current_user()["username"] if current_user() else "system"))


def load_integration_setting(setting_key: str) -> dict:
    with db() as conn:
        row = conn.execute("SELECT value_encrypted FROM integration_settings WHERE setting_key=?", (setting_key,)).fetchone()
    if not row:
        return {}
    try:
        value = json.loads(get_fernet().decrypt(bytes(row["value_encrypted"])).decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("As configurações protegidas não podem ser lidas. Verifique a chave APP_ENCRYPTION_KEY.") from exc
    return value if isinstance(value, dict) else {}


def load_ticket_telegram_configs():
    """Return the legacy configuration and all named configurations without exposing secrets."""
    with db() as conn:
        keys = [row[0] for row in conn.execute(
            "SELECT setting_key FROM integration_settings WHERE setting_key='ticket_telegram' OR setting_key LIKE 'ticket_telegram:%' ORDER BY setting_key"
        )]
    configs = []
    for setting_key in keys:
        config = load_integration_setting(setting_key)
        config["id"] = setting_key
        config["name"] = config.get("name") or ("Configuração antiga" if setting_key == "ticket_telegram" else setting_key.split(":", 1)[-1])
        configs.append(config)
    return configs


def encrypt_financial_value(value: str) -> str:
    value = str(value or "")
    return get_fernet().encrypt(value.encode("utf-8")).decode("ascii") if value else ""


def decrypt_financial_value(value: str) -> str:
    value = str(value or "")
    if not value:
        return ""
    try:
        return get_fernet().decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeEncodeError):
        if value.startswith("gAAAA"):
            return "[dado cifrado ilegível]"
        # Permite leitura de eventual dado legado; as novas gravações sempre usam Fernet.
        return value


def refresh_payment_notifications(user_id: int) -> int:
    """Create/refresh alerts only for this active user when their alert permission is enabled."""
    today = date.today()
    with db() as conn:
        user = conn.execute("SELECT id,username,email,role,can_receive_payment_alerts,active FROM users WHERE id=?", (user_id,)).fetchone()
        if not user or not user["active"] or not user["can_receive_payment_alerts"]:
            return 0
        allowed_ids = get_allowed_client_ids(conn, dict(user))
        c_scope, c_params = sql_client_filter("id", allowed_ids)
        ci_scope, ci_params = sql_client_filter("i.client_id", allowed_ids)
        candidates = []
        c_where = "(invoice_due_day IS NOT NULL OR COALESCE(contract_expiration,'')<>'')" + (f" AND {c_scope}" if c_scope else "")
        clients_for_alerts = conn.execute(f"SELECT id,name,company,invoice_due_day,contract_expiration FROM clients WHERE {c_where}", c_params).fetchall()
        for client in clients_for_alerts:
            client_label = client["company"] or client["name"]
            due_day = client["invoice_due_day"]
            if due_day:
                due = next_monthly_due(today, due_day)
                days_left = (due - today).days
                if 0 <= days_left <= 7:
                    invoice_exists = conn.execute("SELECT 1 FROM financial_invoices WHERE client_id=? AND due_date=? AND status<>'Cancelada' LIMIT 1", (client["id"], due.isoformat())).fetchone()
                    if not invoice_exists:
                        candidates.append((f"monthly-invoice:{client['id']}:{due.isoformat()}", "Emitir fatura ou nota", f"{client_label}: vencimento mensal em {days_left} dia(s), em {due.strftime('%d/%m/%Y')}.", "daily"))
            expiration = (client["contract_expiration"] or "").strip()
            if expiration:
                try:
                    contract_date = date.fromisoformat(normalize_date(expiration))
                except ValueError:
                    contract_date = None
                if contract_date:
                    days_left = (contract_date - today).days
                    if 0 <= days_left <= 30:
                        candidates.append((f"contract:{client['id']}:{contract_date.isoformat()}", "Contrato próximo do vencimento", f"{client_label}: contrato vence em {days_left} dia(s), em {contract_date.strftime('%d/%m/%Y') }.", "once"))
        inv_and = f" AND {ci_scope}" if ci_scope else ""
        invoice_rows = conn.execute(f"""SELECT i.id,i.due_date,i.description,c.name,c.company FROM financial_invoices i JOIN clients c ON c.id=i.client_id
            WHERE i.status NOT IN ('Paga','Cancelada') AND i.due_date>=? AND i.due_date<=?{inv_and} ORDER BY i.due_date,i.id""",
            [today.isoformat(), (today + timedelta(days=7)).isoformat(), *ci_params]).fetchall()
        for invoice in invoice_rows:
            due = date.fromisoformat(invoice["due_date"])
            days_left = (due - today).days
            client_label = invoice["company"] or invoice["name"]
            memo = f" — {invoice['description']}" if invoice["description"] else ""
            candidates.append((f"invoice:{invoice['id']}", "Fatura próxima do vencimento", f"{client_label}{memo}: vence em {days_left} dia(s), em {due.strftime('%d/%m/%Y')}.", "daily"))
        for dedupe_key, title, body, frequency in candidates:
            if frequency == "daily":
                conn.execute("""INSERT INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on,read_at,email_sent_on)
                    VALUES(?,?,?,?, 'Financeiro',?,?, '', '')
                    ON CONFLICT(user_id,dedupe_key) DO UPDATE SET title=excluded.title,body=excluded.body,created_at=excluded.created_at,last_reminded_on=excluded.last_reminded_on,read_at='',email_sent_on=''
                    WHERE user_notifications.last_reminded_on<>excluded.last_reminded_on""",
                    (user_id, dedupe_key, title, body, now(), today.isoformat()))
            else:
                conn.execute("INSERT OR IGNORE INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) VALUES(?,?,?,?, 'Financeiro',?,?)",
                    (user_id, dedupe_key, title, body, now(), today.isoformat()))
        new_alert_count = conn.execute("SELECT COUNT(*) FROM user_notifications WHERE user_id=? AND last_reminded_on=?", (user_id, today.isoformat())).fetchone()[0]
        email_address = (user["email"] or "").strip()
        email_jobs = []
    smtp_config = load_integration_setting("smtp")
    if smtp_config.get("enabled") and email_address:
        with db() as conn:
            email_jobs = [dict(row) for row in conn.execute("SELECT id,title,body FROM user_notifications WHERE user_id=? AND last_reminded_on=? AND email_sent_on='' AND email_attempted_on<>?", (user_id, today.isoformat(), today.isoformat())).fetchall()]
            if email_jobs:
                ids = [item["id"] for item in email_jobs]
                placeholders = ",".join("?" for _ in ids)
                conn.execute(f"UPDATE user_notifications SET email_attempted_on=? WHERE id IN ({placeholders}) AND email_sent_on='' AND email_attempted_on<>?", [today.isoformat(), *ids, today.isoformat()])
    for item in email_jobs:
        try:
            send_configured_email(smtp_config, email_address, item["title"], item["body"])
            with db() as conn:
                conn.execute("UPDATE user_notifications SET email_sent_on=? WHERE id=? AND email_sent_on=''", (today.isoformat(), item["id"]))
        except Exception as exc:
            audit_event("PAYMENT_ALERT_EMAIL_FAILED", "notification", item["id"], {"error_type": type(exc).__name__})
    return int(new_alert_count)


def get_user_notifications(user_id: int, unread_only=False, limit=50):
    with db() as conn:
        query = "SELECT * FROM user_notifications WHERE user_id=?"
        params = [user_id]
        if unread_only:
            query += " AND read_at=''"
        query += " ORDER BY created_at DESC,id DESC LIMIT ?"
        params.append(max(1, min(int(limit), 200)))
        return [dict(row) for row in conn.execute(query, params).fetchall()]


def mark_user_notifications_read(user_id: int):
    with db() as conn:
        conn.execute("UPDATE user_notifications SET read_at=? WHERE user_id=? AND read_at=''", (now(), user_id))


def create_permission_alert(module: str, dedupe_key: str, title: str, body: str, target_page: str, client_id: int | None = None):
    """Create one deduplicated in-app alert for active accounts allowed to view a module."""
    if module not in APP_MODULES:
        raise ValueError("Módulo de alerta inválido.")
    stamp = now()
    with db() as conn:
        for account in conn.execute("SELECT id,role,module_permissions FROM users WHERE active=1"):
            allowed = account["role"] == "admin"
            if not allowed:
                try:
                    permissions = json.loads(account["module_permissions"] or "{}")
                except (TypeError, json.JSONDecodeError):
                    permissions = {}
                allowed = isinstance(permissions, dict) and permissions.get(module) in ("view", "edit")
            if allowed and client_id is not None and account["role"] != "admin":
                allowed = is_client_allowed(conn, dict(account), client_id)
            if allowed:
                conn.execute("INSERT OR IGNORE INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) VALUES(?,?,?,?,?,?,?)",
                    (account["id"], dedupe_key, title[:200], body[:1000], target_page, stamp, stamp[:10]))


def create_admin_alert(dedupe_key: str, title: str, body: str, target_page: str = "Auditoria"):
    stamp = now()
    with db() as conn:
        conn.execute("INSERT OR IGNORE INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) SELECT id,?,?,?,?,?,? FROM users WHERE active=1 AND role='admin'",
            (dedupe_key, title[:200], body[:1000], target_page, stamp, stamp[:10]))


def project_contract_value(monthly_fee, contract_expiration="", as_of=None):
    """Estimate fixed monthly contract revenue from today through the cutoff, prorating partial months by days."""
    start_date = as_of or date.today()
    raw_expiration = (contract_expiration or "").strip()
    if raw_expiration:
        try:
            cutoff = date.fromisoformat(normalize_date(raw_expiration))
            cutoff_label = f"vencimento em {cutoff.strftime('%d/%m/%Y')}"
        except ValueError:
            cutoff = date(start_date.year, 12, 31)
            cutoff_label = f"31/12/{start_date.year} (fim do ano; vencimento inválido)"
    else:
        cutoff = date(start_date.year, 12, 31)
        cutoff_label = f"31/12/{start_date.year} (fim do ano; sem vencimento cadastrado)"
    if cutoff < start_date:
        return 0.0, cutoff, f"contrato vencido em {cutoff.strftime('%d/%m/%Y')}"

    amount = 0.0
    cursor = start_date
    monthly_value = float(monthly_fee or 0)
    while cursor <= cutoff:
        days_in_month = calendar.monthrange(cursor.year, cursor.month)[1]
        month_end = date(cursor.year, cursor.month, days_in_month)
        segment_end = min(cutoff, month_end)
        included_days = (segment_end - cursor).days + 1
        amount += monthly_value * included_days / days_in_month
        cursor = segment_end + timedelta(days=1)
    return round(amount, 2), cutoff, cutoff_label


def normalize_ip(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError("Endereço IP inválido. Informe um IPv4 ou IPv6 válido, sem hostname ou máscara CIDR.") from exc


def run_database_consistency_audit():
    """Run an explicit, read-only database check; return counts and ID samples only."""
    results = []

    def add_check(name, count, examples, recommendation, severity="Atenção"):
        results.append({
            "Resultado": "OK" if not count else severity,
            "Verificação": name,
            "Ocorrências": int(count),
            "Amostras (IDs)": ", ".join(str(item) for item in examples[:10]) or "—",
            "Recomendação": recommendation if count else "Nenhuma ação necessária.",
        })

    with db() as conn:
        quick_values = [row[0] for row in conn.execute("PRAGMA quick_check").fetchall()]
        quick_ok = quick_values == ["ok"]
        add_check("PRAGMA quick_check", 0 if quick_ok else len(quick_values), [] if quick_ok else quick_values[:10], "Investigue corrupção estrutural, interrompa gravações e faça cópia antes de qualquer reparo.", "Erro")

        fk_count = 0
        fk_examples = []
        for fk_row in conn.execute("PRAGMA foreign_key_check"):
            fk_count += 1
            if len(fk_examples) < 10:
                fk_examples.append(f"{fk_row[0]}:{fk_row[1]}")
        add_check("Referências de chave estrangeira", fk_count, fk_examples, "Corrija os registros órfãos após backup; não exclua linhas automaticamente.", "Erro")

        invalid_documents = []
        invalid_document_count = 0
        for row in conn.execute("SELECT id,document_type,document_number FROM clients WHERE COALESCE(TRIM(document_number),'')<>''"):
            try:
                normalize_document(row[2], row[1])
            except (ValueError, TypeError):
                invalid_document_count += 1
                if len(invalid_documents) < 10:
                    invalid_documents.append(row[0])
        add_check("CPF/CNPJ cadastrado inválido", invalid_document_count, invalid_documents, "Revise o tipo/documento no cadastro do cliente; a checagem não altera dados.")

        invalid_dates = []
        invalid_date_count = 0
        for table, column, query in (
            ("clientes", "contract_expiration", "SELECT id,contract_expiration FROM clients WHERE COALESCE(TRIM(contract_expiration),'')<>''"),
            ("faturas/NFS-e", "due_date", "SELECT id,due_date FROM financial_invoices"),
            ("lançamentos financeiros", "entry_date", "SELECT id,entry_date FROM financial_entries"),
            ("atividades de máquinas", "activity_date", "SELECT id,activity_date FROM machine_activities"),
        ):
            for row in conn.execute(query):
                try:
                    normalize_date(row[1])
                except (ValueError, TypeError):
                    invalid_date_count += 1
                    if len(invalid_dates) < 10:
                        invalid_dates.append(f"{table}#{row[0]}:{column}")
        add_check("Datas inválidas ou fora do formato esperado", invalid_date_count, invalid_dates, "Corrija a data no respectivo cadastro; use AAAA-MM-DD no armazenamento.")

        invalid_ips = []
        invalid_ip_count = 0
        for row in conn.execute("SELECT id,ip_address FROM machines WHERE COALESCE(TRIM(ip_address),'')<>''"):
            try:
                normalize_ip(row[1])
            except ValueError:
                invalid_ip_count += 1
                if len(invalid_ips) < 10:
                    invalid_ips.append(row[0])
        add_check("Endereços IP inválidos", invalid_ip_count, invalid_ips, "Revise IPs que não sejam IPv4/IPv6 válidos; a auditoria não mostra o endereço.")

        bad_money = []
        bad_money_count = 0
        for row in conn.execute("SELECT id,monthly_fee FROM clients"):
            try:
                amount = float(row[1] or 0)
            except (ValueError, TypeError):
                amount = -1
            if not math.isfinite(amount) or amount < 0:
                bad_money_count += 1
                if len(bad_money) < 10:
                    bad_money.append(f"cliente#{row[0]}")
        for table_name, query in (
            ("fatura", "SELECT id,amount_cents FROM financial_invoices WHERE amount_cents<=0"),
            ("lançamento", "SELECT id,amount_cents FROM financial_entries WHERE amount_cents<=0"),
        ):
            for row in conn.execute(query):
                bad_money_count += 1
                if len(bad_money) < 10:
                    bad_money.append(f"{table_name}#{row[0]}")
        add_check("Valores financeiros negativos, não finitos ou zerados", bad_money_count, bad_money, "Revise os valores e preserve o vínculo com conciliações antes de qualquer correção.")

        duplicate_machine_ids = conn.execute("SELECT COUNT(*) FROM (SELECT client_id,client_machine_number FROM machines WHERE client_machine_number IS NOT NULL GROUP BY client_id,client_machine_number HAVING COUNT(*)>1)").fetchone()[0]
        duplicate_machine_samples = [f"cliente#{row[0]} ID{int(row[1]):04d}" for row in conn.execute("SELECT client_id,client_machine_number FROM machines WHERE client_machine_number IS NOT NULL GROUP BY client_id,client_machine_number HAVING COUNT(*)>1 LIMIT 10")]
        add_check("IDs de máquinas repetidos dentro do cliente", duplicate_machine_ids, duplicate_machine_samples, "Defina identificadores únicos por cliente antes de corrigir; confira referências de acessos e atividades.")

        mismatched_ticket_machines = conn.execute("SELECT COUNT(*) FROM tickets t JOIN machines m ON m.id=t.machine_id WHERE t.client_id IS NULL OR t.client_id<>m.client_id").fetchone()[0]
        mismatched_ticket_samples = [row[0] for row in conn.execute("SELECT t.id FROM tickets t JOIN machines m ON m.id=t.machine_id WHERE t.client_id IS NULL OR t.client_id<>m.client_id LIMIT 10")]
        add_check("Chamados com máquina de outro cliente", mismatched_ticket_machines, mismatched_ticket_samples, "Corrija cliente/máquina no chamado; preserve o histórico e a trilha de auditoria.")

        over_reconciled = conn.execute("""SELECT COUNT(*) FROM financial_invoices i
            WHERE (SELECT COALESCE(SUM(r.amount_cents),0) FROM financial_reconciliations r WHERE r.invoice_id=i.id)>i.amount_cents""").fetchone()[0]
        over_reconciled_samples = [row[0] for row in conn.execute("""SELECT i.id FROM financial_invoices i
            WHERE (SELECT COALESCE(SUM(r.amount_cents),0) FROM financial_reconciliations r WHERE r.invoice_id=i.id)>i.amount_cents LIMIT 10""")]
        add_check("Faturas com conciliação acima do valor cadastrado", over_reconciled, over_reconciled_samples, "Revise conciliações e valor da fatura antes de alterar qualquer lançamento.")

    return results


def current_user_allowed_client_ids(conn=None):
    user = current_user()
    if not user:
        return None
    if conn is not None:
        return get_allowed_client_ids(conn, user)
    with db() as c:
        return get_allowed_client_ids(c, user)


def get_clients(respect_scope: bool = True):
    with db() as conn:
        allowed = current_user_allowed_client_ids(conn) if respect_scope else None
        clause, params = sql_client_filter("id", allowed)
        where_sql = f" WHERE {clause}" if clause else ""
        return conn.execute(f"SELECT * FROM clients{where_sql} ORDER BY name COLLATE NOCASE", params).fetchall()


def get_client_emails(client_id):
    with db() as conn:
        return [dict(row) for row in conn.execute("SELECT description,email FROM client_emails WHERE client_id=? ORDER BY id", (client_id,)).fetchall()]


def client_domain_catalog(conn):
    rows = conn.execute("SELECT id,client_domains FROM clients ORDER BY id").fetchall()
    catalog = []
    for row in rows:
        try:
            domains = json.loads(row["client_domains"] or "[]")
        except (TypeError, json.JSONDecodeError):
            domains = []
        catalog.append({"id": row["id"], "domains": domains if isinstance(domains, list) else []})
    return catalog


def send_ticket_telegram_notification(ticket_id, event_type, details="", assignee_email=""):
    """Dispatch an enabled internal event after commit without recording message contents."""
    try:
        telegram_configs = load_ticket_telegram_configs()
        telegram_config = next((item for item in telegram_configs if item.get("enabled")), {})
        notification_config = load_integration_setting("ticket_notifications")
        if not notification_config:
            legacy_flags = {"opening": "notify_opening", "movement": "notify_movement", "closure": "notify_closure"}
            notification_config = {
                "channels": ["telegram"] if telegram_config.get("enabled") else [],
                "email_recipients": [],
                **({"notify_opening": telegram_config.get("notify_opening", True), "notify_movement": telegram_config.get("notify_movement", True), "notify_closure": telegram_config.get("notify_closure", True)} if event_type in legacy_flags else {}),
            }
        smtp_config = load_integration_setting("smtp")
        with db() as conn:
            ticket = conn.execute("SELECT t.id,t.subject,t.status,t.assigned_to,u.email AS assignee_email,u.telegram_chat_id AS assignee_telegram_chat_id FROM tickets t LEFT JOIN users u ON u.id=t.assigned_to AND u.active=1 WHERE t.id=?", (ticket_id,)).fetchone()
        if not ticket:
            return None
        from ticket_events import dispatch_internal_ticket_event
        result = dispatch_internal_ticket_event(
            dict(ticket), event_type, details, telegram_config=telegram_config, telegram_configs=telegram_configs,
            notification_config=notification_config, smtp_config=smtp_config,
            assignee_email=assignee_email or ticket["assignee_email"] or "",
            assignee_telegram_chat_id=ticket["assignee_telegram_chat_id"] or "",
            telegram_sender=send_telegram_message, email_sender=send_configured_email,
        )
        if result["telegram_attempted"] or result["email_attempted"] or result["assignee_email_attempted"] or result["assignee_telegram_attempted"]:
            audit_event("TICKET_NOTIFICATION_DISPATCH", "ticket", ticket_id, {"event": event_type, "telegram_sent": result["telegram"], "team_email_sent": result["email_count"], "assignee_email_sent": result["assignee_email"], "assignee_telegram_sent": result["assignee_telegram"], "failed_count": result["failed"]})
        return result
    except Exception as exc:
        try:
            audit_event("TICKET_TELEGRAM_FAILED", "ticket", ticket_id, {"event": event_type, "error_type": type(exc).__name__})
        except Exception:
            pass
        return False


def notify_client_ticket_activity(ticket_id, *, email_address="", telegram_chat_id="", details=""):
    """Send an explicitly selected customer notice after confirmed machine work."""
    with db() as conn:
        ticket = conn.execute("SELECT t.id,t.subject,t.status,t.client_id,c.ticket_telegram_chat_id FROM tickets t LEFT JOIN clients c ON c.id=t.client_id WHERE t.id=?", (ticket_id,)).fetchone()
    if not ticket:
        return {"email_sent": False, "telegram_sent": False, "failed": 0}
    summary = str(details or "Atividade executada e registrada no chamado").strip()[:500]
    message = format_ticket_notification(ticket["id"], ticket["subject"], ticket["status"], "activity", summary)
    outcome = {"email_sent": False, "telegram_sent": False, "failed": 0}
    if email_address:
        try:
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", str(email_address).strip()):
                raise ValueError("E-mail do cliente inválido.")
            with db() as conn:
                allowed_addresses = {str(row[0] or "").strip().casefold() for row in conn.execute("SELECT email FROM clients WHERE id=? UNION ALL SELECT email FROM client_emails WHERE client_id=?", (ticket["client_id"], ticket["client_id"]))}
            if str(email_address).strip().casefold() not in allowed_addresses:
                raise ValueError("O e-mail selecionado não está cadastrado para este cliente.")
            smtp_config = load_integration_setting("smtp")
            if not smtp_config.get("enabled"):
                raise RuntimeError("SMTP desabilitado")
            send_configured_email(smtp_config, email_address, f"Atualização do chamado #{ticket['id']}", message)
            outcome["email_sent"] = True
        except Exception:
            outcome["failed"] += 1
    if telegram_chat_id:
        try:
            telegram_config = next((config for config in load_ticket_telegram_configs() if config.get("enabled")), {})
            if not telegram_config.get("enabled") or telegram_chat_id != str(ticket["ticket_telegram_chat_id"] or ""):
                raise RuntimeError("Telegram desabilitado")
            send_telegram_message(telegram_config.get("bot_token", ""), telegram_chat_id, message)
            outcome["telegram_sent"] = True
        except Exception:
            outcome["failed"] += 1
    audit_event("CLIENT_TICKET_ACTIVITY_NOTIFICATION", "ticket", ticket_id, {"email_selected": bool(email_address), "email_sent": outcome["email_sent"], "telegram_selected": bool(telegram_chat_id), "telegram_sent": outcome["telegram_sent"], "failed_count": outcome["failed"]})
    return outcome


def store_incoming_ticket_messages(messages, mailbox_key):
    """Create deduplicated tickets from already parsed messages in one DB transaction."""
    if not is_admin():
        raise PermissionError("Somente um administrador pode sincronizar a caixa de chamados.")
    actor = current_user()
    with db() as conn:
        catalog = client_domain_catalog(conn)
        timestamp = now()
        def audit_import(ticket_id, client_id, categorization, message_id_hash):
            audit_event("CREATE_TICKET_FROM_EMAIL", "ticket", ticket_id, {"client_id": client_id, "categorization": categorization, "message_id_hash": message_id_hash}, actor=actor, connection=conn)
        def audit_movement(ticket_id, message_id_hash, body_length):
            audit_event("ADD_TICKET_EMAIL_MOVEMENT", "ticket", ticket_id, {"message_id_sha256": message_id_hash, "body_length": int(body_length)}, actor=actor, connection=conn)
        result = persist_incoming_tickets(conn, messages, mailbox_key, catalog, timestamp, actor["username"], audit_import, audit_movement)
    for item in result.get("tickets", []):
        create_permission_alert("tickets", f"ticket-open:{item['ticket_id']}", "Novo chamado aberto", f"Chamado #{item['ticket_id']} foi criado por e-mail.", "Chamados")
        send_ticket_telegram_notification(item["ticket_id"], "opening", "Criado por e-mail")
    for index, item in enumerate(result.get("movements", []), start=1):
        create_permission_alert("tickets", f"ticket-email-reply:{item['ticket_id']}:{timestamp}:{index}", "Nova movimentação em chamado", f"Chamado #{item['ticket_id']} recebeu uma resposta por e-mail.", "Chamados")
        send_ticket_telegram_notification(item["ticket_id"], "movement", "Nova resposta recebida por e-mail")
    return {"created": result["created"], "duplicates": result["duplicates"], "moved": int(result.get("moved", 0))}


def create_manual_ticket(client_id, machine_id, requester_name, requester_email, subject, description, priority, assigned_to):
    if not can_manage_tickets():
        raise PermissionError("Você não tem permissão para criar chamados.")
    subject = str(subject or "").strip()
    description = str(description or "").strip()
    requester_name = str(requester_name or "").strip()[:200]
    requester_email = str(requester_email or "").strip()[:320]
    if not subject or len(subject) > 200 or len(description) > 8000:
        raise ValueError("Informe um assunto de até 200 caracteres e uma descrição de até 8.000 caracteres.")
    if priority not in ("Baixa", "Normal", "Alta", "Urgente"):
        raise ValueError("Prioridade inválida.")
    if requester_email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", requester_email):
        raise ValueError("E-mail do solicitante inválido.")
    actor = current_user()
    with db() as conn:
        if client_id is not None and not conn.execute("SELECT 1 FROM clients WHERE id=?", (client_id,)).fetchone():
            raise ValueError("O cliente selecionado não existe.")
        if not is_client_allowed(conn, actor, client_id):
            raise PermissionError("Seu perfil não tem acesso ao cliente selecionado.")
        if machine_id is not None:
            machine = conn.execute("SELECT client_id FROM machines WHERE id=?", (machine_id,)).fetchone()
            if not machine or machine["client_id"] != client_id:
                raise ValueError("A máquina deve pertencer ao cliente selecionado.")
        if assigned_to is not None and not conn.execute("SELECT 1 FROM users WHERE id=? AND active=1", (assigned_to,)).fetchone():
            raise ValueError("O responsável selecionado não está ativo.")
        stamp = now()
        categorization = "Manual" if client_id is not None else "Sem categorização"
        cur = conn.execute("""INSERT INTO tickets(client_id,machine_id,requester_name,requester_email,subject,description,status,priority,source,categorization,assigned_to,created_by,created_at,updated_at)
            VALUES(?,?,?,?,?,?,'Novo',?,'Manual',?,?,?,?,?)""", (client_id, machine_id, requester_name, requester_email, subject, description, priority, categorization, assigned_to, actor["username"], stamp, stamp))
        ticket_id = cur.lastrowid
        conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Criação','',?,?,?,'system')", (ticket_id, "Chamado criado manualmente", actor["username"], stamp))
        audit_event("CREATE_TICKET", "ticket", ticket_id, {"client_id": client_id, "machine_id": machine_id, "priority": priority}, actor=actor, connection=conn)
    send_ticket_telegram_notification(ticket_id, "opening", "Criado manualmente")
    create_permission_alert("tickets", f"ticket-open:{ticket_id}", "Novo chamado aberto", f"Chamado #{ticket_id} foi criado manualmente.", "Chamados", client_id=client_id)
    if assigned_to is not None:
        send_ticket_telegram_notification(ticket_id, "assignment", "Responsável definido na criação")
    return ticket_id


def save_client_emails(conn, client_id, rows):
    conn.execute("DELETE FROM client_emails WHERE client_id=?", (client_id,))
    for row in rows:
        description = str(row.get("Descrição", "") or "").strip()
        email_value = str(row.get("E-mail", "") or "").strip()
        if email_value:
            conn.execute("INSERT INTO client_emails(client_id,description,email,created_at) VALUES(?,?,?,?)", (client_id, description or "Geral", email_value, now()))


def get_machine_count(company=None, client_id=None):
    with db() as conn:
        query = "SELECT COUNT(*) FROM machines m"
        params, conditions = [], []
        if company and company != "Todas as empresas":
            query += " JOIN clients c ON c.id=m.client_id"
            conditions.append("COALESCE(NULLIF(c.company,''),c.name)=?")
            params.append(company)
        if client_id is not None:
            conditions.append("m.client_id=?")
            params.append(int(client_id))
        scope_clause, scope_params = sql_client_filter("m.client_id", current_user_allowed_client_ids(conn))
        if scope_clause:
            conditions.append(scope_clause)
            params.extend(scope_params)
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        return conn.execute(query, params).fetchone()[0]


def machine_pagination_controls(total, key_prefix):
    page_size_col, page_col = st.columns([1, 2])
    page_size = page_size_col.selectbox("Máquinas por página", [25, 50, 100], index=1, key=f"{key_prefix}_page_size")
    pages = max(1, (int(total) + int(page_size) - 1) // int(page_size))
    page_key = f"{key_prefix}_page_{total}_{page_size}"
    page_number = page_col.number_input("Página", min_value=1, max_value=pages, value=1, step=1, key=page_key)
    first_item = (int(page_number) - 1) * int(page_size) + 1 if total else 0
    last_item = min(int(total), int(page_number) * int(page_size))
    st.caption(f"Exibindo {first_item}–{last_item} de {total} máquinas.")
    return int(page_size), int(page_number)


def get_machines(company=None, limit=None, offset=0, client_id=None):
    with db() as conn:
        query = "SELECT m.*, c.name AS client_name, c.company AS client_company, vh.name AS virtualization_host_name, vh.client_machine_number AS virtualization_host_number FROM machines m JOIN clients c ON c.id=m.client_id LEFT JOIN machines vh ON vh.id=m.virtualization_host_id"
        params, conditions = [], []
        if company and company != "Todas as empresas":
            conditions.append("COALESCE(NULLIF(c.company,''),c.name)=?")
            params.append(company)
        if client_id is not None:
            conditions.append("m.client_id=?")
            params.append(int(client_id))
        scope_clause, scope_params = sql_client_filter("m.client_id", current_user_allowed_client_ids(conn))
        if scope_clause:
            conditions.append(scope_clause)
            params.extend(scope_params)
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY COALESCE(NULLIF(c.company,''),c.name),m.name,m.id"
        if limit is not None:
            query += " LIMIT ? OFFSET ?"
            params.extend((max(1, int(limit)), max(0, int(offset))))
        rows = conn.execute(query, params).fetchall()
        machines = [dict(row) for row in rows]
        hosted_vms = {machine["id"]: [] for machine in machines if machine["virtualization_role"] == "Virtualizador"}
        host_ids = list(hosted_vms)
        for start in range(0, len(host_ids), 800):
            chunk = host_ids[start:start + 800]
            placeholders = ",".join("?" for _ in chunk)
            for vm in conn.execute(f"SELECT id,client_id,virtualization_host_id,client_machine_number,name FROM machines WHERE virtualization_role='VM' AND virtualization_host_id IN ({placeholders}) ORDER BY name COLLATE NOCASE,id", chunk):
                if vm["virtualization_host_id"] in hosted_vms:
                    hosted_vms[vm["virtualization_host_id"]].append(dict(vm))
        for machine in machines:
            machine["hosted_vms"] = hosted_vms.get(machine["id"], [])
        return machines


def get_virtualization_candidates(client_id, role, exclude_id=None):
    query = "SELECT id,client_machine_number,name,virtualization_host_id FROM machines WHERE client_id=? AND virtualization_role=?"
    params = [client_id, role]
    if exclude_id is not None:
        query += " AND id<>?"
        params.append(exclude_id)
    query += " ORDER BY name COLLATE NOCASE,id"
    with db() as conn:
        return conn.execute(query, params).fetchall()


def get_hosted_vms(client_id, host_id):
    with db() as conn:
        return conn.execute("SELECT id,client_machine_number,name FROM machines WHERE client_id=? AND virtualization_role='VM' AND virtualization_host_id=? ORDER BY name COLLATE NOCASE,id", (client_id, host_id)).fetchall()


def machine_virtualization_summary(machine):
    if machine["virtualization_role"] == "Virtualizador":
        vms = machine.get("hosted_vms") if isinstance(machine, dict) else None
        if vms is None:
            vms = get_hosted_vms(machine["client_id"], machine["id"])
        names = ", ".join(f"{vm['name']} (ID{vm['client_machine_number']:04d})" for vm in vms) or "nenhuma VM vinculada"
        return f"É virtualizador ({machine['virtualization_platform'] or 'plataforma não informada'}) · VMs hospedadas: {names}"
    if machine["virtualization_role"] == "VM":
        host = machine["virtualization_host_name"] or "não selecionado"
        host_id = f" (ID{machine['virtualization_host_number']:04d})" if machine["virtualization_host_number"] is not None else ""
        return f"É uma VM · Virtualizador: {host}{host_id}"
    return "Não é Virtualizador nem VM"


def build_client_statistics_sections(machines):
    operating_system_labels = {}
    service_counts = {}
    service_names = {}
    detail_rows = []
    for machine in machines:
        os_name = (machine["operating_system"] or "").strip() or "Não informado"
        operating_system_labels.setdefault(os_name.casefold(), os_name)
        service_list = []
        for raw_service in (machine["services"] or "").split(","):
            service = raw_service.strip()
            if service and service.casefold() not in {value.casefold() for value in service_list}:
                service_list.append(service)
                key = service.casefold()
                service_names.setdefault(key, service)
                service_counts[key] = service_counts.get(key, 0) + 1
        detail_rows.append([f"ID{machine['client_machine_number']:04d}", machine["name"], os_name, ", ".join(service_list) or "Nenhum serviço informado"])

    os_counts = {}
    for machine in machines:
        label = (machine["operating_system"] or "").strip() or "Não informado"
        key = label.casefold()
        os_counts[key] = os_counts.get(key, 0) + 1
    os_rows = [[operating_system_labels[key], count] for key, count in sorted(os_counts.items(), key=lambda item: (-item[1], operating_system_labels[item[0]].casefold()))]
    service_rows = [[service_names[key], count] for key, count in sorted(service_counts.items(), key=lambda item: (-item[1], service_names[item[0]].casefold()))]
    if not service_rows:
        service_rows = [["Nenhum serviço cadastrado", 0]]
    details = [
        {"title": "Estatística por sistema operacional", "headers": ["Sistema operacional", "Máquinas"], "rows": os_rows or [["Nenhuma máquina cadastrada", 0]], "chart": build_horizontal_bar_chart([(row[0], row[1]) for row in os_rows]), "description": "Contagem de máquinas por sistema operacional."},
        {"title": "Estatística por serviço cadastrado", "headers": ["Serviço", "Máquinas"], "rows": service_rows, "chart": build_horizontal_bar_chart([(row[0], row[1]) for row in service_rows if row[1] > 0]), "description": "Cada serviço é contado uma vez por máquina; a tabela detalhada abaixo informa os serviços de cada equipamento."},
        {"title": "Detalhamento por máquina", "headers": ["ID", "Nome da máquina", "Sistema operacional", "Serviços cadastrados"], "rows": detail_rows},
    ]
    return details


def get_machine_activities(machine_id, date_from="", date_to=""):
    query = "SELECT * FROM machine_activities WHERE machine_id=?"
    params = [machine_id]
    if date_from:
        query += " AND activity_date>=?"
        params.append(date_from)
    if date_to:
        query += " AND activity_date<=?"
        params.append(date_to)
    query += " ORDER BY activity_date DESC,start_time DESC,id DESC"
    with db() as conn:
        return conn.execute(query, params).fetchall()


def get_machine_activities_bulk(machines, date_from="", date_to=""):
    """Load activity rows for a machine collection using bounded SQL batches."""
    machine_ids = [int(machine["id"]) for machine in machines]
    activities = {machine_id: [] for machine_id in machine_ids}
    with db() as conn:
        for start in range(0, len(machine_ids), 800):
            chunk = machine_ids[start:start + 800]
            placeholders = ",".join("?" for _ in chunk)
            query = f"SELECT * FROM machine_activities WHERE machine_id IN ({placeholders})"
            params = list(chunk)
            if date_from:
                query += " AND activity_date>=?"
                params.append(date_from)
            if date_to:
                query += " AND activity_date<=?"
                params.append(date_to)
            query += " ORDER BY machine_id,activity_date DESC,start_time DESC,id DESC"
            for row in conn.execute(query, params):
                activities[row["machine_id"]].append(dict(row))
    return activities


def update_machine_activity(activity_id, machine_id, activity_date, start_time, end_time, description):
    if not is_admin():
        raise PermissionError("Somente administradores podem editar atividades de máquinas.")
    activity_date_text = activity_date.isoformat() if isinstance(activity_date, date) else str(activity_date)
    start_text = start_time.strftime("%H:%M") if hasattr(start_time, "strftime") else str(start_time)
    end_text = end_time.strftime("%H:%M") if hasattr(end_time, "strftime") else str(end_time)
    description_text = str(description).strip()
    if not description_text:
        raise ValueError("Informe a descrição da atividade.")
    if len(description_text) > MAX_ACTIVITY_DESCRIPTION:
        raise ValueError(f"A descrição pode ter até {MAX_ACTIVITY_DESCRIPTION} caracteres.")
    try:
        date.fromisoformat(activity_date_text)
        datetime.strptime(start_text, "%H:%M")
        datetime.strptime(end_text, "%H:%M")
    except ValueError as exc:
        raise ValueError("Informe uma data e horários válidos.") from exc
    if end_text <= start_text:
        raise ValueError("A hora de fim deve ser posterior à hora de início no mesmo dia.")

    with db() as conn:
        existing = conn.execute(
            "SELECT a.id,a.machine_id,a.activity_date,a.start_time,a.end_time,a.description,m.name AS machine_name,m.client_machine_number,c.name AS client_name,c.company AS client_company "
            "FROM machine_activities a JOIN machines m ON m.id=a.machine_id JOIN clients c ON c.id=m.client_id WHERE a.id=? AND a.machine_id=?",
            (activity_id, machine_id),
        ).fetchone()
        if not existing:
            raise ValueError("A atividade não existe ou não pertence a esta máquina.")
        before = {key: existing[key] for key in ("activity_date", "start_time", "end_time", "description")}
        conn.execute(
            "UPDATE machine_activities SET activity_date=?,start_time=?,end_time=?,description=? WHERE id=? AND machine_id=?",
            (activity_date_text, start_text, end_text, description_text, activity_id, machine_id),
        )
        machine_details = {
            "client": existing["client_company"] or existing["client_name"],
            "machine_name": existing["machine_name"],
            "machine_number": existing["client_machine_number"],
        }
    after = {"activity_date": activity_date_text, "start_time": start_text, "end_time": end_text, "description": description_text}
    audit_event("UPDATE", "machine_activity", activity_id, {"machine_id": machine_id, "machine": machine_details, "before": before, "after": after})


def build_machine_access_report_rows(machines):
    """Return report rows for access metadata only; encrypted passwords are never queried."""
    machine_ids = [machine["id"] for machine in machines]
    if not machine_ids:
        return []
    access_map = {machine_id: [] for machine_id in machine_ids}
    with db() as conn:
        for start in range(0, len(machine_ids), 800):
            chunk = machine_ids[start:start + 800]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT machine_id,service_name,username,url,notes FROM accesses WHERE machine_id IN ({placeholders}) ORDER BY machine_id,service_name COLLATE NOCASE,id",
                chunk,
            ).fetchall()
            for row in rows:
                access_map[row["machine_id"]].append(row)
    report_rows = []
    for machine in machines:
        machine_id = machine["id"]
        machine_label = f"ID{machine['client_machine_number']:04d}"
        entries = access_map.get(machine_id, [])
        if not entries:
            report_rows.append([machine_label, machine["name"], "Nenhum acesso cadastrado", "—", "—", "—"])
            continue
        for access in entries:
            report_rows.append([
                machine_label,
                machine["name"],
                access["service_name"] or "—",
                access["username"] or "—",
                access["url"] or "—",
                access["notes"] or "—",
            ])
    return report_rows


def next_machine_number(conn, client_id):
    used = {row[0] for row in conn.execute("SELECT client_machine_number FROM machines WHERE client_id=? AND client_machine_number IS NOT NULL", (client_id,))}
    for number in range(1, 10000):
        if number not in used:
            return number
    raise ValueError("Este cliente já atingiu o limite de 9.999 máquinas cadastradas.")


def get_companies():
    with db() as conn:
        clause, params = sql_client_filter("id", current_user_allowed_client_ids(conn))
        where_sql = f" WHERE {clause}" if clause else ""
        return [r[0] for r in conn.execute(f"SELECT DISTINCT COALESCE(NULLIF(TRIM(company),''),TRIM(name)) AS label FROM clients{where_sql} ORDER BY label COLLATE NOCASE", params)]


def company_label(client):
    return (client["company"] or "").strip() or client["name"]


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)
    return f"pbkdf2_sha256$600000${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_hex, expected = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)).hex()
        return hmac.compare_digest(digest, expected)
    except (ValueError, TypeError):
        return False


def current_user():
    return st.session_state.get("user")


def parse_module_permissions(user) -> dict:
    try:
        values = json.loads(user.get("module_permissions") or "{}") if isinstance(user, dict) else {}
    except (TypeError, json.JSONDecodeError):
        values = {}
    if not isinstance(values, dict):
        values = {}
    return {module: ("edit" if module == "finance" and values.get(module) == "full" else values.get(module) if values.get(module) in MODULE_PERMISSION_OPTIONS else "none") for module in APP_MODULES}


def is_admin():
    user = current_user()
    return bool(user and user.get("role") == "admin")


def module_access_level(module: str, user=None) -> str:
    if user is None:
        user = current_user()
        if user:
            with db() as conn:
                fresh = conn.execute("SELECT role,active,module_permissions FROM users WHERE id=?", (user.get("id"),)).fetchone()
            user = dict(fresh) if fresh else None
    if not user or module not in APP_MODULES:
        return "none"
    if user.get("active", 1) != 1:
        return "none"
    if user.get("role") == "admin":
        return "edit"
    try:
        permissions = json.loads(user.get("module_permissions") or "{}")
    except (TypeError, json.JSONDecodeError):
        permissions = {}
    level = permissions.get(module) if isinstance(permissions, dict) else None
    if module == "finance":
        return "edit" if level in ("edit", "full") else "view" if level == "view" else "none"
    return level if level in MODULE_PERMISSION_OPTIONS else "none"


def can_access_module(module: str, user=None) -> bool:
    return module_access_level(module, user) in ("view", "edit")


def can_edit_module(module: str, user=None) -> bool:
    return module_access_level(module, user) == "edit"


def can_manage_clients_machines():
    return can_edit_module("clients") or can_edit_module("machines")


def can_delete(entity: str):
    user = current_user()
    if not user:
        return False
    allowed_columns = {
        "clients": "can_delete_clients",
        "machines": "can_delete_machines",
        "tickets": "can_delete_tickets",
    }
    permission = allowed_columns.get(entity)
    if not permission:
        return False
    with db() as conn:
        fresh = conn.execute(f"SELECT role,active,{permission} AS allowed FROM users WHERE id=?", (user["id"],)).fetchone()
    if not fresh or not fresh["active"]:
        return False
    if fresh["role"] == "admin":
        return True
    return bool(fresh["role"] == "operator" and fresh["allowed"])


def can_access_reports():
    return can_access_module("reports")


def can_access_tickets():
    user = current_user()
    if not user:
        return False
    with db() as conn:
        row = conn.execute("SELECT role,module_permissions,active FROM users WHERE id=?", (user["id"],)).fetchone()
    return bool(row and can_access_module("tickets", dict(row)))


def can_manage_tickets():
    user = current_user()
    if not user:
        return False
    with db() as conn:
        row = conn.execute("SELECT role,module_permissions,active FROM users WHERE id=?", (user["id"],)).fetchone()
    return bool(row and can_edit_module("tickets", dict(row)))


def can_log_ticket_activity():
    user = current_user()
    if not user:
        return False
    with db() as conn:
        row = conn.execute("SELECT role,module_permissions,can_log_ticket_activity,active FROM users WHERE id=?", (user["id"],)).fetchone()
    return bool(row and row["active"] and can_edit_module("tickets", dict(row)) and (row["role"] == "admin" or (row["role"] == "operator" and row["can_log_ticket_activity"])))


def finance_access_level(user_id=None):
    user = current_user()
    if not user:
        return "none"
    user_id = user_id or user.get("id")
    with db() as conn:
        row = conn.execute("SELECT role,module_permissions,finance_access_level,can_access_finance,active FROM users WHERE id=?", (user_id,)).fetchone()
    if not row or not row["active"]:
        return "none"
    if row["role"] == "admin":
        return "full"
    level = module_access_level("finance", dict(row))
    return "full" if level == "edit" else level


def can_access_finance():
    return finance_access_level() in ("view", "full")


def can_edit_finance():
    return finance_access_level() == "full"


def get_financial_payment_methods(include_inactive=False):
    with db() as conn:
        query = "SELECT name FROM financial_payment_methods" + ("" if include_inactive else " WHERE active=1") + " ORDER BY name COLLATE NOCASE"
        return [row["name"] for row in conn.execute(query).fetchall()]


def can_receive_payment_alerts():
    user = current_user()
    if not user or finance_access_level() == "none":
        return False
    with db() as conn:
        row = conn.execute("SELECT can_receive_payment_alerts,active FROM users WHERE id=?", (user["id"],)).fetchone()
    return bool(row and row["active"] and row["can_receive_payment_alerts"])


def can_view_access_passwords():
    user = current_user()
    if not user or not can_access_module("accesses"):
        return False
    with db() as conn:
        row = conn.execute("SELECT role,active,can_view_access_passwords FROM users WHERE id=?", (user["id"],)).fetchone()
    return bool(row and row["active"] and (row["role"] == "admin" or row["can_view_access_passwords"]))


def get_login_client_key():
    try:
        client_ip = st.context.ip_address
    except Exception:
        client_ip = None
    if not client_ip:
        return None
    secret = os.getenv("APP_ENCRYPTION_KEY", "").encode("utf-8")
    return "ip:" + hmac.new(secret, str(client_ip).encode("utf-8"), hashlib.sha256).hexdigest()


def get_login_account_key(username):
    normalized = str(username or "").strip().casefold()
    if not normalized:
        return None
    secret = os.getenv("APP_ENCRYPTION_KEY", "").encode("utf-8")
    return "account:" + hmac.new(secret, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def login_rate_limit_remaining(*keys):
    keys = [key for key in keys if key]
    if not keys:
        return 0
    timestamp = time.time()
    with db() as conn:
        placeholders = ",".join("?" for _ in keys)
        rows = conn.execute(f"SELECT blocked_until FROM login_rate_limits WHERE client_key IN ({placeholders})", keys).fetchall()
    return max((max(0, int(row["blocked_until"] - timestamp + 0.999)) for row in rows), default=0)


def record_login_failure(*keys):
    keys = list(dict.fromkeys(key for key in keys if key))
    if not keys:
        return 0, 0
    timestamp = time.time()
    window_seconds = 15 * 60
    max_failures, max_block_seconds = 0, 0
    with db() as conn:
        conn.execute("DELETE FROM login_rate_limits WHERE updated_at<?", (timestamp - 24 * 3600,))
        for key in keys:
            row = conn.execute("SELECT window_started,failure_count,blocked_until FROM login_rate_limits WHERE client_key=?", (key,)).fetchone()
            if not row or timestamp - row["window_started"] >= window_seconds:
                window_started, failures, blocked_until = timestamp, 1, 0
            else:
                window_started, failures, blocked_until = row["window_started"], row["failure_count"] + 1, row["blocked_until"]
            block_seconds = min(15 * 60, 60 * (2 ** min(failures - 10, 4))) if failures >= 10 else 0
            if block_seconds:
                blocked_until = max(blocked_until, timestamp + block_seconds)
            conn.execute("INSERT INTO login_rate_limits(client_key,window_started,failure_count,blocked_until,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(client_key) DO UPDATE SET window_started=excluded.window_started,failure_count=excluded.failure_count,blocked_until=excluded.blocked_until,updated_at=excluded.updated_at", (key, window_started, failures, blocked_until, timestamp))
            max_failures = max(max_failures, failures)
            max_block_seconds = max(max_block_seconds, block_seconds)
        if conn.execute("SELECT COUNT(*) FROM login_rate_limits").fetchone()[0] > 10000:
            conn.execute("DELETE FROM login_rate_limits WHERE client_key IN (SELECT client_key FROM login_rate_limits ORDER BY updated_at ASC LIMIT 1000)")
    return max_failures, max_block_seconds


def clear_login_failures(*keys):
    keys = [key for key in keys if key]
    if keys:
        with db() as conn:
            placeholders = ",".join("?" for _ in keys)
            conn.execute(f"DELETE FROM login_rate_limits WHERE client_key IN ({placeholders})", keys)


def audit_event(action: str, entity_type: str = "", entity_id="", details=None, actor=None, connection=None):
    actor = actor if actor is not None else current_user()
    user_id = actor.get("id") if actor else None
    username = actor.get("username") if actor else "system"
    details_json = json.dumps(details or {}, ensure_ascii=False, sort_keys=True, default=str)
    if connection is not None:
        connection.execute("INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?,?)", (user_id, username, action, entity_type, str(entity_id or ""), details_json, now()))
    else:
        with db() as conn:
            conn.execute("INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?,?)", (user_id, username, action, entity_type, str(entity_id or ""), details_json, now()))


def password_key(password: str, salt: bytes) -> bytes:
    raw_key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, BACKUP_KDF_ITERATIONS, dklen=32)
    return base64.urlsafe_b64encode(raw_key)


def create_encrypted_backup(password: str) -> bytes:
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        database_bytes = conn.serialize()
    salt = secrets.token_bytes(16)
    encrypted = Fernet(password_key(password, salt)).encrypt(database_bytes)
    return BACKUP_MAGIC + salt + encrypted


def decrypt_backup(payload: bytes, password: str) -> bytes:
    if not payload.startswith(BACKUP_MAGIC) or len(payload) <= len(BACKUP_MAGIC) + 16:
        raise ValueError("Arquivo de backup inválido ou não suportado.")
    start = len(BACKUP_MAGIC)
    salt, token = payload[start:start + 16], payload[start + 16:]
    try:
        database_bytes = Fernet(password_key(password, salt)).decrypt(token)
    except InvalidToken as exc:
        raise ValueError("Senha incorreta ou arquivo de backup corrompido.") from exc
    memory = sqlite3.connect(":memory:")
    try:
        memory.deserialize(database_bytes)
        integrity = memory.execute("PRAGMA integrity_check").fetchone()[0]
        tables = {r[0] for r in memory.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        required = {"users", "audit_logs", "clients", "machines", "accesses"}
        if integrity != "ok" or not required.issubset(tables):
            raise ValueError("O arquivo não contém um banco válido deste sistema.")
    except sqlite3.DatabaseError as exc:
        raise ValueError("O conteúdo descriptografado não é um banco SQLite válido.") from exc
    finally:
        memory.close()
    return database_bytes


def restore_encrypted_backup(payload: bytes, password: str):
    if not is_admin():
        raise PermissionError("Somente um administrador pode restaurar o banco.")
    if not get_system_control()["maintenance_enabled"]:
        raise RuntimeError("Ative o modo de manutenção antes de restaurar o banco.")
    database_bytes = decrypt_backup(payload, password)
    with db() as conn:
        previous_audit = [tuple(row) for row in conn.execute("SELECT user_id,username,action,entity_type,entity_id,details,created_at FROM audit_logs")]
    temporary = DB_PATH.with_name(DB_PATH.name + ".restore-tmp")
    try:
        temporary.write_bytes(database_bytes)
        os.chmod(temporary, 0o600)
        check = sqlite3.connect(temporary)
        try:
            if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("O banco temporário falhou na verificação de integridade.")
        finally:
            check.close()
        os.replace(temporary, DB_PATH)
        if os.name == "posix":
            os.chmod(DB_PATH, 0o600)
    finally:
        if temporary.exists():
            temporary.unlink()
    init_db()
    with db() as conn:
        conn.execute("UPDATE system_control SET maintenance_enabled=1,updated_at=?,updated_by='restore' WHERE id=1", (now(),))
        conn.execute("DELETE FROM auth_sessions")
        ensure_lock_schema(conn)
        conn.execute("DELETE FROM record_edit_locks")
        for user_id, username, action, entity_type, entity_id, details, created_at in previous_audit:
            conn.execute("""INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at)
                SELECT NULL,?,?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM audit_logs WHERE username=? AND action=? AND entity_type=? AND entity_id=? AND details=? AND created_at=?)""", (username, action, entity_type, entity_id, details, created_at, username, action, entity_type, entity_id, details, created_at))
    audit_event("RESTORE_BACKUP", "database", details={"audit_entries_merged": len(previous_audit)})


def auth_session_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def current_session_lock_hash() -> str:
    token = st.session_state.get("auth_session_token")
    return auth_session_hash(token) if isinstance(token, str) and token else ""


EDIT_LOCK_ENTITY_LABELS = {
    "client": "Clientes",
    "machine": "Máquinas",
    "access": "Acessos",
    "machine_activity": "Atividades de máquina",
    "ticket": "Chamados",
    "financial_invoice": "Faturas e NFS-e",
    "financial_entry": "Entradas e saídas",
}


def _infer_lock_from_active_edit(active_edit) -> tuple[str, str] | None:
    if not isinstance(active_edit, (tuple, list)) or len(active_edit) != 2:
        return None
    kind, rec_id = active_edit
    mapping = {
        "new_client": ("client", "__new__"),
        "client": ("client", str(rec_id)),
        "financial_contract": ("client", str(rec_id)),
        "new_machine": ("machine", "__new__"),
        "machine": ("machine", str(rec_id)),
        "new_access": ("access", "__new__"),
        "access": ("access", str(rec_id)),
        "ticket": ("ticket", str(rec_id)),
        "financial_invoice": ("financial_invoice", str(rec_id)),
        "financial_entry": ("financial_entry", str(rec_id)),
    }
    return mapping.get(str(kind))


def get_edit_lock_timeout_minutes() -> int:
    return normalize_edit_lock_timeout_minutes(get_system_control().get("edit_lock_timeout_minutes"))


def set_edit_lock_timeout_minutes(minutes: int) -> int:
    if not is_admin():
        raise PermissionError("Somente um administrador pode alterar o tempo de abandono de edição.")
    validated = validate_edit_lock_timeout_minutes(minutes)
    previous = get_edit_lock_timeout_minutes()
    user = current_user() or {}
    with db() as conn:
        conn.execute(
            "UPDATE system_control SET edit_lock_timeout_minutes=?,updated_at=?,updated_by=? WHERE id=1",
            (validated, now(), user.get("username", "")),
        )
    audit_event(
        "UPDATE_EDIT_LOCK_TIMEOUT",
        "system_control",
        1,
        {"previous_minutes": previous, "new_minutes": validated},
    )
    return validated


def clear_active_ui_edit_state():
    st.session_state.pop("active_record_edit", None)
    st.session_state.pop("active_record_edit_meta", None)
    st.session_state.pop("pending_ticket_delete_id", None)
    st.session_state.pop("active_machine_activity_edit_id", None)


def acquire_ui_record_lock(entity_type: str, record_id) -> bool:
    user = current_user()
    session_hash = current_session_lock_hash()
    if not user or not session_hash:
        st.error("A sessão autenticada não está disponível para bloquear esta edição.")
        return False
    timeout_minutes = get_edit_lock_timeout_minutes()
    now_ts = time.time()
    result = acquire_record_lock(
        str(DB_PATH),
        entity_type,
        record_id,
        session_hash,
        user["id"],
        now_epoch=now_ts,
        lease_seconds=timeout_minutes * 60,
    )
    if result.get("acquired"):
        st.session_state["active_record_edit_meta"] = {
            "entity_type": entity_type,
            "record_id": str(record_id),
            "started_at": now_ts,
            "last_activity_at": now_ts,
            "timeout_minutes": timeout_minutes,
        }
        st.session_state.pop("edit_lock_timeout_notice", None)
        return True
    owner_name = "outro usuário"
    try:
        with db() as conn:
            owner = conn.execute("SELECT full_name FROM users WHERE id=? AND active=1", (int(result.get("owner_user_id") or 0),)).fetchone()
        if owner:
            owner_name = owner["full_name"]
    except (sqlite3.Error, TypeError, ValueError):
        pass
    expires = result.get("expires_at")
    expiry_label = datetime.fromtimestamp(expires).astimezone().strftime("%d/%m/%Y %H:%M") if expires else "prazo não disponível"
    st.warning(f"Este registro já está em edição por {owner_name}. O bloqueio expira em {expiry_label}; abra novamente depois que a outra edição terminar.")
    return False


def touch_ui_record_lock(entity_type: str, record_id) -> bool:
    """Renova explicitamente o prazo de abandono após uma ação real do usuário na edição."""
    session_hash = current_session_lock_hash()
    if not session_hash:
        return False
    timeout_minutes = get_edit_lock_timeout_minutes()
    now_ts = time.time()
    result = renew_record_lock(
        str(DB_PATH),
        entity_type,
        record_id,
        session_hash,
        now_epoch=now_ts,
        lease_seconds=timeout_minutes * 60,
    )
    if result.get("renewed"):
        meta = st.session_state.get("active_record_edit_meta")
        if isinstance(meta, dict) and meta.get("entity_type") == entity_type and str(meta.get("record_id")) == str(record_id):
            meta["last_activity_at"] = now_ts
            meta["timeout_minutes"] = timeout_minutes
        else:
            st.session_state["active_record_edit_meta"] = {
                "entity_type": entity_type,
                "record_id": str(record_id),
                "started_at": now_ts,
                "last_activity_at": now_ts,
                "timeout_minutes": timeout_minutes,
            }
        return True
    return False


def ui_record_lock_owned(entity_type: str, record_id, *, renew: bool = False) -> bool:
    session_hash = current_session_lock_hash()
    if not session_hash:
        return False
    now_ts = time.time()
    timeout_seconds = get_edit_lock_timeout_minutes() * 60
    meta = st.session_state.get("active_record_edit_meta")
    if isinstance(meta, dict) and meta.get("entity_type") == entity_type and str(meta.get("record_id")) == str(record_id):
        last_activity = float(meta.get("last_activity_at") or meta.get("started_at") or 0.0)
        if last_activity > 0 and (now_ts - last_activity) >= timeout_seconds:
            return False
    return bool(check_record_lock(str(DB_PATH), entity_type, record_id, session_hash, now_epoch=now_ts).get("owned"))


def release_ui_record_lock(entity_type: str, record_id):
    session_hash = current_session_lock_hash()
    if session_hash:
        release_record_lock(str(DB_PATH), entity_type, record_id, session_hash)
    meta = st.session_state.get("active_record_edit_meta")
    if isinstance(meta, dict) and meta.get("entity_type") == entity_type and str(meta.get("record_id")) == str(record_id):
        st.session_state.pop("active_record_edit_meta", None)


def expire_abandoned_edit_lock_if_needed(now_epoch: float | None = None) -> bool:
    """Libera automaticamente o estado de edição e o lock no SQLite quando a operação é abandonada."""
    active_edit = st.session_state.get("active_record_edit")
    meta = st.session_state.get("active_record_edit_meta")
    if active_edit is None and not meta:
        return False
    now_ts = time.time() if now_epoch is None else float(now_epoch)
    timeout_minutes = get_edit_lock_timeout_minutes()
    timeout_seconds = timeout_minutes * 60
    session_hash = current_session_lock_hash()
    entity_type = meta.get("entity_type") if isinstance(meta, dict) else None
    record_id = meta.get("record_id") if isinstance(meta, dict) else None
    if not entity_type or record_id is None:
        inferred = _infer_lock_from_active_edit(active_edit)
        if inferred:
            entity_type, record_id = inferred
    last_activity = 0.0
    if isinstance(meta, dict):
        last_activity = float(meta.get("last_activity_at") or meta.get("started_at") or 0.0)
    if last_activity <= 0 and entity_type and record_id is not None:
        lock_row = get_record_lock(str(DB_PATH), entity_type, record_id)
        if lock_row:
            last_activity = float(lock_row.get("renewed_at") or lock_row.get("acquired_at") or 0.0)
    timed_out = last_activity > 0 and (now_ts - last_activity) >= timeout_seconds
    lock_lost = False
    if entity_type and record_id is not None and session_hash:
        status = check_record_lock(str(DB_PATH), entity_type, record_id, session_hash, now_epoch=now_ts)
        lock_lost = not bool(status.get("owned"))
    if not timed_out and not lock_lost:
        return False
    if entity_type and record_id is not None and session_hash:
        release_record_lock(str(DB_PATH), entity_type, record_id, session_hash)
    purge_expired_locks(str(DB_PATH), now_epoch=now_ts)
    clear_active_ui_edit_state()
    entity_label = EDIT_LOCK_ENTITY_LABELS.get(str(entity_type or ""), "Registro")
    st.session_state["edit_lock_timeout_notice"] = (
        f"A edição/cadastro em **{entity_label}** foi encerrada automaticamente por abandono "
        f"após {timeout_minutes} minuto(s) sem ação. O bloqueio foi liberado para outros itens."
    )
    if current_user():
        audit_event(
            "EDIT_LOCK_ABANDONED",
            str(entity_type or "record"),
            str(record_id or ""),
            {"timeout_minutes": timeout_minutes},
        )
    return True


def get_system_control():
    with db() as conn:
        row = conn.execute(
            "SELECT maintenance_enabled,edit_lock_timeout_minutes,updated_at,updated_by FROM system_control WHERE id=1"
        ).fetchone()
    return dict(row) if row else {
        "maintenance_enabled": 0,
        "edit_lock_timeout_minutes": DEFAULT_EDIT_LOCK_TIMEOUT_MINUTES,
        "updated_at": "",
        "updated_by": "",
    }


























def set_maintenance_mode(enabled):
    if not is_admin():
        raise PermissionError("Somente um administrador pode alterar o modo de manutenção.")
    token = st.session_state.get("auth_session_token")
    own_session_hash = auth_session_hash(token) if token else None
    user = current_user() or {}
    with db() as conn:
        conn.execute("UPDATE system_control SET maintenance_enabled=?,updated_at=?,updated_by=? WHERE id=1", (int(bool(enabled)), now(), user.get("username", "")))
        revoked_sessions = 0
        if enabled:
            ensure_lock_schema(conn)
            if own_session_hash:
                revoked_sessions = conn.execute("DELETE FROM auth_sessions WHERE session_hash<>?", (own_session_hash,)).rowcount
                conn.execute("DELETE FROM record_edit_locks WHERE owner_session_hash<>?", (own_session_hash,))
            else:
                revoked_sessions = conn.execute("DELETE FROM auth_sessions").rowcount
                conn.execute("DELETE FROM record_edit_locks")
    action = "ENABLE_MAINTENANCE" if enabled else "DISABLE_MAINTENANCE"
    audit_event(action, "system", "maintenance", {"enabled": bool(enabled), "revoked_sessions": revoked_sessions})
    return revoked_sessions


def run_security_self_audit(full_integrity=False):
    """Read-only application, SQLite and TLS checks; never returns secret values."""
    results = []

    def add(category, status, detail):
        results.append({"Área": category, "Resultado": status, "Verificação": detail})

    def check_private_file(path, label):
        if os.name != "posix":
            add(label, "Informativo", "Verificação POSIX de permissões não se aplica nesta plataforma.")
            return
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except FileNotFoundError:
            return
        except OSError:
            add(label, "Atenção", "Não foi possível consultar as permissões do arquivo.")
            return
        permissions = oct(mode)
        if mode & 0o077:
            add(label, "Atenção", f"Permissão {permissions}; grupo/outros têm acesso. Recomendada: 0600.")
        else:
            add(label, "OK", f"Permissão {permissions}; sem acesso para grupo/outros.")

    def check_not_group_writable(path, label):
        if os.name != "posix" or not path.exists():
            return
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
            if mode & 0o022:
                add(label, "Atenção", f"Permissão {oct(mode)} permite modificação por grupo/outros.")
            else:
                add(label, "OK", f"Permissão {oct(mode)} não permite modificação por grupo/outros.")
        except OSError:
            add(label, "Atenção", "Não foi possível consultar as permissões.")

    encryption_key = os.getenv("APP_ENCRYPTION_KEY", "").strip()
    try:
        if not encryption_key:
            raise ValueError
        Fernet(encryption_key.encode("utf-8"))
        add("Chave de criptografia", "OK", "Chave Fernet configurada e com formato válido; valor ocultado.")
    except Exception:
        add("Chave de criptografia", "Erro", "Chave Fernet ausente ou inválida; nenhum conteúdo da chave foi exibido.")

    env_path = BASE_DIR / ".env"
    if env_path.exists():
        check_private_file(env_path, "Arquivo .env")
    else:
        add("Arquivo .env", "Informativo", "Arquivo local .env não encontrado; variáveis podem vir do ambiente do serviço.")
    check_private_file(DB_PATH, "Banco SQLite")
    check_not_group_writable(BASE_DIR / "app.py", "Código do aplicativo")
    check_not_group_writable(BASE_DIR / "run_https.sh", "Launcher HTTPS")
    if DB_PATH.parent.exists() and os.name == "posix":
        try:
            parent_mode = stat.S_IMODE(DB_PATH.parent.stat().st_mode)
            if parent_mode & 0o077:
                add("Diretório do banco", "Atenção", f"Permissão {oct(parent_mode)} concede acesso a grupo/outros; prefira diretório privado (0700), conforme implantação.")
            else:
                add("Diretório do banco", "OK", f"Permissão {oct(parent_mode)} não concede acesso a grupo/outros.")
        except OSError:
            add("Diretório do banco", "Atenção", "Não foi possível consultar as permissões do diretório.")
    for suffix in ("-wal", "-shm", "-journal"):
        check_private_file(Path(str(DB_PATH) + suffix), f"Arquivo SQLite auxiliar {suffix}")
    try:
        local_backups = sorted(DB_PATH.parent.glob(f"{DB_PATH.stem}.pre-reset-*.enc"), key=lambda path: path.stat().st_mtime, reverse=True)[:20]
    except OSError:
        local_backups = []
    for backup_path in local_backups:
        check_private_file(backup_path, "Backup criptografado local")
    if DB_PATH.exists():
        try:
            db_uri = DB_PATH.resolve().as_uri() + "?mode=ro"
            with sqlite3.connect(db_uri, uri=True, timeout=15) as conn:
                integrity_pragma = "integrity_check" if full_integrity else "quick_check"
                integrity = conn.execute(f"PRAGMA {integrity_pragma}").fetchone()[0]
                add("Integridade SQLite", "OK" if integrity == "ok" else "Erro", f"PRAGMA {integrity_pragma}: {integrity}.")
                tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                required_tables = {"users", "auth_sessions", "audit_logs", "clients", "machines", "accesses", "machine_activities", "system_control", "login_rate_limits"}
                missing_tables = sorted(required_tables - tables)
                add("Estrutura SQLite", "Erro" if missing_tables else "OK", "Tabelas essenciais ausentes: " + ", ".join(missing_tables) if missing_tables else "Todas as tabelas essenciais estão presentes.")
                required_columns = {"users": {"id", "username", "role", "password_hash", "active"}, "machines": {"id", "client_id", "client_machine_number"}, "accesses": {"id", "machine_id", "password_encrypted"}, "audit_logs": {"id", "username", "action", "created_at"}, "system_control": {"id", "maintenance_enabled"}}
                missing_columns = []
                for table, columns in required_columns.items():
                    if table in tables:
                        present = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
                        missing_columns.extend(f"{table}.{column}" for column in sorted(columns - present))
                add("Colunas essenciais", "Erro" if missing_columns else "OK", "Colunas ausentes: " + ", ".join(missing_columns) if missing_columns else "Colunas críticas presentes.")
                indexes = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
                required_indexes = {"idx_machines_client_number", "idx_machines_client", "idx_accesses_machine", "idx_machine_activities_machine_date", "idx_audit_created", "idx_audit_user", "idx_auth_sessions_user"}
                missing_indexes = sorted(required_indexes - indexes)
                add("Índices SQLite", "Atenção" if missing_indexes else "OK", "Índices recomendados ausentes: " + ", ".join(missing_indexes) if missing_indexes else "Índices essenciais presentes.")
                fk_violations = conn.execute("PRAGMA foreign_key_check").fetchmany(6)
                fk_tables = sorted({str(row[0]) for row in fk_violations})
                fk_status = "Erro" if fk_violations else "OK"
                fk_detail = "Violações em: " + ", ".join(fk_tables) if fk_violations else "Nenhuma violação de chave estrangeira encontrada."
                if len(fk_violations) == 6:
                    fk_detail = "Pelo menos seis violações; tabelas identificadas: " + ", ".join(fk_tables)
                add("Chaves estrangeiras", fk_status, fk_detail)
                admins = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0] if "users" in tables else 0
                add("Administradores ativos", "OK" if admins else "Erro", f"Quantidade de contas admin ativas: {admins}.")
        except (sqlite3.Error, OSError, ValueError) as exc:
            add("Banco SQLite", "Erro", f"Não foi possível concluir a verificação somente leitura ({type(exc).__name__}).")
    else:
        add("Banco SQLite", "Erro", "Arquivo do banco não encontrado no caminho configurado.")

    check_private_file(TLS_KEY_PATH, "Chave privada TLS")
    check_private_file(TLS_CERT_PATH, "Certificado TLS")
    check_not_group_writable(TLS_KEY_PATH.parent, "Diretório de certificados")
    try:
        cert = current_tls_certificate()
        if cert is None:
            add("Certificado HTTPS", "Atenção", "Certificado/chave não configurados; confirme que o serviço permanece restrito a localhost ou atrás de TLS confiável.")
        else:
            _, valid_until = certificate_dates(cert)
            remaining = (valid_until - datetime.now(timezone.utc)).days
            if remaining < 0:
                add("Certificado HTTPS", "Erro", "Par certificado/chave corresponde, mas o certificado está expirado.")
            elif remaining <= 30:
                add("Certificado HTTPS", "Atenção", f"Par certificado/chave válido; expira em {remaining} dia(s).")
            else:
                add("Certificado HTTPS", "OK", f"Par certificado/chave corresponde e está válido por mais {remaining} dia(s).")
    except Exception as exc:
        add("Certificado HTTPS", "Erro", f"Certificado/chave ausentes parcialmente, inválidos ou incompatíveis ({type(exc).__name__}).")
    add("Transporte HTTPS", "Atenção", "A autoauditoria local não consegue confirmar TLS efetivo, proxy confiável, firewall ou exposição da porta; valide a implantação.")
    try:
        origin_detected = bool(st.context.ip_address)
    except Exception:
        origin_detected = False
    if origin_detected:
        add("Rate limiting", "OK", "IP de origem disponível pelo contexto Streamlit; o endereço bruto não é persistido.")
    else:
        add("Rate limiting", "Atenção", "IP de origem não disponível; permanece o limite pela conta digitada, mas o limite por origem não será aplicado.")
    return results


def auth_cookie_is_secure() -> bool:
    configured = os.getenv("SESSION_COOKIE_SECURE", "").strip().lower()
    if configured in {"1", "true", "yes", "on"}:
        return True
    if configured in {"0", "false", "no", "off"}:
        return False
    return TLS_CERT_PATH.is_file() and TLS_KEY_PATH.is_file()


def persist_auth_cookie(cookie_controller, token: str, idle_timeout_minutes: int):
    cookie_controller.set(
        AUTH_COOKIE_NAME,
        token,
        max_age=max(60, int(idle_timeout_minutes) * 60),
        secure=auth_cookie_is_secure(),
        same_site="strict",
    )


def remove_auth_cookie(cookie_controller):
    if cookie_controller.get(AUTH_COOKIE_NAME) is not None:
        cookie_controller.remove(AUTH_COOKIE_NAME, secure=auth_cookie_is_secure(), same_site="strict")


def mfa_required_for_user(user):
    """MFA is mandatory for every account unless an administrator exempts it."""
    if not user:
        return False
    try:
        return not bool(user["mfa_exempt"])
    except (KeyError, IndexError):
        return True


def complete_login(cookie_controller, row, client_key, account_key, recovery_codes=None):
    clear_login_failures(client_key, account_key)
    logged_in_user = dict(row)
    session_user = dict(logged_in_user)
    for private_key in ("password_hash", "mfa_secret_encrypted", "mfa_recovery_hashes"):
        session_user.pop(private_key, None)
    token = secrets.token_urlsafe(48)
    with db() as conn:
        conn.execute("INSERT INTO auth_sessions(session_hash,user_id,created_at,last_activity) VALUES(?,?,?,?)", (auth_session_hash(token), row["id"], now(), time.time()))
    st.session_state.user = session_user
    st.session_state.auth_session_token = token
    st.session_state.open_menu = None
    if recovery_codes:
        st.session_state.mfa_recovery_codes_once = recovery_codes
    persist_auth_cookie(cookie_controller, token, int(row["idle_timeout_minutes"] or 15))
    audit_event("LOGIN_SUCCESS", "user", row["id"], {"mfa": bool(mfa_required_for_user(row))}, actor=logged_in_user)


def set_login(cookie_controller):
    session_user = current_user()
    recovery_codes_once = st.session_state.get("mfa_recovery_codes_once")
    if session_user and recovery_codes_once:
        st.title("Códigos de recuperação MFA")
        st.warning("Guarde estes códigos fora do aplicativo. Cada código pode ser usado uma única vez e não será mostrado novamente.")
        st.code("\n".join(recovery_codes_once))
        if st.button("Já guardei os códigos; continuar", type="primary", key="ack_mfa_recovery_codes"):
            st.session_state.pop("mfa_recovery_codes_once", None)
            st.rerun()
        st.stop()
    token = st.session_state.get("auth_session_token") or cookie_controller.get(AUTH_COOKIE_NAME)
    if isinstance(token, str) and 32 <= len(token) <= 256:
        token_hash = auth_session_hash(token)
        with db() as conn:
            session_row = conn.execute(
                "SELECT s.last_activity,u.* FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.session_hash=?",
                (token_hash,),
            ).fetchone()
        if session_row and session_row["active"]:
            idle_timeout = int(session_row["idle_timeout_minutes"] or 15)
            idle_seconds = max(0, time.time() - float(session_row["last_activity"]))
            if idle_seconds < idle_timeout * 60:
                current = dict(session_row)
                current.pop("password_hash", None)
                current.pop("last_activity", None)
                with db() as conn:
                    conn.execute("UPDATE auth_sessions SET last_activity=? WHERE session_hash=?", (time.time(), token_hash))
                st.session_state.user = current
                st.session_state.auth_session_token = token
                persist_auth_cookie(cookie_controller, token, idle_timeout)
                return
            audit_event("SESSION_IDLE_TIMEOUT", "user", session_row["id"], {"idle_timeout_minutes": idle_timeout}, actor=dict(session_row))
            st.session_state["flash_message"] = "Sua sessão foi encerrada após atingir o limite de inatividade. Entre novamente."
        elif session_row:
            audit_event("SESSION_INVALIDATED", "user", session_row["id"], actor=dict(session_row))
            st.session_state["flash_message"] = "A sessão foi invalidada porque a conta está desativada."
        elif session_user:
            st.session_state["flash_message"] = "A sessão foi invalidada. Entre novamente."
        with db() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE session_hash=?", (token_hash,))
        remove_auth_cookie(cookie_controller)
        st.session_state.pop("user", None)
        st.session_state.pop("auth_session_token", None)
    elif session_user:
        st.session_state.pop("user", None)
        st.session_state.pop("auth_session_token", None)

    pending_user_id = st.session_state.get("pending_mfa_user_id")
    if pending_user_id:
        with db() as conn:
            pending_user = conn.execute("SELECT * FROM users WHERE id=? AND active=1", (pending_user_id,)).fetchone()
        if not pending_user or not mfa_required_for_user(pending_user):
            st.session_state.pop("pending_mfa_user_id", None)
            st.session_state.pop("pending_mfa_secret", None)
            st.session_state.pop("pending_mfa_client_key", None)
            st.session_state.pop("pending_mfa_account_key", None)
        else:
            client_key = st.session_state.get("pending_mfa_client_key", "")
            account_key = st.session_state.get("pending_mfa_account_key", "")
            mfa_blocked_seconds = login_rate_limit_remaining(client_key, account_key)
            if mfa_blocked_seconds:
                st.error(f"Verificação temporariamente bloqueada. Tente novamente em {mfa_blocked_seconds} s.")
            is_enrollment = not bool(pending_user["mfa_enabled"])
            st.title("Configuração de MFA" if is_enrollment else "Verificação MFA")
            if is_enrollment:
                secret = st.session_state.setdefault("pending_mfa_secret", generate_totp_secret())
                st.info("Este perfil precisa ativar autenticação multifator antes de acessar o sistema.")
                st.caption("Escaneie o QR code com seu aplicativo autenticador. Se não puder escanear, cadastre a chave manualmente. O segredo é exibido apenas durante o cadastro.")
                qr_image = qrcode.make(otpauth_uri(secret, pending_user["username"]))
                qr_buffer = BytesIO()
                qr_image.save(qr_buffer, format="PNG")
                st.image(qr_buffer.getvalue(), caption="QR code TOTP do Synapse Admin", width=220)
                st.code(secret)
                form_name, code_label, submit_label = "mfa_enrollment_form", "Código do autenticador", "Ativar MFA e entrar"
            else:
                st.caption("Digite o código atual do autenticador ou um código de recuperação ainda não utilizado.")
                form_name, code_label, submit_label = "mfa_challenge_form", "Código MFA ou recuperação", "Verificar e entrar"
            with st.form(form_name):
                proof = st.text_input(code_label, max_chars=32, key=f"{form_name}_proof")
                verify_button = st.form_submit_button(submit_label, type="primary", disabled=bool(mfa_blocked_seconds))
                cancel_button = st.form_submit_button("Cancelar login")
            if cancel_button:
                for key in ("pending_mfa_user_id", "pending_mfa_secret", "pending_mfa_client_key", "pending_mfa_account_key"):
                    st.session_state.pop(key, None)
                st.rerun()
            if verify_button:
                valid_proof = False
                recovery_codes = None
                matched_counter = None
                new_recovery_hashes = None
                if is_enrollment:
                    matched_counter = matching_totp_counter(secret, proof)
                    valid_proof = matched_counter is not None
                    if valid_proof:
                        recovery_codes = generate_recovery_codes()
                        new_recovery_hashes = encode_recovery_digests(recovery_codes)
                else:
                    encrypted_secret = bytes(pending_user["mfa_secret_encrypted"] or b"")
                    try:
                        stored_secret = get_fernet().decrypt(encrypted_secret).decode("ascii")
                    except Exception:
                        stored_secret = ""
                    matched_counter = matching_totp_counter(stored_secret, proof) if stored_secret else None
                    if matched_counter is not None and matched_counter > int(pending_user["mfa_last_counter"] or -1):
                        valid_proof = True
                    else:
                        valid_proof, new_recovery_hashes = consume_recovery_code(proof, pending_user["mfa_recovery_hashes"])
                if not valid_proof:
                    failures, cooldown = record_login_failure(client_key, account_key)
                    audit_event("MFA_FAILED", "user", pending_user["id"], {"failure_count": failures, "cooldown_seconds": cooldown}, actor=dict(pending_user))
                    st.error("Código inválido ou expirado. Tente novamente.")
                else:
                    with db() as conn:
                        if is_enrollment:
                            encrypted = get_fernet().encrypt(secret.encode("ascii"))
                            conn.execute("UPDATE users SET mfa_enabled=1,mfa_secret_encrypted=?,mfa_recovery_hashes=?,mfa_last_counter=? WHERE id=? AND active=1", (encrypted, new_recovery_hashes, matched_counter, pending_user["id"]))
                            audit_event("MFA_ENROLLED", "user", pending_user["id"], {"method": "TOTP", "recovery_codes_issued": len(recovery_codes)}, actor=dict(pending_user), connection=conn)
                        elif matched_counter is not None:
                            updated = conn.execute("UPDATE users SET mfa_last_counter=? WHERE id=? AND mfa_enabled=1 AND mfa_last_counter<?", (matched_counter, pending_user["id"], matched_counter)).rowcount
                            if not updated:
                                valid_proof = False
                        else:
                            conn.execute("UPDATE users SET mfa_recovery_hashes=? WHERE id=? AND mfa_enabled=1", (new_recovery_hashes, pending_user["id"]))
                            audit_event("MFA_RECOVERY_CODE_USED", "user", pending_user["id"], {}, actor=dict(pending_user), connection=conn)
                    if valid_proof:
                        for key in ("pending_mfa_user_id", "pending_mfa_secret", "pending_mfa_client_key", "pending_mfa_account_key"):
                            st.session_state.pop(key, None)
                        complete_login(cookie_controller, pending_user, client_key, account_key, recovery_codes)
                        st.rerun()
                    else:
                        st.error("Este código MFA já foi utilizado. Informe um código novo.")
            st.stop()

    st.title("Synapse Admin")
    st.caption("Acesso ao painel · Entre com seu usuário e senha individuais.")
    with db() as conn:
        account_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if account_count == 0:
        st.error("Nenhuma conta administrativa configurada. Defina ADMIN_PASSWORD com pelo menos 12 caracteres e reinicie o aplicativo para criar a primeira conta admin.")
    flash = st.session_state.pop("flash_message", None)
    if flash:
        st.success(flash)
    with st.form("login"):
        username = st.text_input("Usuário")
        entered = st.text_input("Senha", type="password")
        submit = st.form_submit_button("Entrar", type="primary")
    if submit:
        client_key = get_login_client_key()
        account_key = get_login_account_key(username)
        blocked_seconds = login_rate_limit_remaining(client_key, account_key)
        if blocked_seconds:
            st.error(f"Usuário ou senha incorretos, ou conta desativada. Tente novamente em {blocked_seconds} s.")
        else:
            with db() as conn:
                row = conn.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username.strip(),)).fetchone()
            if row and row["active"] and verify_password(entered, row["password_hash"]):
                if get_system_control()["maintenance_enabled"] and row["role"] != "admin":
                    st.error("O sistema está em manutenção. Somente administradores podem entrar neste momento.")
                elif mfa_required_for_user(row):
                    st.session_state.pending_mfa_user_id = row["id"]
                    st.session_state.pending_mfa_client_key = client_key
                    st.session_state.pending_mfa_account_key = account_key
                    st.rerun()
                else:
                    complete_login(cookie_controller, row, client_key, account_key)
                    st.rerun()
            else:
                failures, cooldown = record_login_failure(client_key, account_key)
                audit_event("LOGIN_FAILED", "user", username.strip(), {"username_attempt": username.strip(), "failure_count_for_origin": failures, "cooldown_seconds": cooldown}, actor={"username": username.strip() or "unknown", "id": None})
                st.error("Usuário ou senha incorretos, ou conta desativada.")
    st.stop()


@st.fragment(run_every=10)
def monitor_idle_session():
    token = st.session_state.get("auth_session_token")
    user = current_user()
    if not token or not user:
        return
    token_hash = auth_session_hash(token)
    with db() as conn:
        row = conn.execute(
            "SELECT s.last_activity,u.id,u.username,u.active,u.idle_timeout_minutes FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.session_hash=?",
            (token_hash,),
        ).fetchone()
    if not row:
        release_session_locks(str(DB_PATH), token_hash)
        st.session_state.pop("user", None)
        st.session_state.pop("auth_session_token", None)
        st.session_state["flash_message"] = "A sessão foi invalidada. Entre novamente."
        st.rerun()
    timeout_minutes = int(row["idle_timeout_minutes"] or 15)
    if not row["active"] or time.time() - float(row["last_activity"]) >= timeout_minutes * 60:
        release_session_locks(str(DB_PATH), token_hash)
        with db() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE session_hash=?", (token_hash,))
        if row["active"]:
            audit_event("SESSION_IDLE_TIMEOUT", "user", row["id"], {"idle_timeout_minutes": timeout_minutes}, actor={"id": row["id"], "username": row["username"]})
        remove_auth_cookie(auth_cookie_controller)
        st.session_state.pop("user", None)
        st.session_state.pop("auth_session_token", None)
        st.session_state["flash_message"] = "Sua sessão foi encerrada após atingir o limite de inatividade. Entre novamente."
        st.rerun()
    if expire_abandoned_edit_lock_if_needed():
        st.rerun()


get_fernet()
init_db()
migrate_user_idle_timeout_constraint()
migrate_proposal_default_intro_constraint()
if os.getenv("SYNAPSE_TICKET_WORKER_MANAGED") != "1" and os.getenv("SYNAPSE_DISABLE_INLINE_TICKET_WORKER") != "1":
    start_background_worker(DB_PATH)
auth_cookie_controller = CookieController(key=AUTH_COOKIE_CONTROLLER_KEY)
if auth_cookie_controller.getAll() is None:
    # Alguns renderizadores de componentes (incluindo AppTest) inicializam como None.
    # Recriar o controlador com cache vazio permite login e gravação do cookie.
    st.session_state[AUTH_COOKIE_CONTROLLER_KEY] = {}
    auth_cookie_controller = CookieController(key=AUTH_COOKIE_CONTROLLER_KEY)
logged_user = current_user()
if logged_user:
    saved_mode, saved_palette = load_interface_preferences(logged_user["id"])
    mode = st.session_state.get("ui_theme_mode_control", saved_mode)
    if mode not in INTERFACE_PALETTES:
        mode = "Escuro"
    palette = st.session_state.get("ui_palette_control", saved_palette)
    if palette not in INTERFACE_PALETTES[mode]:
        palette = next(iter(INTERFACE_PALETTES[mode]))
    st.session_state.setdefault("ui_theme_mode_control", mode)
    st.session_state.setdefault("ui_palette_control", palette)
else:
    mode, palette = "Escuro", "Azul ártico"
apply_interface_theme(mode, palette)
public_proposal_token = st.query_params.get("proposal_accept", "")
if public_proposal_token:
    render_public_acceptance_page(st, db, public_proposal_token, now, audit_event)
    st.stop()
set_login(auth_cookie_controller)
if current_user():
    monitor_idle_session()
    expire_abandoned_edit_lock_if_needed()
    if get_system_control()["maintenance_enabled"] and not is_admin():
        st.warning("O Synapse Admin está em manutenção. Tente novamente mais tarde.")
        st.stop()

st.title("Synapse Admin")
st.caption("Administração centralizada de clientes, máquinas, sistemas, serviços e acessos.")
if st.session_state.get("edit_lock_timeout_notice"):
    st.info(st.session_state.pop("edit_lock_timeout_notice"))
active_edit_meta_banner = st.session_state.get("active_record_edit_meta")
if current_user() and st.session_state.get("active_record_edit") is not None and isinstance(active_edit_meta_banner, dict):
    _banner_entity = str(active_edit_meta_banner.get("entity_type") or "")
    _banner_rec = str(active_edit_meta_banner.get("record_id") or "")
    _banner_label = EDIT_LOCK_ENTITY_LABELS.get(_banner_entity, "Registro")
    _banner_timeout = get_edit_lock_timeout_minutes()
    _banner_last = float(active_edit_meta_banner.get("last_activity_at") or active_edit_meta_banner.get("started_at") or time.time())
    _banner_rem_min = max(1, int(((_banner_timeout * 60) - (time.time() - _banner_last) + 59) // 60))
    _bc1, _bc2 = st.columns([5, 1.6])
    _bc1.caption(
        f"Edição em andamento em **{_banner_label}** — liberação automática por abandono em até {_banner_rem_min} min "
        f"(limite configurado: {_banner_timeout} min)."
    )
    if _bc2.button("Liberar edição atual", key="global_release_active_edit_lock", width="stretch"):
        if _banner_entity and _banner_rec:
            release_ui_record_lock(_banner_entity, _banner_rec)
        clear_active_ui_edit_state()
        st.rerun()
active_user_for_alerts = current_user()
if active_user_for_alerts:
    if can_receive_payment_alerts():
        refresh_payment_notifications(active_user_for_alerts["id"])
    unread_alerts = get_user_notifications(active_user_for_alerts["id"], unread_only=True)
    _, alert_column = st.columns([9, 1])
    with alert_column:
        with st.popover(f"🔔 {len(unread_alerts)}", help="Abrir alertas disponíveis para sua conta"):
            st.markdown("**Alertas**")
            if not unread_alerts:
                st.caption("Nenhum alerta pendente.")
            for alert in unread_alerts:
                with st.container(border=True):
                    st.write(f"**{alert['title']}**")
                    st.caption(alert["body"])
                    st.caption(f"Gerado em {display_date(alert['created_at'][:10])}")
            if unread_alerts and st.button("Marcar alertas como lidos", key="mark_payment_alerts_read", width="stretch"):
                mark_user_notifications_read(active_user_for_alerts["id"])
                st.rerun()
with st.sidebar:
    st.subheader("Painel")
    user = current_user()
    st.caption(f"{user['full_name']} · {user['role']}")
    if is_admin():
        st.caption(f"Banco SQLite: `{DB_PATH.name}`")
    if is_admin():
        allowed_pages = ["Visão geral", "Monitoramento", "Visualizar clientes", "Cadastrar clientes", "Visualizar máquinas", "Cadastrar máquinas", "Cadastrar acessos", "Visualizar acessos", "Relatórios", "CRM", "Propostas", "Minha empresa", "Certificado HTTPS", "Usuários", "Auditoria", "Backup e restauração", "Recriar banco", "Configuração de e-mail", "Configuração de chamados por e-mail", "Configuração do Telegram", "Notificações internas de chamados"]
        groups = {
            "Clientes": [("Cadastrar/Editar", "Cadastrar clientes"), ("Visualizar", "Visualizar clientes")],
            "Cadastrar": [("Máquinas", "Cadastrar máquinas"), ("Acessos", "Cadastrar acessos")],
            "Visualizar": [("Máquinas", "Visualizar máquinas"), ("Acessos", "Visualizar acessos")],
        }
    else:
        allowed_pages = ["Visão geral"]
        groups = {}
        for module, module_key in (("clients", "Clientes"), ("machines", "Máquinas"), ("accesses", "Acessos")):
            level = module_access_level(module)
            if level == "none":
                continue
            view_page = f"Visualizar {module_key.lower()}" if module != "accesses" else "Visualizar acessos"
            create_page = f"Cadastrar {module_key.lower()}" if module != "accesses" else "Cadastrar acessos"
            group_name = "Clientes" if module == "clients" else ("Cadastrar" if level == "edit" else "Visualizar")
            if module == "clients":
                groups[group_name] = []
                if level == "edit":
                    allowed_pages.append(create_page)
                    groups[group_name].append(("Cadastrar/Editar", create_page))
                allowed_pages.append(view_page)
                groups[group_name].append(("Visualizar", view_page))
            else:
                if level == "edit":
                    allowed_pages.append(create_page)
                    groups.setdefault("Cadastrar", []).append((module_key, create_page))
                allowed_pages.append(view_page)
                groups.setdefault("Visualizar", []).append((module_key, view_page))
        if can_access_reports(): allowed_pages.append("Relatórios")
    if can_access_module("monitoring"): allowed_pages.append("Monitoramento")
    if can_access_finance(): allowed_pages.append("Financeiro")
    if can_access_module("crm"): allowed_pages.append("CRM")
    if can_access_module("proposals"): allowed_pages.append("Propostas")
    if can_access_tickets(): allowed_pages.append("Chamados")
    if is_admin(): allowed_pages.extend(["Minha empresa", "Certificado HTTPS", "Usuários", "Auditoria", "Backup e restauração", "Configuração de e-mail", "Configuração de chamados por e-mail", "Configuração do Telegram", "Notificações internas de chamados"])
    if "current_page" not in st.session_state: st.session_state.current_page = "Visão geral"
    if st.session_state.current_page not in allowed_pages: st.session_state.current_page = "Visão geral"

    groups["CRM"] = []
    if "CRM" in allowed_pages: groups["CRM"].append(("Oportunidades", "CRM"))
    if "Propostas" in allowed_pages: groups["CRM"].append(("Propostas", "Propostas"))
    if is_admin():
        groups["Configurações"] = [("Certificados HTTPS", "Certificado HTTPS"), ("Usuários", "Usuários"), ("Auditoria", "Auditoria"), ("Backup e Restauração", "Backup e restauração"), ("Chamados por Email", "Configuração de chamados por e-mail"), ("Configuração do Telegram", "Configuração do Telegram"), ("Notificações internas de chamados", "Notificações internas de chamados"), ("E-mail do sistema", "Configuração de e-mail")]
    else:
        groups["Configurações"] = []

    if st.button("Visão Geral", key="menu_overview", width="stretch", type="primary" if st.session_state.current_page == "Visão geral" else "secondary"):
        st.session_state.current_page = "Visão geral"; st.rerun()
    if "open_menu" not in st.session_state:
        st.session_state.open_menu = None
    valid_groups = {name for name, children in groups.items() if children}
    if st.session_state.open_menu is not None and st.session_state.open_menu not in valid_groups:
        active = st.session_state.current_page
        st.session_state.open_menu = "CRM" if active in ("CRM", "Propostas") else "Configurações" if active in ("Certificado HTTPS", "Usuários", "Auditoria", "Backup e restauração", "Configuração de chamados por e-mail", "Configuração do Telegram", "Notificações internas de chamados", "Configuração de e-mail") and is_admin() else "Clientes" if active in ("Cadastrar clientes", "Visualizar clientes") else "Visualizar"
    for group_name in ("Clientes", "Cadastrar", "Visualizar"):
        child_pages = groups.get(group_name, [])
        if not child_pages: continue
        expanded = st.session_state.open_menu == group_name
        if st.button(group_name, key=f"toggle_group_{group_name}", width="stretch", type="primary" if any(st.session_state.current_page == route for _, route in child_pages) else "secondary"):
            st.session_state.open_menu = None if expanded else group_name; st.rerun()
        if expanded:
            for child_label, child_page in child_pages:
                if st.button(f"↳ {child_label}", key=f"menu_{child_page}", width="stretch", type="primary" if st.session_state.current_page == child_page else "secondary"):
                    st.session_state.current_page = child_page; st.session_state.open_menu = group_name; st.rerun()
    if "Relatórios" in allowed_pages:
        if st.button("Relatórios", key="menu_reports", width="stretch", type="primary" if st.session_state.current_page == "Relatórios" else "secondary"):
            st.session_state.current_page = "Relatórios"; st.rerun()
    if "Monitoramento" in allowed_pages:
        if st.button("Monitoramento", key="menu_monitoring", width="stretch", type="primary" if st.session_state.current_page == "Monitoramento" else "secondary"):
            st.session_state.current_page = "Monitoramento"; st.rerun()
    for group_name in ("CRM",):
        children = groups[group_name]
        if children:
            expanded = st.session_state.open_menu == group_name
            if st.button(group_name, key="toggle_group_CRM", width="stretch", type="primary" if st.session_state.current_page in ("CRM", "Propostas") else "secondary"):
                st.session_state.open_menu = None if expanded else group_name; st.rerun()
            if expanded:
                for child_label, child_page in children:
                    if st.button(f"↳ {child_label}", key=f"menu_CRM_{child_page}", width="stretch", type="primary" if st.session_state.current_page == child_page else "secondary"):
                        st.session_state.current_page = child_page; st.session_state.open_menu = group_name; st.rerun()
    if "Financeiro" in allowed_pages and st.button("Financeiro", key="menu_finance", width="stretch", type="primary" if st.session_state.current_page == "Financeiro" else "secondary"):
        st.session_state.current_page = "Financeiro"; st.rerun()
    if "Chamados" in allowed_pages and st.button("Chamados", key="menu_tickets", width="stretch", type="primary" if st.session_state.current_page == "Chamados" else "secondary"):
        st.session_state.current_page = "Chamados"; st.rerun()
    if "Minha empresa" in allowed_pages and st.button("Minha Empresa", key="menu_company", width="stretch", type="primary" if st.session_state.current_page == "Minha empresa" else "secondary"):
        st.session_state.current_page = "Minha empresa"; st.rerun()
    settings_children = groups["Configurações"]
    config_expanded = st.session_state.open_menu == "Configurações"
    if st.button("Configurações", key="toggle_group_settings", width="stretch", type="primary" if st.session_state.current_page in [route for _, route in settings_children] else "secondary"):
        st.session_state.open_menu = None if config_expanded else "Configurações"; st.rerun()
    if config_expanded:
        for child_label, child_page in settings_children:
            if st.button(f"↳ {child_label}", key=f"menu_settings_{child_page}", width="stretch", type="primary" if st.session_state.current_page == child_page else "secondary"):
                st.session_state.current_page = child_page; st.session_state.open_menu = "Configurações"; st.rerun()
        if st.button("↳ Personalizar interface", key="toggle_interface_customization", width="stretch"):
            st.session_state["show_interface_customization"] = not st.session_state.get("show_interface_customization", False); st.rerun()
        if st.session_state.get("show_interface_customization", False):
            st.caption("Escolha o modo visual e uma paleta para este perfil.")
            st.selectbox("Tema", list(INTERFACE_PALETTES), key="ui_theme_mode_control", on_change=save_ui_mode_change)
            available_palettes = list(INTERFACE_PALETTES[st.session_state.get("ui_theme_mode_control", "Escuro")])
            if st.session_state.get("ui_palette_control") not in available_palettes: st.session_state["ui_palette_control"] = available_palettes[0]
            st.selectbox("Paleta de cores", available_palettes, key="ui_palette_control", on_change=save_ui_palette_change)
            if st.button("Salvar personalização no meu perfil", key="save_ui_preferences", width="stretch"):
                save_interface_preferences(user["id"], st.session_state["ui_theme_mode_control"], st.session_state["ui_palette_control"])
                st.success("Personalização salva no seu perfil.")
    if st.button("Sair", key="sidebar_logout", width="stretch"):
        audit_event("LOGOUT", "user", user["id"])
        token = st.session_state.get("auth_session_token")
        if token:
            release_session_locks(str(DB_PATH), auth_session_hash(token))
            with db() as conn: conn.execute("DELETE FROM auth_sessions WHERE session_hash=?", (auth_session_hash(token),))
        remove_auth_cookie(auth_cookie_controller); st.session_state.clear(); st.rerun()
    page = st.session_state.current_page
    if st.session_state.get("last_audited_page") != page:
        audit_event("VIEW_PAGE", "page", page)
        st.session_state.last_audited_page = page

clients = get_clients()
client_map = {f"{company_label(r)}" + (f" — contato: {r['name']}" if r['company'] else "") + f" (#{r['id']})": r['id'] for r in clients}

if page == "CRM":
    render_crm_page(st, db, current_user(), clients, company_label, audit_event, now, format_brl)
elif page == "Monitoramento":
    if not can_access_module("monitoring"):
        st.error("Seu perfil não está autorizado a acessar o módulo Monitoramento.")
        st.stop()
    active_ui_mode = st.session_state.get("ui_theme_mode_control", "Escuro")
    active_mode_palettes = INTERFACE_PALETTES.get(active_ui_mode, INTERFACE_PALETTES["Escuro"])
    active_ui_palette_name = st.session_state.get("ui_palette_control", next(iter(active_mode_palettes)))
    active_palette = active_mode_palettes.get(active_ui_palette_name, next(iter(active_mode_palettes.values())))
    mon_rep_title = ""
    mon_rep_company = ""
    mon_rep_logo = None
    if can_access_reports():
        with db() as conn:
            rs_row = conn.execute("SELECT report_title, company_name, logo_png FROM report_settings WHERE id=1").fetchone()
            pr_row = conn.execute("SELECT trade_name, legal_name FROM provider_company WHERE id=1").fetchone()
        rs_dict = dict(rs_row) if rs_row else {}
        pr_name = (pr_row["trade_name"] or pr_row["legal_name"] or "") if pr_row else ""
        mon_rep_title = rs_dict.get("report_title") or ""
        mon_rep_company = rs_dict.get("company_name") or pr_name
        mon_rep_logo = bytes(rs_dict["logo_png"]) if rs_dict.get("logo_png") else None
    render_monitoring_page(
        st, db, DB_PATH, current_user(), clients, company_label, get_fernet, audit_event, now,
        active_palette,
        can_edit_monitoring=can_edit_module("monitoring"),
        can_edit_machines=can_edit_module("machines"),
        is_admin_user=is_admin(),
        allowed_client_ids=current_user_allowed_client_ids(),
        public_app_url=PUBLIC_APP_URL,
        can_access_reports=can_access_reports(),
        build_report_pdf_fn=build_report_artifacts,
        report_company_name=mon_rep_company,
        report_logo_bytes=mon_rep_logo,
        custom_report_title=mon_rep_title,
    )
elif page == "Propostas":
    try:
        proposal_smtp_config = load_integration_setting("smtp")
    except RuntimeError as exc:
        proposal_smtp_config = {}
        st.error(str(exc))
    render_proposals_page(st, db, current_user(), clients, company_label, audit_event, now, proposal_smtp_config, PUBLIC_APP_URL, send_configured_email)
elif page == "Financeiro":
    if not can_access_finance():
        st.error("Seu perfil não está autorizado a acessar o módulo Financeiro.")
        st.stop()
    finance_can_edit = can_edit_finance()
    st.subheader("Financeiro")
    st.caption("Faturas e NFS-e ficam como rascunho ou para emissão manual. O Synapse não confirma emissão fiscal nem cobrança bancária.")
    if not finance_can_edit:
        st.info("Acesso somente para visualização. Alterações, importações e reconciliações estão desabilitadas.")
    finance_tabs = st.tabs(["Faturas e NFS-e", "Contratos e cobranças", "Entradas e saídas", "Importar OFX", "Reconciliação", "Meios de pagamento", "Relatórios financeiros"])
    payment_methods = get_financial_payment_methods()
    payment_method_choices = ["", *payment_methods]
    with finance_tabs[0]:
        invoice_create_tab, invoice_view_tab, invoice_manage_tab = st.tabs(["Cadastrar nova fatura/NFS-e", "Visualizar cadastradas", "Editar/remover cadastradas"])
        with db() as conn:
            inv_scope, inv_scope_params = sql_client_filter("i.client_id", current_user_allowed_client_ids(conn))
            inv_where = f" WHERE {inv_scope}" if inv_scope else ""
            invoices = conn.execute(f"""SELECT i.*,c.name,c.company,c.document_type,c.document_number,c.invoice_name,c.invoice_document AS client_invoice_document,c.invoice_email,c.invoice_municipal_registration,c.invoice_service_code
                FROM financial_invoices i JOIN clients c ON c.id=i.client_id{inv_where} ORDER BY i.due_date DESC,i.id DESC LIMIT 500""", inv_scope_params).fetchall()
        payment_methods = get_financial_payment_methods()
        payment_method_choices = ["", *payment_methods]

        with invoice_create_tab:
            st.markdown("#### Criar fatura ou rascunho de NFS-e")
            if finance_can_edit:
                with st.form("financial_invoice_create_form", clear_on_submit=True):
                    client_choices = {label: client_id for label, client_id in client_map.items()}
                    chosen_label = st.selectbox("Cliente", ["Selecione um cliente", *client_choices], key="fin_invoice_client")
                    chosen_client_id = client_choices.get(chosen_label)
                    inv_type = st.selectbox("Tipo", ["Fatura", "NFS-e"], key="fin_invoice_type")
                    inv_description = st.text_input("Descrição / serviço", key="fin_invoice_description")
                    inv_amount = st.number_input("Valor (R$)", min_value=0.01, step=10.0, format="%.2f", key="fin_invoice_amount")
                    inv_due = st.date_input("Data individual de vencimento", value=date.today(), key="fin_invoice_due")
                    inv_competence = st.text_input("Competência (AAAA-MM)", placeholder="2026-12", key="fin_invoice_competence")
                    inv_payment_method = st.selectbox("Forma de pagamento", payment_method_choices, format_func=lambda x: x or "Não definida", key="fin_invoice_payment_method")
                    create_invoice = st.form_submit_button("Salvar como rascunho", type="primary")
                if create_invoice:
                    if not can_edit_finance():
                        st.error("A permissão de edição foi revogada. Recarregue a página.")
                        st.stop()
                    if not chosen_client_id:
                        st.error("Selecione um cliente.")
                    elif money_to_cents(inv_amount) <= 0:
                        st.error("O valor da fatura deve ser maior que zero.")
                    elif inv_competence and not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", inv_competence):
                        st.error("A competência deve usar AAAA-MM.")
                    else:
                        with db() as conn:
                            cli = conn.execute("SELECT * FROM clients WHERE id=?", (chosen_client_id,)).fetchone()
                            recipient_name = (cli["invoice_name"] or cli["company"] or cli["name"]).strip()
                            recipient_document = cli["invoice_document"] or cli["document_number"]
                            recipient_email = cli["invoice_email"] or cli["email"]
                            municipal = cli["invoice_municipal_registration"] or ""
                            service_code = cli["invoice_service_code"] or ""
                            selected_payment_method = inv_payment_method or (cli["payment_type"] if cli["payment_type"] in payment_methods else "")
                            cursor = conn.execute("""INSERT INTO financial_invoices(client_id,invoice_type,description,amount_cents,due_date,competence_month,status,recipient_name,recipient_document,recipient_email,recipient_municipal_registration,service_code,payment_method,created_at,created_by,updated_at)
                                VALUES(?,?,?,?,?,?,'Rascunho',?,?,?,?,?,?,?,?,?)""", (chosen_client_id, inv_type, inv_description.strip(), money_to_cents(inv_amount), inv_due.isoformat(), inv_competence.strip(), recipient_name, encrypt_financial_value(recipient_document), recipient_email, municipal, service_code, selected_payment_method, now(), current_user()["username"], now()))
                        audit_event("CREATE_FINANCIAL_DRAFT", "financial_invoice", cursor.lastrowid, {"client_id": chosen_client_id, "type": inv_type, "amount_cents": money_to_cents(inv_amount), "due_date": inv_due.isoformat(), "payment_method": selected_payment_method})
                        st.success("Rascunho salvo. Os dados fiscais usam os campos de emissão do cliente e recorrem aos dados principais quando necessário.")
                        st.rerun()
            else:
                st.caption("Somente usuários com acesso completo podem criar faturas ou NFS-e.")

        with invoice_view_tab:
            st.markdown("#### Faturas e NFS-e cadastradas")
            if not invoices:
                st.info("Nenhuma fatura ou NFS-e cadastrada.")
            for inv in invoices:
                label = f"#{inv['id']} · {inv['company'] or inv['name']} · {inv['invoice_type']} · R$ {money_from_cents(inv['amount_cents']):.2f} · vence {display_date(inv['due_date'])} · {inv['status']}"
                with st.expander(label):
                    st.write(inv["description"] or "Sem descrição")
                    st.caption(f"Cliente: {inv['company'] or inv['name']} · Forma de pagamento: {inv['payment_method'] or '—'}")
                    st.caption(f"Tomador: {inv['recipient_name']} · Documento: {format_document(decrypt_financial_value(inv['recipient_document'])) or '—'} · E-mail: {inv['recipient_email'] or '—'}")
                    if inv["invoice_type"] == "NFS-e":
                        st.caption(f"Inscrição municipal: {inv['recipient_municipal_registration'] or '—'} · Código do serviço: {inv['service_code'] or '—'}")
                        st.info("Preparação manual: confira prestador, município, regime tributário, serviço, alíquota e demais campos no portal fiscal. O aplicativo não transmite nem emite NFS-e.")
                    with db() as conn:
                        reconciled = conn.execute("SELECT COALESCE(SUM(amount_cents),0) FROM financial_reconciliations WHERE invoice_id=?", (inv["id"],)).fetchone()[0]
                    st.caption(f"Valor conciliado com o extrato: R$ {money_from_cents(reconciled):.2f} · saldo da fatura: R$ {money_from_cents(max(0, inv['amount_cents']-reconciled)):.2f}")
                    st.caption("A cobrança Nubank/Inter é acompanhada manualmente. O aplicativo não transmite nem confirma cobranças.")
                    with st.expander("Detalhes de acompanhamento da cobrança"):
                        st.caption(f"Canal: {inv['bank_provider'] or 'Manual'}")
                        for tracking_label, tracking_column in (("Referência externa", "bank_reference"), ("Link de cobrança", "charge_url"), ("Código de barras", "barcode"), ("PIX copia e cola", "pix_copy_paste")):
                            tracking_value = decrypt_financial_value(inv[tracking_column])
                            st.markdown(f"**{tracking_label}**")
                            st.code(tracking_value or "Não informado", language=None)
                    st.caption("Consulta somente leitura. Para alterar ou remover este registro, use a aba Editar/remover cadastradas.")

        with invoice_manage_tab:
            st.markdown("#### Editar ou remover fatura/NFS-e")
            if not finance_can_edit:
                st.info("A edição e a remoção exigem acesso completo ao módulo Financeiro.")
            elif not invoices:
                st.info("Não há faturas ou NFS-e cadastradas para editar ou remover.")
            else:
                active_edit = st.session_state.get("active_record_edit")
                invoice_choices = {f"#{inv['id']} · {inv['company'] or inv['name']} · {inv['invoice_type']} · R$ {money_from_cents(inv['amount_cents']):.2f} · {inv['status']}": inv["id"] for inv in invoices}
                selected_invoice_label = st.selectbox("Selecione um registro", list(invoice_choices), key="fin_invoice_manage_select")
                selected_invoice_id = invoice_choices[selected_invoice_label]
                inv = next(row for row in invoices if row["id"] == selected_invoice_id)
                invoice_edit_target = ("financial_invoice", inv["id"])
                if active_edit != invoice_edit_target:
                    if st.button("Editar fatura/NFS-e", key=f"open_edit_invoice_{inv['id']}", disabled=active_edit is not None):
                        if acquire_ui_record_lock("financial_invoice", inv["id"]):
                            st.session_state["active_record_edit"] = invoice_edit_target
                            st.rerun()
                    if active_edit is not None:
                        st.caption("Finalize ou cancele a edição atual antes de editar outra fatura/NFS-e.")
                else:
                    if st.button("Cancelar edição da fatura", key=f"cancel_edit_invoice_{inv['id']}"):
                        release_ui_record_lock("financial_invoice", inv["id"])
                        st.session_state.pop("active_record_edit", None)
                        st.rerun()
                    invoice_lock_owned = ui_record_lock_owned("financial_invoice", inv["id"])
                    if not invoice_lock_owned:
                        st.error("Seu bloqueio global da fatura expirou ou pertence a outra sessão. Nenhuma gravação será aceita; cancele e reabra o registro.")
                    with st.form(f"invoice_edit_{inv['id']}"):
                        edit_description = st.text_input("Descrição / serviço", value=inv["description"] or "", key=f"inv_desc_{inv['id']}")
                        edit_amount = st.number_input("Valor (R$)", min_value=0.01, value=max(0.01, money_from_cents(inv["amount_cents"])), step=10.0, format="%.2f", key=f"inv_amt_{inv['id']}")
                        try:
                            invoice_due_value = date.fromisoformat(inv["due_date"])
                        except (ValueError, TypeError):
                            invoice_due_value = date.today()
                        edit_due = st.date_input("Vencimento", value=invoice_due_value, key=f"inv_due_{inv['id']}")
                        edit_payment_options = list(payment_method_choices)
                        if inv["payment_method"] and inv["payment_method"] not in edit_payment_options:
                            edit_payment_options.append(inv["payment_method"])
                        edit_payment = st.selectbox("Forma de pagamento", edit_payment_options, index=edit_payment_options.index(inv["payment_method"] or ""), format_func=lambda x: x or "Não definida", key=f"inv_method_{inv['id']}")
                        status_options = ["Rascunho", "A emitir manualmente", "Emitida", "Paga", "Cancelada"]
                        edit_status = st.selectbox("Estado", status_options, index=status_options.index(inv["status"]), key=f"inv_status_{inv['id']}")
                        save_invoice = st.form_submit_button("Salvar alterações da fatura", disabled=not invoice_lock_owned)
                    if save_invoice:
                        if not can_edit_finance():
                            st.error("A permissão de edição foi revogada. Recarregue a página.")
                            st.stop()
                        if not ui_record_lock_owned("financial_invoice", inv["id"], renew=False):
                            st.error("O bloqueio global da fatura expirou. Nenhuma alteração foi salva; cancele e reabra o registro.")
                            st.stop()
                        cents = money_to_cents(edit_amount)
                        with db() as conn:
                            already_applied = conn.execute("SELECT COALESCE(SUM(amount_cents),0) FROM financial_reconciliations WHERE invoice_id=?", (inv["id"],)).fetchone()[0]
                        if cents <= 0:
                            st.error("O valor da fatura deve ser maior que zero.")
                            st.stop()
                        if cents < already_applied:
                            st.error("O valor da fatura não pode ficar abaixo do total já conciliado.")
                            st.stop()
                        if edit_status == "Cancelada" and already_applied:
                            st.error("Desfaça as conciliações antes de cancelar esta fatura.")
                            st.stop()
                        with db() as conn:
                            conn.execute("UPDATE financial_invoices SET description=?,amount_cents=?,due_date=?,payment_method=?,status=?,updated_at=? WHERE id=?", (edit_description.strip(), cents, edit_due.isoformat(), edit_payment, edit_status, now(), inv["id"]))
                        audit_event("UPDATE_FINANCIAL_INVOICE", "financial_invoice", inv["id"], {"amount_cents": cents, "due_date": edit_due.isoformat(), "status": edit_status, "payment_method": edit_payment})
                        release_ui_record_lock("financial_invoice", inv["id"])
                        st.session_state.pop("active_record_edit", None)
                        st.success("Fatura atualizada.")
                        st.rerun()
                    with st.form(f"invoice_charge_{inv['id']}"):
                        provider_options = ["Manual", "Nubank (manual)", "Inter (manual)"]
                        provider_value = inv["bank_provider"] if inv["bank_provider"] in provider_options else "Manual"
                        provider = st.selectbox("Canal de cobrança", provider_options, index=provider_options.index(provider_value), key=f"charge_provider_{inv['id']}")
                        charge_reference = st.text_input("Referência externa (opcional)", value=decrypt_financial_value(inv["bank_reference"]), key=f"charge_ref_{inv['id']}")
                        charge_url = st.text_input("Link de cobrança", value=decrypt_financial_value(inv["charge_url"]), key=f"charge_url_{inv['id']}")
                        barcode = st.text_input("Código de barras", value=decrypt_financial_value(inv["barcode"]), key=f"charge_barcode_{inv['id']}")
                        pix_copy = st.text_area("PIX copia e cola", value=decrypt_financial_value(inv["pix_copy_paste"]), key=f"charge_pix_{inv['id']}")
                        save_charge = st.form_submit_button("Salvar acompanhamento da cobrança", disabled=not invoice_lock_owned)
                    if save_charge:
                        if not can_edit_finance():
                            st.error("A permissão de edição foi revogada. Recarregue a página.")
                            st.stop()
                        if not ui_record_lock_owned("financial_invoice", inv["id"], renew=False):
                            st.error("O bloqueio global da fatura expirou. O acompanhamento não foi salvo; cancele e reabra o registro.")
                            st.stop()
                        with db() as conn:
                            conn.execute("UPDATE financial_invoices SET bank_provider=?,bank_reference=?,charge_url=?,barcode=?,pix_copy_paste=?,updated_at=? WHERE id=?", (provider, encrypt_financial_value(charge_reference.strip()[:300]), encrypt_financial_value(charge_url.strip()[:2000]), encrypt_financial_value(barcode.strip()[:500]), encrypt_financial_value(pix_copy.strip()[:2000]), now(), inv["id"]))
                        audit_event("UPDATE_CHARGE_TRACKING", "financial_invoice", inv["id"], {"provider": provider})
                        release_ui_record_lock("financial_invoice", inv["id"])
                        st.session_state.pop("active_record_edit", None)
                        st.success("Dados de acompanhamento salvos; não houve transmissão ao banco.")
                        st.rerun()
                    with db() as conn:
                        invoice_reconciliations = conn.execute("SELECT COUNT(*) FROM financial_reconciliations WHERE invoice_id=?", (inv["id"],)).fetchone()[0]
                    if invoice_reconciliations:
                        st.warning("Este registro tem conciliação financeira. Desfaça a conciliação antes de excluir para preservar o histórico.")
                    with st.form(f"invoice_delete_{inv['id']}"):
                        confirm_invoice_delete = st.checkbox("Confirmo a exclusão permanente deste registro", key=f"confirm_invoice_delete_{inv['id']}")
                        delete_invoice = st.form_submit_button("Excluir fatura/NFS-e", disabled=not invoice_lock_owned)
                    if delete_invoice:
                        if not can_edit_finance():
                            st.error("A permissão de edição foi revogada. Recarregue a página.")
                            st.stop()
                        if not ui_record_lock_owned("financial_invoice", inv["id"], renew=False):
                            st.error("O bloqueio global da fatura expirou. A exclusão foi cancelada; reabra o registro.")
                            st.stop()
                        if not confirm_invoice_delete:
                            st.error("Confirme a exclusão antes de continuar.")
                        else:
                            invoice_deleted = False
                            with db() as conn:
                                current_invoice = conn.execute("SELECT id,client_id,invoice_type,amount_cents,status FROM financial_invoices WHERE id=?", (inv["id"],)).fetchone()
                                linked_count = conn.execute("SELECT COUNT(*) FROM financial_reconciliations WHERE invoice_id=?", (inv["id"],)).fetchone()[0]
                                if not current_invoice:
                                    st.error("O registro já não existe. Atualize a página.")
                                elif linked_count:
                                    st.error("Exclusão bloqueada: desfaça primeiro as conciliações para preservar o histórico financeiro.")
                                else:
                                    conn.execute("DELETE FROM financial_invoices WHERE id=?", (inv["id"],))
                                    audit_event("DELETE_FINANCIAL_INVOICE", "financial_invoice", inv["id"], {"client_id": current_invoice["client_id"], "invoice_type": current_invoice["invoice_type"], "amount_cents": current_invoice["amount_cents"], "status": current_invoice["status"]}, connection=conn)
                                    invoice_deleted = True
                            if invoice_deleted:
                                release_ui_record_lock("financial_invoice", inv["id"])
                                st.session_state.pop("active_record_edit", None)
                                st.success("Fatura/NFS-e excluída e ação registrada na auditoria.")
                                st.rerun()
    with finance_tabs[1]:
        st.markdown("#### Contratos cadastrados")
        reveal_contract_values = st.checkbox("Mostrar valores de mensalidades", value=False, key="reveal_financial_contract_values")
        contract_rows = [{"Cliente": company_label(client), "Contrato": client["contract_type"] or "—", "Vencimento": display_date(client["contract_expiration"]) or "—", "Mensalidade (R$)": format_brl(client["monthly_fee"]) if reveal_contract_values else "•••••• (oculto)", "Vencimento mensal": f"Dia {int(client['invoice_due_day']):02d}" if client["invoice_due_day"] else "—", "Pagamento": client["payment_type"] or "—", "Dados fiscais": client["invoice_name"] or client["company"] or client["name"]} for client in clients if client["contract_type"] or client["contract_expiration"] or client["monthly_fee"]]
        st.dataframe(contract_rows, width="stretch", hide_index=True)
        if finance_can_edit:
            active_edit = st.session_state.get("active_record_edit")
            contract_options = {label: client_id for label, client_id in client_map.items()}
            contract_client_label = st.selectbox("Cliente", ["Selecione um cliente", *contract_options], key="finance_contract_client")
            contract_client_id = contract_options.get(contract_client_label)
            if contract_client_id:
                contract_edit_target = ("finance_contract", contract_client_id)
                if active_edit != contract_edit_target:
                    if st.button("Editar contrato", key=f"open_edit_contract_{contract_client_id}", disabled=active_edit is not None):
                        if acquire_ui_record_lock("client", contract_client_id):
                            st.session_state["active_record_edit"] = contract_edit_target
                            st.rerun()
                    if active_edit is not None:
                        st.caption("Finalize ou cancele a edição atual antes de editar este contrato.")
                else:
                    if st.button("Cancelar edição do contrato", key=f"cancel_edit_contract_{contract_client_id}"):
                        release_ui_record_lock("client", contract_client_id)
                        st.session_state.pop("active_record_edit", None)
                        st.rerun()
                    contract_lock_owned = ui_record_lock_owned("client", contract_client_id)
                    if not contract_lock_owned:
                        st.error("Seu bloqueio global do cliente/contrato expirou ou pertence a outra sessão. Nenhuma gravação será aceita; cancele e reabra o registro.")
                    selected_contract = next((client for client in clients if client["id"] == contract_client_id), None)
                    old_contract_type = selected_contract["contract_type"] if selected_contract else ""
                    old_contract_expiration = selected_contract["contract_expiration"] if selected_contract else ""
                    old_monthly_fee = float(selected_contract["monthly_fee"] or 0) if selected_contract else 0.0
                    with st.form("finance_contract_update_form"):
                        contract_type_value = st.text_input("Tipo de contrato", value=old_contract_type)
                        try:
                            initial_contract_date = date.fromisoformat(normalize_date(old_contract_expiration)) if old_contract_expiration else date.today()
                        except ValueError:
                            initial_contract_date = date.today()
                        contract_expiration_value = st.date_input("Vencimento do contrato", value=initial_contract_date)
                        if reveal_contract_values:
                            contract_monthly_fee = st.number_input("Valor mensal do contrato (R$)", min_value=0.0, value=old_monthly_fee, step=10.0, format="%.2f")
                        else:
                            contract_monthly_fee = old_monthly_fee
                            st.caption("Mensalidade oculta. Ative ‘Mostrar valores de mensalidades’ acima para visualizar e editar este valor.")
                        save_contract = st.form_submit_button("Atualizar contrato", disabled=not contract_lock_owned)
                    if save_contract:
                        if not can_edit_finance():
                            st.error("A permissão de edição foi revogada. Recarregue a página.")
                            st.stop()
                        if not ui_record_lock_owned("client", contract_client_id, renew=False):
                            st.error("O bloqueio global do cliente/contrato expirou. Nenhuma alteração foi salva; cancele e reabra o registro.")
                            st.stop()
                        with db() as conn:
                            conn.execute("UPDATE clients SET contract_type=?,contract_expiration=?,monthly_fee=? WHERE id=?", (contract_type_value.strip(), contract_expiration_value.isoformat(), contract_monthly_fee, contract_client_id))
                        audit_event("UPDATE_CLIENT_CONTRACT", "client", contract_client_id, {"contract_type": contract_type_value.strip(), "contract_expiration": contract_expiration_value.isoformat(), "monthly_fee": contract_monthly_fee})
                        release_ui_record_lock("client", contract_client_id)
                        st.session_state.pop("active_record_edit", None)
                        st.success("Contrato atualizado.")
                        st.rerun()
        else:
            st.caption("Somente usuários com acesso completo podem atualizar contratos.")
        st.caption("Boletos, PIX e links de cobrança permanecem manuais. O aplicativo não cria nem confirma uma cobrança junto ao Nubank ou Inter.")
    with finance_tabs[2]:
        st.markdown("#### Registrar entrada ou saída")
        if finance_can_edit:
            with st.form("financial_entry_create_form", clear_on_submit=True):
                entry_type = st.selectbox("Tipo", ["Entrada", "Saída"], key="fin_entry_type")
                entry_category = st.text_input("Categoria", key="fin_entry_category")
                entry_description = st.text_input("Descrição", key="fin_entry_description")
                entry_amount = st.number_input("Valor (R$)", min_value=0.01, step=10.0, format="%.2f", key="fin_entry_amount")
                entry_date = st.date_input("Data", value=date.today(), key="fin_entry_date")
                entry_payment_method = st.selectbox("Forma de pagamento", payment_method_choices, format_func=lambda x: x or "Não definida", key="fin_entry_payment_method")
                entry_client_label = st.selectbox("Cliente (opcional)", ["Sem cliente", *client_map], key="fin_entry_client")
                save_entry = st.form_submit_button("Registrar lançamento")
            if save_entry:
                if not can_edit_finance():
                    st.error("A permissão de edição foi revogada. Recarregue a página.")
                    st.stop()
                selected_entry_client = client_map.get(entry_client_label)
                cents = money_to_cents(entry_amount)
                if cents <= 0:
                    st.error("O valor do lançamento deve ser maior que zero.")
                    st.stop()
                with db() as conn:
                    cursor = conn.execute("INSERT INTO financial_entries(client_id,entry_type,category,description,amount_cents,payment_method,entry_date,source,created_at,created_by) VALUES(?,?,?,?,?,?,?,'Manual',?,?)", (selected_entry_client, entry_type, entry_category.strip(), entry_description.strip(), cents, entry_payment_method, entry_date.isoformat(), now(), current_user()["username"]))
                audit_event("CREATE_FINANCIAL_ENTRY", "financial_entry", cursor.lastrowid, {"type": entry_type, "amount_cents": cents, "date": entry_date.isoformat(), "source": "Manual", "payment_method": entry_payment_method})
                st.success("Lançamento registrado.")
                st.rerun()
        else:
            st.caption("Somente usuários com acesso completo podem criar ou editar lançamentos.")
        with db() as conn:
            entries = conn.execute("SELECT e.id,e.client_id,e.entry_type,e.category,e.description,e.amount_cents,e.payment_method,e.entry_date,e.source,e.bank_provider,e.external_fitid,EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id) AS reconciled_as_target FROM financial_entries e ORDER BY e.entry_date DESC,e.id DESC LIMIT 500").fetchall()
            totals = conn.execute("SELECT COALESCE(SUM(CASE WHEN e.entry_type='Entrada' THEN e.amount_cents ELSE 0 END),0) AS incoming,COALESCE(SUM(CASE WHEN e.entry_type='Saída' THEN e.amount_cents ELSE 0 END),0) AS outgoing FROM financial_entries e WHERE NOT EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id)").fetchone()
        m1, m2, m3 = st.columns(3)
        m1.metric("Entradas", f"R$ {money_from_cents(totals['incoming']):,.2f}")
        m2.metric("Saídas", f"R$ {money_from_cents(totals['outgoing']):,.2f}")
        m3.metric("Saldo", f"R$ {money_from_cents(totals['incoming']-totals['outgoing']):,.2f}")
        st.dataframe([{"Data": display_date(r["entry_date"]), "Tipo": r["entry_type"], "Categoria": r["category"], "Descrição": r["description"], "Valor (R$)": money_from_cents(r["amount_cents"]), "Pagamento": r["payment_method"] or "—", "Origem": r["source"], "Banco": r["bank_provider"] or "—", "Conciliação": "Vinculado" if r["reconciled_as_target"] else "—"} for r in entries], width="stretch", hide_index=True)
        if finance_can_edit:
            active_edit = st.session_state.get("active_record_edit")
            for entry in entries:
                if entry["source"] != "Manual":
                    continue
                if entry["reconciled_as_target"]:
                    st.caption(f"Lançamento manual #{entry['id']} está conciliado e não pode ser editado até desfazer a conciliação.")
                    continue
                entry_edit_target = ("financial_entry", entry["id"])
                with st.expander(f"Editar lançamento manual #{entry['id']} · {entry['entry_type']} · R$ {money_from_cents(entry['amount_cents']):.2f}", expanded=active_edit == entry_edit_target):
                    if active_edit != entry_edit_target:
                        if st.button("Editar lançamento", key=f"open_edit_entry_{entry['id']}", disabled=active_edit is not None):
                            if acquire_ui_record_lock("financial_entry", entry["id"]):
                                st.session_state["active_record_edit"] = entry_edit_target
                                st.rerun()
                        if active_edit is not None:
                            st.caption("Finalize ou cancele a edição atual antes de editar outro lançamento.")
                    else:
                        if st.button("Cancelar edição do lançamento", key=f"cancel_edit_entry_{entry['id']}"):
                            release_ui_record_lock("financial_entry", entry["id"])
                            st.session_state.pop("active_record_edit", None)
                            st.rerun()
                        entry_lock_owned = ui_record_lock_owned("financial_entry", entry["id"])
                        if not entry_lock_owned:
                            st.error("Seu bloqueio global do lançamento expirou ou pertence a outra sessão. Nenhuma gravação será aceita; cancele e reabra o registro.")
                        with st.form(f"finance_entry_edit_{entry['id']}"):
                            edit_type = st.selectbox("Tipo", ["Entrada", "Saída"], index=0 if entry["entry_type"] == "Entrada" else 1, key=f"entry_type_{entry['id']}")
                            edit_category = st.text_input("Categoria", value=entry["category"], key=f"entry_cat_{entry['id']}")
                            edit_description = st.text_input("Descrição", value=entry["description"], key=f"entry_desc_{entry['id']}")
                            edit_amount = st.number_input("Valor (R$)", min_value=0.01, value=max(0.01, money_from_cents(entry["amount_cents"])), step=10.0, format="%.2f", key=f"entry_amt_{entry['id']}")
                            try:
                                edit_entry_date = date.fromisoformat(entry["entry_date"])
                            except (ValueError, TypeError):
                                edit_entry_date = date.today()
                            edit_date = st.date_input("Data", value=edit_entry_date, key=f"entry_date_{entry['id']}")
                            edit_methods = list(payment_method_choices)
                            if entry["payment_method"] and entry["payment_method"] not in edit_methods:
                                edit_methods.append(entry["payment_method"])
                            edit_method = st.selectbox("Forma de pagamento", edit_methods, index=edit_methods.index(entry["payment_method"] or ""), format_func=lambda x: x or "Não definida", key=f"entry_method_{entry['id']}")
                            save_entry_edit = st.form_submit_button("Salvar lançamento", disabled=not entry_lock_owned)
                        if save_entry_edit:
                            if not can_edit_finance():
                                st.error("A permissão de edição foi revogada. Recarregue a página.")
                                st.stop()
                            if not ui_record_lock_owned("financial_entry", entry["id"], renew=False):
                                st.error("O bloqueio global do lançamento expirou. Nenhuma alteração foi salva; cancele e reabra o registro.")
                                st.stop()
                            cents = money_to_cents(edit_amount)
                            if cents <= 0:
                                st.error("O valor do lançamento deve ser maior que zero.")
                                st.stop()
                            with db() as conn:
                                conn.execute("UPDATE financial_entries SET entry_type=?,category=?,description=?,amount_cents=?,entry_date=?,payment_method=? WHERE id=? AND source='Manual'", (edit_type, edit_category.strip(), edit_description.strip(), cents, edit_date.isoformat(), edit_method, entry["id"]))
                            audit_event("UPDATE_FINANCIAL_ENTRY", "financial_entry", entry["id"], {"type": edit_type, "amount_cents": cents, "date": edit_date.isoformat(), "payment_method": edit_method})
                            release_ui_record_lock("financial_entry", entry["id"])
                            st.session_state.pop("active_record_edit", None)
                            st.rerun()
    with finance_tabs[3]:
        st.markdown("#### Importar extrato OFX")
        if not finance_can_edit:
            st.caption("A importação fica disponível apenas para usuários com acesso completo.")
        else:
            bank_provider = st.selectbox("Banco do extrato", ["Outro", "Nubank", "Inter"], key="finance_ofx_bank")
            ofx_file = st.file_uploader("Arquivo OFX (até 10 MB)", type=["ofx"], key="finance_ofx_upload")
            account_label = st.text_input("Identificação da conta para deduplicação", help="Use um rótulo interno; o aplicativo armazena somente seu hash.")
            if ofx_file:
                try:
                    parsed_ofx = parse_ofx(ofx_file.getvalue())
                    account_fingerprint = hashlib.sha256(account_label.strip().casefold().encode("utf-8")).hexdigest() if account_label.strip() else ""
                    with db() as conn:
                        existing = {row[0] for row in conn.execute("SELECT external_fitid FROM financial_entries WHERE account_fingerprint=? AND external_fitid IS NOT NULL", (account_fingerprint,)).fetchall()} if account_fingerprint else set()
                    review_rows = [{"Importar": t["fitid"] not in existing, "FITID": t["fitid"], "Data": t["date"], "Valor": abs(t["amount"]), "Tipo": "Entrada" if t["amount"] >= 0 else "Saída", "Descrição": t["description"]} for t in parsed_ofx["transactions"]]
                    st.caption(f"{parsed_ofx['count']} transações analisadas. FITID já importado na mesma conta será ignorado.")
                    reviewed = st.data_editor(pd.DataFrame(review_rows), width="stretch", hide_index=True, disabled=["FITID", "Data", "Valor", "Tipo", "Descrição"], key="finance_ofx_review")
                    ofx_client_label = st.selectbox("Vincular ao cliente (opcional)", ["Sem cliente", *client_map], key="ofx_client")
                    if st.button("Importar transações marcadas", type="primary", disabled=not account_fingerprint):
                        if not can_edit_finance():
                            st.error("A permissão de edição foi revogada. Recarregue a página.")
                            st.stop()
                        chosen_client = client_map.get(ofx_client_label)
                        imported = 0
                        with db() as conn:
                            for row in reviewed.to_dict("records"):
                                if not row.get("Importar"):
                                    continue
                                fitid = str(row["FITID"])
                                duplicate = conn.execute("SELECT 1 FROM financial_entries WHERE account_fingerprint=? AND external_fitid=?", (account_fingerprint, fitid)).fetchone()
                                if duplicate:
                                    continue
                                cents = money_to_cents(row["Valor"])
                                try:
                                    conn.execute("INSERT INTO financial_entries(client_id,entry_type,category,description,amount_cents,entry_date,source,bank_provider,account_fingerprint,external_fitid,created_at,created_by) VALUES(?,?,?,?,?,?,'OFX',?,?,?,?,?)", (chosen_client, row["Tipo"], "Extrato bancário", str(row["Descrição"])[:500], cents, normalize_date(str(row["Data"])), bank_provider, account_fingerprint, fitid, now(), current_user()["username"]))
                                    imported += 1
                                except sqlite3.IntegrityError:
                                    continue
                        audit_event("IMPORT_OFX", "financial_entry", details={"count": imported, "account_fingerprint_prefix": account_fingerprint[:12]})
                        st.success(f"{imported} lançamento(s) importado(s). FITIDs duplicados foram ignorados.")
                        st.rerun()
                    if not account_fingerprint:
                        st.warning("Informe uma identificação de conta para habilitar a importação e a deduplicação.")
                except (ValueError, UnicodeError) as exc:
                    st.error(str(exc))
    with finance_tabs[4]:
        st.markdown("#### Conciliar OFX com faturas ou lançamentos")
        st.caption("O vínculo registra uma conciliação sem criar outro lançamento de caixa. A transação bancária continua sendo o evento de caixa; o lançamento manual conciliado deixa de entrar no saldo.")
        with db() as conn:
            unmatched_bank = conn.execute("SELECT e.* FROM financial_entries e LEFT JOIN financial_reconciliations r ON r.bank_entry_id=e.id WHERE e.source='OFX' AND r.id IS NULL ORDER BY e.entry_date,e.id LIMIT 500").fetchall()
            reconciled_rows = conn.execute("SELECT r.id,r.amount_cents,r.reconciled_at,r.invoice_id,r.target_entry_id,b.id AS bank_id,b.entry_type,b.description,b.entry_date FROM financial_reconciliations r JOIN financial_entries b ON b.id=r.bank_entry_id ORDER BY r.reconciled_at DESC LIMIT 200").fetchall()
        if not unmatched_bank:
            st.info("Não há transações OFX pendentes de conciliação.")
        for bank_row in unmatched_bank:
            with st.expander(f"OFX #{bank_row['id']} · {display_date(bank_row['entry_date'])} · {bank_row['entry_type']} · R$ {money_from_cents(bank_row['amount_cents']):.2f} · {bank_row['description'][:80]}"):
                if finance_can_edit:
                    options = {"Não conciliar": None}
                    with db() as conn:
                        if bank_row["entry_type"] == "Entrada":
                            invoices_to_match = conn.execute("SELECT i.id,i.amount_cents,i.status,c.company,c.name,COALESCE((SELECT SUM(r.amount_cents) FROM financial_reconciliations r WHERE r.invoice_id=i.id),0) AS applied FROM financial_invoices i JOIN clients c ON c.id=i.client_id WHERE i.status<>'Cancelada' ORDER BY i.due_date,i.id").fetchall()
                            for candidate in invoices_to_match:
                                remaining = candidate["amount_cents"] - candidate["applied"]
                                if remaining == bank_row["amount_cents"]:
                                    options[f"Fatura #{candidate['id']} · {candidate['company'] or candidate['name']} · saldo R$ {money_from_cents(remaining):.2f}"] = ("invoice", candidate["id"])
                        entries_to_match = conn.execute("SELECT e.id,e.entry_type,e.amount_cents,e.description,e.entry_date FROM financial_entries e WHERE e.source='Manual' AND e.entry_type=? AND e.amount_cents=? AND NOT EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id) ORDER BY e.entry_date DESC,e.id DESC LIMIT 100", (bank_row["entry_type"], bank_row["amount_cents"])).fetchall()
                        for candidate in entries_to_match:
                            options[f"Lançamento #{candidate['id']} · {candidate['entry_type']} · {display_date(candidate['entry_date'])} · {candidate['description'][:50]}"] = ("entry", candidate["id"])
                    with st.form(f"reconcile_bank_{bank_row['id']}"):
                        selected_match_label = st.selectbox("Correspondência", list(options), key=f"reconcile_target_{bank_row['id']}")
                        submit_reconcile = st.form_submit_button("Confirmar conciliação", type="primary")
                    if submit_reconcile:
                        if not can_edit_finance():
                            st.error("A permissão de edição foi revogada. Recarregue a página.")
                            st.stop()
                        selected_match = options[selected_match_label]
                        if not selected_match:
                            st.error("Selecione uma fatura ou lançamento para conciliar.")
                        else:
                            target_kind, target_id = selected_match
                            try:
                                with db() as conn:
                                    current_bank = conn.execute("SELECT * FROM financial_entries WHERE id=? AND source='OFX'", (bank_row["id"],)).fetchone()
                                    already_linked = conn.execute("SELECT 1 FROM financial_reconciliations WHERE bank_entry_id=?", (bank_row["id"],)).fetchone()
                                    if not current_bank or already_linked:
                                        raise ValueError("A transação OFX já foi conciliada ou não está disponível.")
                                    if target_kind == "invoice":
                                        target = conn.execute("SELECT amount_cents,status,COALESCE((SELECT SUM(amount_cents) FROM financial_reconciliations WHERE invoice_id=?),0) AS applied FROM financial_invoices WHERE id=?", (target_id,target_id)).fetchone()
                                        if not target or target["status"] == "Cancelada" or target["amount_cents"]-target["applied"] != current_bank["amount_cents"] or current_bank["entry_type"] != "Entrada":
                                            raise ValueError("A fatura não corresponde ao valor disponível para conciliação.")
                                        conn.execute("INSERT INTO financial_reconciliations(bank_entry_id,invoice_id,target_entry_id,amount_cents,reconciled_at,reconciled_by) VALUES(?,?,NULL,?,?,?)", (bank_row["id"],target_id,current_bank["amount_cents"],now(),current_user()["username"]))
                                    else:
                                        target = conn.execute("SELECT entry_type,amount_cents,source FROM financial_entries WHERE id=?", (target_id,)).fetchone()
                                        used = conn.execute("SELECT 1 FROM financial_reconciliations WHERE target_entry_id=?", (target_id,)).fetchone()
                                        if not target or target["source"] != "Manual" or used or target["entry_type"] != current_bank["entry_type"] or target["amount_cents"] != current_bank["amount_cents"]:
                                            raise ValueError("O lançamento selecionado não corresponde à transação bancária.")
                                        conn.execute("INSERT INTO financial_reconciliations(bank_entry_id,invoice_id,target_entry_id,amount_cents,reconciled_at,reconciled_by) VALUES(?,NULL,?,?,?,?)", (bank_row["id"],target_id,current_bank["amount_cents"],now(),current_user()["username"]))
                                audit_event("RECONCILE_OFX", "financial_entry", bank_row["id"], {"target_type": target_kind, "target_id": target_id, "amount_cents": current_bank["amount_cents"]})
                                st.success("Transação conciliada.")
                                st.rerun()
                            except (ValueError, sqlite3.IntegrityError) as exc:
                                st.error(str(exc) or "A transação já foi conciliada.")
                else:
                    st.caption("Somente usuários com acesso completo podem conciliar transações.")
        st.markdown("#### Conciliações registradas")
        if not reconciled_rows:
            st.info("Nenhuma conciliação registrada.")
        for reconciliation in reconciled_rows:
            target_label = f"fatura #{reconciliation['invoice_id']}" if reconciliation["invoice_id"] else f"lançamento #{reconciliation['target_entry_id']}"
            st.write(f"OFX #{reconciliation['bank_id']} → {target_label} · R$ {money_from_cents(reconciliation['amount_cents']):.2f} · {display_date(reconciliation['reconciled_at'][:10])}")
            if finance_can_edit and st.button("Desfazer conciliação", key=f"undo_reconciliation_{reconciliation['id']}"):
                if not can_edit_finance():
                    st.error("A permissão de edição foi revogada. Recarregue a página.")
                    st.stop()
                with db() as conn:
                    conn.execute("DELETE FROM financial_reconciliations WHERE id=?", (reconciliation["id"],))
                audit_event("UNRECONCILE_OFX", "financial_entry", reconciliation["bank_id"], {"reconciliation_id": reconciliation["id"], "amount_cents": reconciliation["amount_cents"]})
                st.rerun()
    with finance_tabs[5]:
        st.markdown("#### Formas de pagamento configuradas")
        with db() as conn:
            method_rows = conn.execute("SELECT id,name,active FROM financial_payment_methods ORDER BY name COLLATE NOCASE").fetchall()
        st.dataframe([{"Forma": row["name"], "Situação": "Ativa" if row["active"] else "Inativa"} for row in method_rows], width="stretch", hide_index=True)
        if finance_can_edit:
            with st.form("add_financial_payment_method"):
                new_method_name = st.text_input("Nova forma de pagamento", max_chars=80, placeholder="Ex.: boleto, transferência, PIX ou outro", key="fin_payment_method_new")
                add_method = st.form_submit_button("Adicionar forma de pagamento")
            if add_method:
                if not can_edit_finance():
                    st.error("A permissão de edição foi revogada. Recarregue a página.")
                    st.stop()
                clean_name = new_method_name.strip()
                if not clean_name:
                    st.error("Informe o nome da forma de pagamento.")
                else:
                    try:
                        with db() as conn:
                            cursor = conn.execute("INSERT INTO financial_payment_methods(name,active,created_at,created_by) VALUES(?,1,?,?)", (clean_name,now(),current_user()["username"]))
                        audit_event("CREATE_FINANCIAL_PAYMENT_METHOD", "financial_payment_method", cursor.lastrowid, {"name": clean_name})
                        st.success("Forma de pagamento adicionada.")
                        st.rerun()
                    except sqlite3.IntegrityError:
                        st.error("Essa forma de pagamento já existe.")
            active_methods = [row for row in method_rows if row["active"]]
            inactive_methods = [row for row in method_rows if not row["active"]]
            if active_methods:
                with st.form("disable_financial_payment_method"):
                    method_to_disable = st.selectbox("Desativar forma para novos cadastros", [row["name"] for row in active_methods])
                    disable_method = st.form_submit_button("Desativar forma selecionada")
                if disable_method:
                    if not can_edit_finance():
                        st.error("A permissão de edição foi revogada. Recarregue a página.")
                        st.stop()
                    with db() as conn:
                        conn.execute("UPDATE financial_payment_methods SET active=0 WHERE name=?", (method_to_disable,))
                    audit_event("DISABLE_FINANCIAL_PAYMENT_METHOD", "financial_payment_method", method_to_disable, {"name": method_to_disable})
                    st.success("Forma desativada. Registros existentes mantêm o valor salvo.")
                    st.rerun()
            if inactive_methods:
                with st.form("reactivate_financial_payment_method"):
                    method_to_reactivate = st.selectbox("Reativar forma de pagamento", [row["name"] for row in inactive_methods])
                    reactivate_method = st.form_submit_button("Reativar forma selecionada")
                if reactivate_method:
                    if not can_edit_finance():
                        st.error("A permissão de edição foi revogada. Recarregue a página.")
                        st.stop()
                    with db() as conn:
                        conn.execute("UPDATE financial_payment_methods SET active=1 WHERE name=?", (method_to_reactivate,))
                    audit_event("REACTIVATE_FINANCIAL_PAYMENT_METHOD", "financial_payment_method", method_to_reactivate, {"name": method_to_reactivate})
                    st.success("Forma reativada.")
                    st.rerun()
            if method_rows:
                with st.form("delete_financial_payment_method"):
                    method_to_delete = st.selectbox("Remover forma do catálogo", [row["name"] for row in method_rows], key="fin_payment_method_delete")
                    confirm_method_delete = st.checkbox("Confirmo a remoção da forma selecionada", key="fin_payment_method_delete_confirm")
                    delete_method = st.form_submit_button("Remover forma de pagamento")
                if delete_method:
                    if not can_edit_finance():
                        st.error("A permissão de edição foi revogada. Recarregue a página.")
                        st.stop()
                    if not confirm_method_delete:
                        st.error("Confirme a remoção antes de continuar.")
                    else:
                        with db() as conn:
                            method_row = conn.execute("SELECT id,name FROM financial_payment_methods WHERE name=?", (method_to_delete,)).fetchone()
                            if not method_row:
                                st.error("A forma selecionada não existe mais no catálogo.")
                                st.stop()
                            conn.execute("DELETE FROM financial_payment_methods WHERE id=?", (method_row["id"],))
                        audit_event("DELETE_FINANCIAL_PAYMENT_METHOD", "financial_payment_method", method_row["id"], {"name": method_row["name"], "historical_values_preserved": True})
                        st.success("Forma removida do catálogo. Valores históricos em clientes, faturas e lançamentos foram preservados.")
                        st.rerun()
        else:
            st.caption("Somente usuários com acesso completo podem alterar o catálogo.")
    with finance_tabs[6]:
        st.markdown("#### Relatório financeiro")
        st.caption("Disponível somente dentro do módulo Financeiro. O período inicial é o mês anterior completo; ajuste as datas para um intervalo personalizado.")
        report_default_start, report_default_end = previous_calendar_month()
        with st.form("financial_report_period_form"):
            report_col1, report_col2 = st.columns(2)
            report_start = report_col1.date_input("Data inicial", value=report_default_start, key="financial_report_start")
            report_end = report_col2.date_input("Data final", value=report_default_end, key="financial_report_end")
            generate_financial_report = st.form_submit_button("Gerar relatório financeiro em PDF", type="primary")
        if generate_financial_report:
            if not can_access_finance():
                st.error("Seu acesso ao módulo Financeiro foi revogado. Recarregue a página.")
                st.stop()
            if report_start > report_end:
                st.error("A data inicial deve ser anterior ou igual à data final.")
            else:
                start_iso, end_iso = report_start.isoformat(), report_end.isoformat()
                with db() as conn:
                    entry_totals = conn.execute("""SELECT
                        COALESCE(SUM(CASE WHEN e.entry_type='Entrada' THEN e.amount_cents ELSE 0 END),0) AS incoming,
                        COALESCE(SUM(CASE WHEN e.entry_type='Saída' THEN e.amount_cents ELSE 0 END),0) AS outgoing,
                        COUNT(*) AS total
                        FROM financial_entries e
                        WHERE e.entry_date>=? AND e.entry_date<=?
                        AND NOT EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id)""", (start_iso, end_iso)).fetchone()
                    entry_rows = conn.execute("""SELECT e.entry_date,e.entry_type,e.category,e.description,e.amount_cents,e.payment_method,e.source,
                        COALESCE(NULLIF(c.company,''),c.name,'Sem cliente') AS client_name
                        FROM financial_entries e LEFT JOIN clients c ON c.id=e.client_id
                        WHERE e.entry_date>=? AND e.entry_date<=?
                        AND NOT EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id)
                        ORDER BY e.entry_date,e.id LIMIT 5001""", (start_iso, end_iso)).fetchall()
                    invoice_totals = conn.execute("""SELECT COUNT(*) AS total,COALESCE(SUM(amount_cents),0) AS amount_cents
                        FROM financial_invoices WHERE due_date>=? AND due_date<=? AND status<>'Cancelada'""", (start_iso, end_iso)).fetchone()
                    invoice_rows = conn.execute("""SELECT i.due_date,i.invoice_type,i.description,i.amount_cents,i.status,i.payment_method,
                        COALESCE(NULLIF(c.company,''),c.name) AS client_name
                        FROM financial_invoices i JOIN clients c ON c.id=i.client_id
                        WHERE i.due_date>=? AND i.due_date<=? AND i.status<>'Cancelada'
                        ORDER BY i.due_date,i.id LIMIT 5001""", (start_iso, end_iso)).fetchall()
                    provider_row = conn.execute("SELECT COALESCE(NULLIF(trade_name,''),legal_name,'') AS name FROM provider_company WHERE id=1").fetchone()
                entry_total_count = int(entry_totals["total"])
                invoice_total_count = int(invoice_totals["total"])
                max_rows = 5000
                entry_lines = [[display_date(row["entry_date"]), row["client_name"], row["entry_type"], row["category"] or "—", row["description"] or "—", format_brl(money_from_cents(row["amount_cents"])), row["source"] or "—"] for row in entry_rows[:max_rows]]
                invoice_lines = [[display_date(row["due_date"]), row["client_name"], row["invoice_type"], row["description"] or "—", format_brl(money_from_cents(row["amount_cents"])), row["status"], row["payment_method"] or "—"] for row in invoice_rows[:max_rows]]
                entries_truncated = entry_total_count > max_rows
                invoices_truncated = invoice_total_count > max_rows
                report_summary = [
                    f"Período: {display_date(start_iso)} a {display_date(end_iso)}",
                    f"Entradas sem dupla contagem de conciliações: {format_brl(money_from_cents(entry_totals['incoming']))}",
                    f"Saídas sem dupla contagem de conciliações: {format_brl(money_from_cents(entry_totals['outgoing']))}",
                    f"Saldo líquido dos lançamentos: {format_brl(money_from_cents(entry_totals['incoming']-entry_totals['outgoing']))}",
                    f"Faturas/NFS-e não canceladas com vencimento no período: {invoice_total_count} · {format_brl(money_from_cents(invoice_totals['amount_cents']))}",
                ]
                pdf_sections = [
                    {"title": "Entradas e saídas", "headers": ["Data", "Cliente", "Tipo", "Categoria", "Descrição", "Valor", "Origem"], "rows": entry_lines, "description": f"Detalhamento limitado a {max_rows} linhas." if entries_truncated else ""},
                    {"title": "Faturas e NFS-e por vencimento", "headers": ["Vencimento", "Cliente", "Tipo", "Descrição", "Valor", "Estado", "Pagamento"], "rows": invoice_lines, "description": f"Detalhamento limitado a {max_rows} linhas." if invoices_truncated else ""},
                ]
                report_pdf = build_report_artifacts("Relatório financeiro", report_summary, pdf_sections, provider_row["name"] if provider_row else "")
                audit_event("GENERATE_FINANCIAL_REPORT", "financial_report", details={"period_start": start_iso, "period_end": end_iso, "entry_count": entry_total_count, "invoice_count": invoice_total_count, "details_limit": max_rows})
                st.session_state["financial_report_result"] = {"start": start_iso, "end": end_iso, "pdf": report_pdf, "entry_count": entry_total_count, "invoice_count": invoice_total_count, "entries_truncated": entries_truncated, "invoices_truncated": invoices_truncated}
        report_result = st.session_state.get("financial_report_result")
        if report_result:
            st.success(f"Relatório de {display_date(report_result['start'])} a {display_date(report_result['end'])} gerado. Registros: {report_result['entry_count']} lançamentos e {report_result['invoice_count']} faturas/NFS-e.")
            if report_result["entries_truncated"] or report_result["invoices_truncated"]:
                st.warning("O resumo usa todos os registros do período, mas o detalhamento PDF é limitado a 5.000 linhas por seção.")
            st.download_button("Baixar relatório financeiro em PDF", data=report_result["pdf"], file_name=f"relatorio-financeiro-{report_result['start']}-a-{report_result['end']}.pdf", mime="application/pdf", key="download_financial_report")
elif page == "Configuração de chamados por e-mail":
    if not is_admin():
        st.error("A configuração da caixa de chamados está disponível somente para administradores.")
        st.stop()
    st.subheader("Recebimento de chamados por e-mail")
    st.caption("Quando habilitada, a caixa é consultada continuamente pelo worker iniciado com ./run_https.sh. Mensagens são lidas em modo somente leitura, sem marcar como lidas ou apagar. Cada ciclo processa até 100 mensagens recentes e deduplica por caixa e Message-ID.")
    mailbox = load_integration_setting("ticket_imap")
    provider_options = ["Conta comum de e-mail", "Google", "Microsoft 365", "OAuth2 genérico"]
    provider_saved = mailbox.get("provider", provider_options[0])
    if provider_saved not in provider_options:
        provider_saved = provider_options[0]
    provider_defaults = {
        "Conta comum de e-mail": {"host": "", "token_url": "", "scope": ""},
        "Google": {"host": "imap.gmail.com", "token_url": "https://oauth2.googleapis.com/token", "scope": "https://mail.google.com/"},
        "Microsoft 365": {"host": "outlook.office365.com", "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token", "scope": "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"},
        "OAuth2 genérico": {"host": "", "token_url": "", "scope": ""},
    }
    provider = st.selectbox("Provedor", provider_options, index=provider_options.index(provider_saved), key="ticket_imap_provider")
    is_password_provider = provider == "Conta comum de e-mail"
    current_defaults = provider_defaults[provider]
    same_saved_provider = provider == mailbox.get("provider", provider_options[0])
    with st.form("ticket_imap_settings_form"):
        enabled = st.checkbox("Habilitar recebimento de chamados por esta caixa", value=bool(mailbox.get("enabled", False)))
        imap_host = st.text_input("Servidor IMAP", value=(mailbox.get("host") if same_saved_provider else "") or current_defaults["host"], placeholder="imap.exemplo.com", key=f"ticket_imap_host_{provider}")
        col1, col2 = st.columns(2)
        imap_port = col1.number_input("Porta TLS", min_value=1, max_value=65535, value=int(mailbox.get("port", 993)) if same_saved_provider else 993, key=f"ticket_imap_port_{provider}")
        imap_folder = col2.text_input("Pasta", value=mailbox.get("folder", "INBOX") if same_saved_provider else "INBOX", key=f"ticket_imap_folder_{provider}")
        try:
            interval_saved = int(mailbox.get("poll_interval_minutes", 5))
        except (TypeError, ValueError):
            interval_saved = 5
        if interval_saved not in TICKET_POLL_INTERVAL_OPTIONS:
            interval_saved = 5
        poll_interval_minutes = st.selectbox("Verificar automaticamente a cada (minutos)", TICKET_POLL_INTERVAL_OPTIONS, index=TICKET_POLL_INTERVAL_OPTIONS.index(interval_saved), format_func=lambda minutes: f"A cada {minutes} minuto(s)", help="O worker relê este valor após salvar. Intervalos disponíveis: 1, 5, 10, 15 ou 30 minutos.")
        imap_username = st.text_input("Endereço/usuário da caixa", value=mailbox.get("username", "") if same_saved_provider else "", key=f"ticket_imap_username_{provider}")
        if is_password_provider:
            new_mail_password = st.text_input("Senha/token de aplicativo (vazio preserva o valor salvo)", type="password")
            new_client_secret = ""
            new_refresh_token = ""
            token_url = ""
            client_id = ""
            scope = ""
            st.caption("Use TLS implícito na porta configurada. Muitos provedores exigem senha de aplicativo em vez da senha normal.")
        else:
            new_mail_password = ""
            token_url = st.text_input("URL HTTPS do token OAuth2", value=(mailbox.get("token_url") if same_saved_provider else "") or current_defaults["token_url"], key=f"ticket_imap_token_url_{provider}")
            client_id = st.text_input("OAuth2 client ID", value=mailbox.get("client_id", "") if same_saved_provider else "", key=f"ticket_imap_client_id_{provider}")
            new_client_secret = st.text_input("OAuth2 client secret (vazio preserva o valor salvo)", type="password", key=f"ticket_imap_client_secret_{provider}")
            new_refresh_token = st.text_input("OAuth2 refresh token (vazio preserva o valor salvo)", type="password", key=f"ticket_imap_refresh_token_{provider}")
            scope = st.text_input("Escopo OAuth2", value=(mailbox.get("oauth_scope") if same_saved_provider else "") or current_defaults["scope"], key=f"ticket_imap_scope_{provider}")
            st.caption("O administrador precisa registrar o aplicativo e fornecer um refresh token autorizado para acesso IMAP. O Synapse não executa o fluxo interativo de consentimento do provedor.")
            if provider == "Google":
                st.info("Google: configure IMAP em imap.gmail.com, porta 993 com TLS, escopo https://mail.google.com/ e token em https://oauth2.googleapis.com/token. Na autorização externa, solicite acesso offline para receber refresh token. A aplicação pode exigir verificação do Google por usar acesso amplo ao e-mail.")
            elif provider == "Microsoft 365":
                st.info("Microsoft 365: configure IMAP em outlook.office365.com, porta 993 com TLS, permissão delegada IMAP.AccessAsUser.All e escopo offline_access. Autorize o consentimento exigido pelo tenant e gere um refresh token. O endpoint padrão usa /common; para tenant específico, substitua /common pelo ID do tenant.")
            else:
                st.info("OAuth2 genérico: informe endpoint HTTPS de token compatível com grant_type=refresh_token, client ID/segredo, refresh token, escopo IMAP e servidor XOAUTH2.")
        save_mailbox = st.form_submit_button("Salvar configuração", type="primary")
    if save_mailbox:
        merged = dict(mailbox)
        merged.update({"enabled": bool(enabled), "provider": provider, "auth_mode": "password" if is_password_provider else "oauth2", "host": imap_host.strip(), "port": int(imap_port), "folder": imap_folder.strip() or "INBOX", "username": imap_username.strip(), "poll_interval_minutes": int(poll_interval_minutes)})
        if is_password_provider:
            if new_mail_password:
                merged["password"] = new_mail_password
        else:
            merged.update({"token_url": token_url.strip(), "client_id": client_id.strip(), "oauth_scope": scope.strip()})
            if new_client_secret:
                merged["client_secret"] = new_client_secret
            if new_refresh_token:
                merged["refresh_token"] = new_refresh_token
        try:
            validate_mailbox_settings(merged, require_credentials=bool(enabled))
        except ValueError as exc:
            st.error(str(exc))
        else:
            save_integration_setting("ticket_imap", merged)
            audit_event("UPDATE_TICKET_IMAP_SETTINGS", "integration", "ticket_imap", {"enabled": bool(enabled), "provider": provider, "auth_mode": merged["auth_mode"], "poll_interval_minutes": int(poll_interval_minutes)})
            st.success("Configuração da caixa salva cifrada.")
            st.rerun()
    st.divider()
    st.caption("Ao salvar, os campos são validados localmente. Para verificar credenciais e acesso ao servidor, use o teste separado; ele não busca mensagens nem cria chamados.")
    if mailbox.get("host") and mailbox.get("username") and st.button("Testar conexão IMAP", key="test_ticket_imap_connection"):
        try:
            test_mailbox_connection(mailbox, timeout=15)
            audit_event("TEST_TICKET_IMAP_SUCCEEDED", "integration", "ticket_imap", {"provider": mailbox.get("provider", "Conta comum de e-mail")})
            st.success("Autenticação concluída e pasta acessível em modo somente leitura. Nenhuma mensagem foi lida.")
        except Exception as exc:
            audit_event("TEST_TICKET_IMAP_FAILED", "integration", "ticket_imap", {"provider": mailbox.get("provider", "Conta comum de e-mail"), "error_type": type(exc).__name__})
            st.error(str(exc) if isinstance(exc, ValueError) else "Teste sem sucesso. Confira o servidor, TLS, a pasta e as credenciais.")
    if mailbox.get("enabled"):
        st.warning("Sincronizar agora acessará a caixa real configurada e poderá criar chamados com conteúdo recebido. Nenhuma caixa foi acessada até este clique.")
        if st.button("Sincronizar agora", type="primary", key="sync_ticket_mailbox"):
            try:
                messages = fetch_recent_emails(mailbox, limit=100)
                mailbox_key = hashlib.sha256("\0".join((mailbox.get("host", "").casefold(), mailbox.get("username", "").casefold(), mailbox.get("folder", "INBOX"))).encode("utf-8")).hexdigest()
                result = store_incoming_ticket_messages(messages, mailbox_key)
                audit_event("SYNC_TICKET_MAILBOX", "integration", "ticket_imap", {"read": len(messages), **result})
                st.success(f"Sincronização concluída: {result['created']} chamado(s) criado(s); {result['moved']} resposta(s) anexada(s); {result['duplicates']} mensagem(ns) já processada(s).")
            except Exception as exc:
                audit_event("SYNC_TICKET_MAILBOX_FAILED", "integration", "ticket_imap", {"error_type": type(exc).__name__})
                st.error(f"Não foi possível sincronizar a caixa: {exc}")
    else:
        st.info("A configuração está desabilitada. Nenhuma conexão será feita.")

elif page == "Configuração do Telegram":
    if not is_admin():
        st.error("A configuração do Telegram está disponível somente para administradores.")
        st.stop()
    st.subheader("Configurações Telegram para chamados")
    st.caption("Crie várias conexões nomeadas. Tokens ficam cifrados no SQLite e não são reapresentados. A seleção de quais conexões enviam notificações é feita em Notificações internas de chamados.")
    telegram_configs = load_ticket_telegram_configs()
    with st.expander("Adicionar configuração Telegram", expanded=not telegram_configs):
        with st.form("new_ticket_telegram_config"):
            new_tg_name = st.text_input("Nome único da configuração", max_chars=80, help="Exemplos: Plantão, Suporte N1, Infraestrutura.")
            new_tg_token = st.text_input("Token do bot", type="password")
            new_tg_chat = st.text_input("ID numérico do chat ou grupo")
            new_tg_events = st.multiselect("Eventos habilitados nesta configuração", ["Abertura", "Movimentação", "Fechamento"], default=["Abertura", "Movimentação", "Fechamento"], key="new_tg_events")
            new_tg_enabled = st.checkbox("Ativar esta configuração", value=True, key="new_tg_enabled")
            create_tg = st.form_submit_button("Salvar nova configuração", type="primary")
        if create_tg:
            names = {str(c.get("name", "")).strip().casefold() for c in telegram_configs}
            if not new_tg_name.strip() or new_tg_name.strip().casefold() in names:
                st.error("Informe um nome e garanta que ele seja único.")
            else:
                payload = {"name": new_tg_name.strip(), "enabled": bool(new_tg_enabled), "chat_id": new_tg_chat.strip(),
                    "notify_opening": "Abertura" in new_tg_events, "notify_movement": "Movimentação" in new_tg_events, "notify_closure": "Fechamento" in new_tg_events}
                if new_tg_token.strip(): payload["bot_token"] = new_tg_token.strip()
                try:
                    if new_tg_enabled: validate_telegram_settings(payload.get("bot_token", ""), payload["chat_id"])
                except ValueError as exc:
                    st.error(str(exc))
                else:
                    setting_id = "ticket_telegram:" + secrets.token_hex(12)
                    save_integration_setting(setting_id, payload)
                    audit_event("CREATE_TICKET_TELEGRAM_CONFIG", "integration", setting_id, {"name": payload["name"], "enabled": payload["enabled"], "chat_configured": bool(payload["chat_id"])})
                    st.success("Configuração Telegram salva de forma cifrada.")
                    st.rerun()
    for tg in telegram_configs:
        setting_id = tg["id"]
        with st.expander(f"{tg['name']} · {'Ativa' if tg.get('enabled') else 'Desativada'}"):
            with st.form(f"edit_tg_{hashlib.sha256(setting_id.encode()).hexdigest()[:12]}"):
                edit_name = st.text_input("Nome", value=tg.get("name", ""), max_chars=80)
                edit_enabled = st.checkbox("Ativa", value=bool(tg.get("enabled")), key=f"tg_enabled_{hashlib.sha256(setting_id.encode()).hexdigest()[:12]}")
                edit_token = st.text_input("Novo token (vazio preserva o token atual)", type="password", key=f"tg_token_{hashlib.sha256(setting_id.encode()).hexdigest()[:12]}")
                edit_chat = st.text_input("ID numérico do chat ou grupo", value=tg.get("chat_id", ""), key=f"tg_chat_{hashlib.sha256(setting_id.encode()).hexdigest()[:12]}")
                labels = ["Abertura", "Movimentação", "Fechamento"]
                defaults = [label for label, flag in (("Abertura","notify_opening"),("Movimentação","notify_movement"),("Fechamento","notify_closure")) if tg.get(flag, True)]
                edit_events = st.multiselect("Eventos", labels, default=defaults, key=f"tg_events_{hashlib.sha256(setting_id.encode()).hexdigest()[:12]}")
                confirm_delete_tg = st.checkbox("Confirmo excluir esta configuração", key=f"tg_delete_confirm_{hashlib.sha256(setting_id.encode()).hexdigest()[:12]}")
                save_tg = st.form_submit_button("Salvar alterações", type="primary")
                delete_tg = st.form_submit_button("Excluir configuração")
            if save_tg:
                if not edit_name.strip() or any(c["id"] != setting_id and str(c.get("name", "")).strip().casefold() == edit_name.strip().casefold() for c in telegram_configs):
                    st.error("O nome é obrigatório e deve ser único.")
                else:
                    merged = dict(tg); merged.update({"name": edit_name.strip(), "enabled": bool(edit_enabled), "chat_id": edit_chat.strip(),
                        "notify_opening": "Abertura" in edit_events, "notify_movement": "Movimentação" in edit_events, "notify_closure": "Fechamento" in edit_events})
                    if edit_token.strip(): merged["bot_token"] = edit_token.strip()
                    try:
                        if edit_enabled: validate_telegram_settings(merged.get("bot_token", ""), merged["chat_id"])
                    except ValueError as exc: st.error(str(exc))
                    else:
                        save_integration_setting(setting_id, merged)
                        audit_event("UPDATE_TICKET_TELEGRAM_CONFIG", "integration", setting_id, {"name": merged["name"], "enabled": merged["enabled"], "chat_configured": bool(merged["chat_id"])})
                        st.success("Configuração atualizada."); st.rerun()
            if delete_tg:
                if not confirm_delete_tg:
                    st.error("Marque a confirmação antes de excluir.")
                else:
                    with db() as conn: conn.execute("DELETE FROM integration_settings WHERE setting_key=?", (setting_id,))
                    audit_event("DELETE_TICKET_TELEGRAM_CONFIG", "integration", setting_id, {"name": tg.get("name", "")})
                    st.success("Configuração excluída."); st.rerun()
            if tg.get("enabled") and st.button("Enviar mensagem de teste", key=f"test_{hashlib.sha256(setting_id.encode()).hexdigest()[:12]}"):
                try:
                    send_telegram_message(tg.get("bot_token", ""), tg.get("chat_id", ""), format_ticket_notification(0, "", "", "test"))
                    audit_event("TEST_TICKET_TELEGRAM_SENT", "integration", setting_id, {"result": "success"})
                    st.success("Mensagem de teste enviada ao destino configurado.")
                except Exception:
                    audit_event("TEST_TICKET_TELEGRAM_FAILED", "integration", setting_id, {"error_type": "SendError"})
                    st.error("Não foi possível enviar. Confira token, destino, participação do bot e conectividade.")

elif page == "Notificações internas de chamados":
    if not is_admin():
        st.error("A configuração de notificações está disponível somente para administradores.")
        st.stop()
    st.subheader("Notificações internas de chamados")
    st.caption("Os destinatários internos são uma lista separada das contas SMTP de envio. O sistema usa o SMTP configurado em Configuração de e-mail para entregar essas mensagens.")
    notification_config = load_integration_setting("ticket_notifications")
    telegram_configs = load_ticket_telegram_configs()
    enabled_telegram_configs = [config for config in telegram_configs if config.get("enabled")]
    telegram_labels = {f"{config['name']} · {config['id']}": config["id"] for config in enabled_telegram_configs}
    event_labels = {
        "Abertura": "notify_opening", "Movimentação/atribuição": "notify_movement",
        "Resolução": "notify_resolved", "Fechamento": "notify_closure",
        "Cancelamento": "notify_cancelled", "E-mail ao responsável atribuído": "notify_assignment",
    }
    channel_labels = {"Telegram": "telegram", "E-mail": "email"}
    initial_channels = [label for label, value in channel_labels.items() if value in notification_config.get("channels", [])]
    if not notification_config and enabled_telegram_configs:
        initial_channels = ["Telegram"]
    initial_events = [label for label, flag in event_labels.items() if notification_config.get(flag, True)]
    default_telegram_ids = notification_config.get("telegram_setting_ids", [config["id"] for config in enabled_telegram_configs])
    if not isinstance(default_telegram_ids, list): default_telegram_ids = []
    default_telegram_labels = [label for label, config_id in telegram_labels.items() if config_id in default_telegram_ids]
    with st.form("ticket_internal_notifications_form"):
        channels_selected = st.multiselect("Canais internos", list(channel_labels), default=initial_channels)
        selected_telegram_labels = st.multiselect("Configurações Telegram usadas para chamados", list(telegram_labels), default=default_telegram_labels, disabled="Telegram" not in channels_selected)
        recipients_text = st.text_area("E-mails dos destinatários internos", value="\n".join(notification_config.get("email_recipients", [])), height=100, help="Informe um e-mail por linha ou separe por vírgulas. Esta lista não altera o usuário/remetente SMTP.")
        events_selected = st.multiselect("Eventos para avisar a equipe", list(event_labels), default=initial_events)
        save_ticket_notifications = st.form_submit_button("Salvar notificações internas", type="primary")
    if save_ticket_notifications:
        parsed_recipients = list(dict.fromkeys(address.strip() for address in re.split(r"[\n,;]+", recipients_text) if address.strip()))
        invalid_recipients = [address for address in parsed_recipients if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address)]
        if invalid_recipients:
            st.error("Um ou mais endereços internos não são válidos.")
        elif "E-mail" in channels_selected and not parsed_recipients:
            st.error("Informe pelo menos um destinatário quando o canal E-mail estiver selecionado.")
        elif "Telegram" in channels_selected and not selected_telegram_labels:
            st.error("Selecione pelo menos uma configuração Telegram ativa.")
        else:
            payload = {
                "channels": [channel_labels[label] for label in channels_selected],
                "telegram_setting_ids": [telegram_labels[label] for label in selected_telegram_labels],
                "email_recipients": parsed_recipients,
                **{flag: label in events_selected for label, flag in event_labels.items()},
            }
            save_integration_setting("ticket_notifications", payload)
            audit_event("UPDATE_TICKET_INTERNAL_NOTIFICATIONS", "integration", "ticket_notifications", {"channels": payload["channels"], "telegram_config_count": len(payload["telegram_setting_ids"]), "recipient_count": len(parsed_recipients), "events": events_selected})
            st.success("Preferências e destinatários internos salvos cifrados.")
            st.rerun()
    try:
        smtp_ready = bool(load_integration_setting("smtp").get("enabled"))
    except RuntimeError:
        smtp_ready = False
    if "E-mail" in initial_channels and not smtp_ready:
        st.warning("O canal de e-mail interno está selecionado, mas a conta de envio SMTP ainda não está habilitada.")
    st.caption("Atribuição envia também uma mensagem direta ao e-mail da conta responsável quando existe e o SMTP está habilitado.")

elif page == "Configuração de e-mail":
    if not is_admin():
        st.error("A configuração de e-mail está disponível somente para administradores.")
        st.stop()
    st.subheader("Alertas por e-mail")
    config = load_integration_setting("smtp")
    st.caption("Opcional. Credenciais são cifradas no SQLite e nunca mostradas após salvar. OAuth2 usa refresh token do provedor; valide com a política atual do seu servidor.")
    with st.form("smtp_settings_form"):
        enabled = st.checkbox("Enviar alertas por e-mail", value=bool(config.get("enabled", False)))
        auth_mode = st.selectbox("Autenticação", ["password", "oauth2"], index=1 if config.get("smtp_auth_mode") == "oauth2" else 0, format_func=lambda x: "OAuth2" if x == "oauth2" else "Senha/token de aplicativo")
        smtp_host = st.text_input("Servidor SMTP", value=config.get("smtp_host", ""))
        c1, c2 = st.columns(2)
        smtp_port = c1.number_input("Porta", min_value=1, max_value=65535, value=int(config.get("smtp_port", 587)))
        smtp_security = c2.selectbox("TLS", ["starttls", "ssl"], index=1 if config.get("smtp_security") == "ssl" else 0, format_func=lambda x: "SSL implícito" if x == "ssl" else "STARTTLS")
        smtp_username = st.text_input("Usuário/remetente SMTP", value=config.get("smtp_username", ""))
        from_email = st.text_input("E-mail remetente", value=config.get("from_email", ""))
        new_password = st.text_input("Nova senha/token (vazio preserva o valor salvo)", type="password")
        oauth_token_url = st.text_input("URL HTTPS do token OAuth2", value=config.get("oauth_token_url", ""))
        oauth_client_id = st.text_input("OAuth2 client ID", value=config.get("oauth_client_id", ""))
        oauth_client_secret = st.text_input("OAuth2 client secret (vazio preserva o valor salvo)", type="password")
        oauth_refresh_token = st.text_input("OAuth2 refresh token (vazio preserva o valor salvo)", type="password")
        oauth_scope = st.text_input("Escopo OAuth2 (se exigido)", value=config.get("oauth_scope", ""))
        save_smtp = st.form_submit_button("Salvar configuração", type="primary")
    if save_smtp:
        merged = dict(config)
        merged.update({"enabled": bool(enabled), "smtp_auth_mode": auth_mode, "smtp_host": smtp_host.strip(), "smtp_port": str(int(smtp_port)), "smtp_security": smtp_security, "smtp_username": smtp_username.strip(), "from_email": from_email.strip(), "oauth_token_url": oauth_token_url.strip(), "oauth_client_id": oauth_client_id.strip(), "oauth_scope": oauth_scope.strip()})
        if new_password:
            merged["smtp_password"] = new_password
        if oauth_client_secret:
            merged["oauth_client_secret"] = oauth_client_secret
        if oauth_refresh_token:
            merged["oauth_refresh_token"] = oauth_refresh_token
        if enabled and (not merged["smtp_host"] or not merged["smtp_username"] or not merged["from_email"]):
            st.error("Preencha servidor, usuário e remetente antes de habilitar o envio.")
        elif enabled and auth_mode == "password" and not merged.get("smtp_password"):
            st.error("Informe uma senha/token de aplicativo para o SMTP.")
        elif enabled and auth_mode == "oauth2" and not all(merged.get(key) for key in ("oauth_token_url", "oauth_client_id", "oauth_client_secret", "oauth_refresh_token")):
            st.error("Para OAuth2, informe URL do token, client ID/secret e refresh token.")
        else:
            save_integration_setting("smtp", merged)
            audit_event("UPDATE_SMTP_SETTINGS", "integration", "smtp", {"enabled": bool(enabled), "auth_mode": auth_mode, "host": smtp_host.strip()})
            st.success("Configuração salva cifrada.")
            st.rerun()
    st.divider()
    st.caption("O teste envia somente uma mensagem de verificação para o endereço informado. Alertas não são enviados se a opção acima estiver desativada.")
    test_recipient = st.text_input("Destinatário do teste", value=current_user().get("email", ""))
    if st.button("Enviar teste SMTP", disabled=not config.get("enabled")):
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", test_recipient.strip()):
            st.error("Informe um e-mail destinatário válido.")
        else:
            try:
                send_configured_email(config, test_recipient.strip(), "Teste Synapse Admin", "Este é um teste solicitado por um administrador.")
                audit_event("SMTP_TEST_SENT", "integration", "smtp", {"recipient": test_recipient.strip()})
                st.success("Mensagem de teste enviada.")
            except Exception as exc:
                audit_event("SMTP_TEST_FAILED", "integration", "smtp", {"error_type": type(exc).__name__})
                st.error(str(exc))

elif page == "Chamados":
    if not can_access_tickets():
        st.error("Você não tem permissão para acessar os chamados.")
        st.stop()
    st.subheader("Chamados")
    if st.session_state.pop("ticket_client_notice_failed", False):
        st.warning("A atividade foi registrada, mas um ou mais avisos ao cliente falharam. Confira a configuração de e-mail/Telegram e a auditoria.")
    st.caption("Chamados de e-mail são categorizados apenas quando o domínio corresponde a um único cliente. Associação de máquina e registro de trabalho realizado são ações explícitas.")
    if can_manage_tickets():
        with st.expander("Criar chamado manual", expanded=False):
            create_client_options = {"Sem cliente / sem categorização": None}
            for client in clients:
                create_client_options[f"{company_label(client)} (#{client['id']})"] = int(client["id"])
            create_client_label = st.selectbox("Cliente", list(create_client_options), key="new_ticket_client")
            create_client_id = create_client_options[create_client_label]
            with db() as conn:
                machine_rows = conn.execute("SELECT id,name,client_machine_number FROM machines WHERE client_id=? ORDER BY name COLLATE NOCASE,id", (create_client_id,)).fetchall() if create_client_id else []
                active_ticket_users = conn.execute("SELECT id,full_name,username FROM users WHERE active=1 AND role IN ('admin','operator') ORDER BY full_name COLLATE NOCASE").fetchall()
            machine_options = {"Sem máquina": None}
            for row in machine_rows:
                machine_options[f"{row['name']} (ID{row['client_machine_number']:04d})"] = int(row["id"])
            assigned_options = {"Sem responsável": None, **{f"{row['full_name']} (@{row['username']})": int(row["id"]) for row in active_ticket_users}}
            new_requester = st.text_input("Solicitante")
            new_requester_email = st.text_input("E-mail do solicitante")
            new_ticket_subject = st.text_input("Assunto *", max_chars=200)
            new_ticket_description = st.text_area("Descrição", max_chars=8000, height=120)
            create_cols = st.columns(3)
            new_ticket_machine_label = create_cols[0].selectbox("Máquina", list(machine_options), key="new_ticket_machine")
            new_ticket_priority = create_cols[1].selectbox("Prioridade", ["Baixa", "Normal", "Alta", "Urgente"], index=1, key="new_ticket_priority")
            new_ticket_assignee_label = create_cols[2].selectbox("Responsável", list(assigned_options), key="new_ticket_assignee")
            if st.button("Criar chamado", type="primary", key="create_manual_ticket"):
                try:
                    ticket_id = create_manual_ticket(create_client_id, machine_options[new_ticket_machine_label], new_requester, new_requester_email, new_ticket_subject, new_ticket_description, new_ticket_priority, assigned_options[new_ticket_assignee_label])
                    st.success(f"Chamado #{ticket_id} criado.")
                    st.rerun()
                except (ValueError, PermissionError) as exc:
                    st.error(str(exc))
    with db() as conn:
        assignee_catalog = conn.execute("SELECT id,full_name,username FROM users WHERE active=1 AND role IN ('admin','operator') ORDER BY full_name COLLATE NOCASE").fetchall()
    assignee_labels = {"Todos": None, "Sem responsável": -1, **{f"{u['full_name']} (@{u['username']})": int(u['id']) for u in assignee_catalog}}
    filter_cols = st.columns([1.2, 2.2, 1.2, 1.2, 1.6])
    archive_filter = filter_cols[0].selectbox("Exibição", ["Ativos", "Arquivados", "Todos"], key="ticket_archive_filter")
    ticket_search = filter_cols[1].text_input("Buscar chamado", placeholder="Título, cliente, máquina ou solicitante", key="ticket_search_query").strip()
    status_filter = filter_cols[2].selectbox("Status", ["Todos", "Novo", "Em triagem", "Em andamento", "Aguardando cliente", "Resolvido", "Fechado", "Cancelado"], key="ticket_status_filter")
    priority_filter = filter_cols[3].selectbox("Prioridade", ["Todas", "Urgente", "Alta", "Normal", "Baixa"], key="ticket_priority_filter")
    assignee_filter = filter_cols[4].selectbox("Responsável", list(assignee_labels), key="ticket_assignee_filter")
    with db() as conn:
        ticket_query = """SELECT t.*,c.name AS client_name,c.company AS client_company,c.ticket_notify_channels,c.ticket_telegram_chat_id,m.name AS machine_name,m.client_machine_number,u.full_name AS assignee_name
            FROM tickets t LEFT JOIN clients c ON c.id=t.client_id LEFT JOIN machines m ON m.id=t.machine_id LEFT JOIN users u ON u.id=t.assigned_to"""
        t_conds, t_params = [], []
        if archive_filter == "Ativos":
            t_conds.append("t.is_archived=0")
        elif archive_filter == "Arquivados":
            t_conds.append("t.is_archived=1")
        if status_filter != "Todos":
            t_conds.append("t.status=?")
            t_params.append(status_filter)
        if priority_filter != "Todas":
            t_conds.append("t.priority=?")
            t_params.append(priority_filter)
        if ticket_search:
            like = f"%{ticket_search[:150]}%"
            t_conds.append("(t.subject LIKE ? OR t.description LIKE ? OR c.name LIKE ? OR c.company LIKE ? OR m.name LIKE ? OR t.requester_name LIKE ? OR t.requester_email LIKE ?)")
            t_params.extend([like] * 7)
        selected_assignee = assignee_labels[assignee_filter]
        if selected_assignee == -1:
            t_conds.append("t.assigned_to IS NULL")
        elif selected_assignee is not None:
            t_conds.append("t.assigned_to=?")
            t_params.append(selected_assignee)
        t_scope, t_scope_params = sql_client_filter("t.client_id", current_user_allowed_client_ids(conn))
        if t_scope:
            t_conds.append(t_scope)
            t_params.extend(t_scope_params)
        archive_where = (" WHERE " + " AND ".join(t_conds)) if t_conds else ""
        total_ticket_rows = int(conn.execute("SELECT COUNT(*) FROM tickets t LEFT JOIN clients c ON c.id=t.client_id LEFT JOIN machines m ON m.id=t.machine_id" + archive_where, t_params).fetchone()[0])
        page_size = 100
        page_count = max(1, (total_ticket_rows + page_size - 1) // page_size)
        ticket_page = int(st.number_input("Página da fila", min_value=1, max_value=page_count, value=min(int(st.session_state.get("ticket_page", 1)), page_count), step=1, key="ticket_page"))
        ticket_rows = conn.execute(ticket_query + archive_where + " ORDER BY CASE t.status WHEN 'Fechado' THEN 2 WHEN 'Cancelado' THEN 3 WHEN 'Resolvido' THEN 1 ELSE 0 END,t.updated_at DESC,t.id DESC LIMIT ? OFFSET ?", [*t_params, page_size, (ticket_page - 1) * page_size]).fetchall()
        active_ticket_users = conn.execute("SELECT id,full_name,username FROM users WHERE active=1 AND role IN ('admin','operator') ORDER BY full_name COLLATE NOCASE").fetchall()
        tm_scope, tm_params = sql_client_filter("m.client_id", current_user_allowed_client_ids(conn))
        tm_where = f" WHERE {tm_scope}" if tm_scope else ""
        all_ticket_machines = conn.execute(f"SELECT m.id,m.client_id,m.name,m.client_machine_number,c.company,c.name AS client_name FROM machines m JOIN clients c ON c.id=m.client_id{tm_where} ORDER BY c.name COLLATE NOCASE,m.name COLLATE NOCASE,m.id", tm_params).fetchall()
    shown_tickets = ticket_rows
    st.caption(f"{total_ticket_rows} chamado(s) encontrado(s) · página {ticket_page} de {page_count} · exibindo até {page_size} por página.")
    if not shown_tickets:
        st.info("Nenhum chamado corresponde ao filtro.")
    active_edit = st.session_state.get("active_record_edit")
    for ticket in shown_tickets:
        client_title = ticket["client_company"] or ticket["client_name"] or "Sem categorização"
        ticket_edit_target = ("ticket", ticket["id"])
        ticket_is_editing = active_edit == ticket_edit_target
        with st.expander(f"#{ticket['id']} · {ticket['status']} · {ticket['priority']} · {ticket['subject'][:100]} · {client_title}" + (" · Arquivado" if ticket["is_archived"] else ""), expanded=ticket_is_editing or st.session_state.get("pending_ticket_delete_id") == ticket["id"]):
            st.caption(f"Origem: {ticket['source']} · Categorização: {ticket['categorization']} · Solicitante: {ticket['requester_name'] or '—'} <{ticket['requester_email'] or '—'}> · Criado: {ticket['created_at']}")
            if ticket["categorization_note"]:
                st.caption(ticket["categorization_note"])
            st.write(ticket["description"] or "Sem descrição.")
            if ticket["machine_name"]:
                st.caption(f"Máquina: {ticket['machine_name']} (ID{ticket['client_machine_number']:04d})")
            if ticket["assignee_name"]:
                st.caption(f"Responsável atual: {ticket['assignee_name']}")
            can_edit_any_ticket_action = is_admin() or can_manage_tickets() or can_delete("tickets")
            ticket_lock_owned = False
            if can_edit_any_ticket_action:
                if not ticket_is_editing:
                    if st.button("Editar chamado", key=f"open_edit_ticket_{ticket['id']}", disabled=active_edit is not None):
                        if acquire_ui_record_lock("ticket", ticket["id"]):
                            st.session_state["active_record_edit"] = ticket_edit_target
                            st.rerun()
                    if active_edit is not None:
                        st.caption("Finalize ou cancele a edição atual antes de editar outro chamado.")
                else:
                    if st.button("Encerrar edição do chamado", key=f"cancel_edit_ticket_{ticket['id']}"):
                        release_ui_record_lock("ticket", ticket["id"])
                        st.session_state.pop("active_record_edit", None)
                        st.session_state.pop("pending_ticket_delete_id", None)
                        st.rerun()
                    ticket_lock_owned = ui_record_lock_owned("ticket", ticket["id"])
                    if not ticket_lock_owned:
                        st.error("Seu bloqueio global do chamado expirou ou pertence a outra sessão. Nenhuma gravação será aceita; encerre a edição e reabra o chamado.")
            if ticket_is_editing and is_admin():
                with st.expander("Editar chamado completo (administrador)"):
                    ticket_client_options = {"Sem cliente / sem categorização": None}
                    ticket_client_options.update({f"{company_label(client)} (#{client['id']})": int(client["id"]) for client in clients})
                    current_ticket_client = next((label for label, value in ticket_client_options.items() if value == ticket["client_id"]), "Sem cliente / sem categorização")
                    ticket_machine_options = {"Sem máquina": None}
                    for machine_row in all_ticket_machines:
                        owner_label = machine_row["company"] or machine_row["client_name"]
                        ticket_machine_options[f"{machine_row['name']} (ID{machine_row['client_machine_number']:04d}) · {owner_label} (cliente #{machine_row['client_id']})"] = int(machine_row["id"])
                    current_ticket_machine = next((label for label, value in ticket_machine_options.items() if value == ticket["machine_id"]), "Sem máquina")
                    ticket_status_options = ["Novo", "Em triagem", "Em andamento", "Aguardando cliente", "Resolvido", "Fechado", "Cancelado"]
                    ticket_priority_options = ["Baixa", "Normal", "Alta", "Urgente"]
                    ticket_categorization_value = ticket["categorization"] or "Sem categorização"
                    category_options = ["Manual", "Automática por domínio", "Sem categorização", "Ambígua"]
                    if ticket_categorization_value not in category_options:
                        category_options.append(ticket_categorization_value)
                    assign_options = {"Sem responsável": None, **{f"{row['full_name']} (@{row['username']})": int(row["id"]) for row in active_ticket_users}}
                    active_user_ids = {int(row["id"]) for row in active_ticket_users}
                    if ticket["assigned_to"] is not None and ticket["assigned_to"] not in active_user_ids:
                        assign_options[f"Responsável atual indisponível (#{ticket['assigned_to']})"] = int(ticket["assigned_to"])
                    current_assignment_label = next((label for label, value in assign_options.items() if value == ticket["assigned_to"]), "Sem responsável")
                    current_status_value = ticket["status"] if ticket["status"] in ticket_status_options else "Novo"
                    current_priority_value = ticket["priority"] if ticket["priority"] in ticket_priority_options else "Normal"
                    with st.form(f"ticket_admin_edit_{ticket['id']}"):
                        admin_subject = st.text_input("Título", value=ticket["subject"], max_chars=200, key=f"ticket_admin_subject_{ticket['id']}")
                        admin_description = st.text_area("Descrição", value=ticket["description"] or "", max_chars=8000, key=f"ticket_admin_description_{ticket['id']}")
                        admin_client_label = st.selectbox("Cliente", list(ticket_client_options), index=list(ticket_client_options).index(current_ticket_client), key=f"ticket_admin_client_{ticket['id']}")
                        admin_machine_label = st.selectbox("Máquina", list(ticket_machine_options), index=list(ticket_machine_options).index(current_ticket_machine), key=f"ticket_admin_machine_{ticket['id']}")
                        admin_requester_name = st.text_input("Solicitante", value=ticket["requester_name"] or "", max_chars=200, key=f"ticket_admin_requester_{ticket['id']}")
                        admin_requester_email = st.text_input("E-mail do solicitante", value=ticket["requester_email"] or "", max_chars=320, key=f"ticket_admin_requester_email_{ticket['id']}")
                        admin_priority = st.selectbox("Prioridade", ticket_priority_options, index=ticket_priority_options.index(current_priority_value), key=f"ticket_admin_priority_{ticket['id']}")
                        admin_status = st.selectbox("Estado", ticket_status_options, index=ticket_status_options.index(current_status_value), key=f"ticket_admin_status_{ticket['id']}")
                        admin_assignee_label = st.selectbox("Responsável", list(assign_options), index=list(assign_options).index(current_assignment_label), key=f"ticket_admin_assignee_{ticket['id']}")
                        admin_categorization = st.selectbox("Categorização", category_options, index=category_options.index(ticket_categorization_value), key=f"ticket_admin_categorization_{ticket['id']}")
                        admin_categorization_note = st.text_input("Observação da categorização", value=ticket["categorization_note"] or "", max_chars=1000, key=f"ticket_admin_categorization_note_{ticket['id']}")
                        correction_reason = st.text_input("Justificativa (obrigatória ao reabrir/corrigir estado terminal)", max_chars=500, key=f"ticket_admin_status_reason_{ticket['id']}")
                        save_admin_ticket = st.form_submit_button("Salvar edição completa", disabled=not ticket_lock_owned)
                    if save_admin_ticket:
                        if not is_admin():
                            st.error("A permissão administrativa foi revogada. Recarregue a página.")
                            st.stop()
                        if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                            st.error("O bloqueio global do chamado expirou. Nenhuma alteração foi salva; encerre e reabra a edição.")
                            st.stop()
                        clean_subject = admin_subject.strip()
                        clean_requester_email = admin_requester_email.strip()
                        selected_admin_client = ticket_client_options[admin_client_label]
                        selected_admin_machine = ticket_machine_options[admin_machine_label]
                        selected_admin_assignee = assign_options[admin_assignee_label]
                        if not clean_subject:
                            st.error("O título é obrigatório.")
                        elif clean_requester_email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", clean_requester_email):
                            st.error("Informe um e-mail válido para o solicitante.")
                        elif selected_admin_machine is not None and next((int(row["client_id"]) for row in all_ticket_machines if int(row["id"]) == selected_admin_machine), None) != selected_admin_client:
                            st.error("A máquina selecionada deve pertencer ao cliente selecionado.")
                        elif admin_status in {"Resolvido", "Fechado", "Cancelado"} and ticket["status"] in {"Resolvido", "Fechado", "Cancelado"} and admin_status != ticket["status"] and not correction_reason.strip():
                            st.error("Informe a justificativa para corrigir ou reabrir um chamado em estado terminal.")
                        else:
                            stamp = now()
                            with db() as conn:
                                fresh = conn.execute("SELECT subject,description,client_id,machine_id,requester_name,requester_email,priority,status,assigned_to,categorization,categorization_note,resolved_at FROM tickets WHERE id=?", (ticket["id"],)).fetchone()
                                if not fresh:
                                    st.error("O chamado foi removido ou não está mais disponível.")
                                    st.stop()
                                old_values = {"subject": fresh["subject"], "description": fresh["description"], "client_id": fresh["client_id"], "machine_id": fresh["machine_id"], "requester_name": fresh["requester_name"], "requester_email": fresh["requester_email"], "priority": fresh["priority"], "status": fresh["status"], "assigned_to": fresh["assigned_to"], "categorization": fresh["categorization"], "categorization_note": fresh["categorization_note"]}
                                new_values = {"subject": clean_subject, "description": admin_description, "client_id": selected_admin_client, "machine_id": selected_admin_machine, "requester_name": admin_requester_name.strip(), "requester_email": clean_requester_email, "priority": admin_priority, "status": admin_status, "assigned_to": selected_admin_assignee, "categorization": admin_categorization, "categorization_note": admin_categorization_note.strip()}
                                fresh_actor = conn.execute("SELECT role,active FROM users WHERE id=?", (current_user()["id"],)).fetchone()
                                if not fresh_actor or not fresh_actor["active"] or fresh_actor["role"] != "admin":
                                    raise PermissionError("Somente um administrador ativo pode editar integralmente o chamado.")
                                if selected_admin_assignee is not None and not conn.execute("SELECT 1 FROM users WHERE id=? AND active=1 AND role IN ('admin','operator')", (selected_admin_assignee,)).fetchone() and selected_admin_assignee != fresh["assigned_to"]:
                                    raise ValueError("O responsável precisa ser uma conta ativa de administrador ou operador.")
                                if selected_admin_machine is not None and not conn.execute("SELECT 1 FROM machines WHERE id=? AND client_id=?", (selected_admin_machine, selected_admin_client)).fetchone():
                                    raise ValueError("A máquina não pertence ao cliente selecionado.")
                                terminal_statuses = {"Resolvido", "Fechado", "Cancelado"}
                                correcting_terminal = fresh["status"] in terminal_statuses and admin_status != fresh["status"]
                                if correcting_terminal and not correction_reason.strip():
                                    raise ValueError("Informe a justificativa para corrigir ou reabrir um chamado em estado terminal.")
                                resolved_at = stamp if admin_status in terminal_statuses and fresh["status"] not in terminal_statuses else "" if admin_status not in terminal_statuses else fresh["resolved_at"]
                                conn.execute("UPDATE tickets SET subject=?,description=?,client_id=?,machine_id=?,requester_name=?,requester_email=?,priority=?,status=?,assigned_to=?,categorization=?,categorization_note=?,resolved_at=?,updated_at=? WHERE id=?", (new_values["subject"], new_values["description"], new_values["client_id"], new_values["machine_id"], new_values["requester_name"], new_values["requester_email"], new_values["priority"], new_values["status"], new_values["assigned_to"], new_values["categorization"], new_values["categorization_note"], resolved_at, stamp, ticket["id"]))
                                changed_fields = [field for field in old_values if old_values[field] != new_values[field]]
                                for field in changed_fields:
                                    conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Edição administrativa',?,?,?,?,'system')", (ticket["id"], json.dumps({field: old_values[field]}, ensure_ascii=False), json.dumps({field: new_values[field]}, ensure_ascii=False), current_user()["username"], stamp))
                                audit_details = {"changed_fields": changed_fields, "previous": old_values, "new": new_values}
                                if correcting_terminal:
                                    audit_details["status_correction_reason"] = correction_reason.strip()[:500]
                                audit_event("ADMIN_EDIT_TICKET", "ticket", ticket["id"], audit_details, connection=conn)
                            if changed_fields:
                                if new_values["assigned_to"] is not None and old_values["assigned_to"] != new_values["assigned_to"]:
                                    send_ticket_telegram_notification(ticket["id"], "assignment", "Responsável definido ou alterado pelo administrador")
                                if "status" in changed_fields and not correcting_terminal:
                                    final_event = {"Resolvido": "resolved", "Fechado": "closure", "Cancelado": "cancelled"}.get(admin_status, "movement")
                                    send_ticket_telegram_notification(ticket["id"], final_event, f"Estado alterado: {old_values['status']} → {admin_status}")
                                elif any(field in changed_fields for field in ("subject", "description", "client_id", "machine_id", "requester_name", "requester_email")):
                                    send_ticket_telegram_notification(ticket["id"], "movement", "Dados principais do chamado editados pelo administrador")
                            st.success("Edição completa salva. Cada campo alterado foi registrado no histórico e na auditoria.")
                            st.rerun()
            if ticket_is_editing and can_manage_tickets():
                with st.expander("Registrar comentário no chamado"):
                    with st.form(f"ticket_comment_{ticket['id']}"):
                        ticket_comment = st.text_area("Comentário", max_chars=5000, key=f"ticket_comment_text_{ticket['id']}", help="Até 5.000 caracteres. Comentários e respostas por e-mail ficam separados das atividades estruturadas e não são enviados ao cliente automaticamente.")
                        save_ticket_comment = st.form_submit_button("Registrar comentário", disabled=not ticket_lock_owned)
                    if save_ticket_comment:
                        if not can_manage_tickets():
                            st.error("Sua permissão para atualizar chamados foi revogada.")
                            st.stop()
                        if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                            st.error("O bloqueio global do chamado expirou. O comentário não foi salvo; encerre e reabra a edição.")
                            st.stop()
                        clean_comment = ticket_comment.strip()
                        if not clean_comment:
                            st.error("Digite um comentário antes de salvar.")
                        else:
                            stamp = now()
                            with db() as conn:
                                exists = conn.execute("SELECT id FROM tickets WHERE id=?", (ticket["id"],)).fetchone()
                                if not exists:
                                    st.error("O chamado não está mais disponível.")
                                    st.stop()
                                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Comentário','',?,?,?,'comment')", (ticket["id"], clean_comment, current_user()["username"], stamp))
                                conn.execute("UPDATE tickets SET updated_at=? WHERE id=?", (stamp, ticket["id"]))
                                audit_event("ADD_TICKET_COMMENT", "ticket", ticket["id"], {"comment_chars": len(clean_comment)}, connection=conn)
                            send_ticket_telegram_notification(ticket["id"], "movement", "Novo comentário registrado no chamado")
                            st.success("Comentário registrado no histórico. Nenhum aviso foi enviado ao cliente.")
                            st.rerun()
                with st.expander("Registrar atividade do chamado"):
                    st.caption("Atividades estruturadas do chamado ficam separadas dos comentários e das atividades de máquina, prontas para composição futura em relatórios.")
                    with st.form(f"ticket_work_activity_{ticket['id']}", clear_on_submit=True):
                        work_day = st.date_input("Data da atividade do chamado", value=date.today(), key=f"ticket_work_activity_date_{ticket['id']}")
                        work_cols = st.columns(2)
                        work_start = work_cols[0].time_input("Hora de início", value=dt_time(9, 0), key=f"ticket_work_activity_start_{ticket['id']}")
                        work_end = work_cols[1].time_input("Hora de fim", value=dt_time(10, 0), key=f"ticket_work_activity_end_{ticket['id']}")
                        work_description = st.text_area("Descrição da atividade do chamado (até 1.000 caracteres)", max_chars=MAX_ACTIVITY_DESCRIPTION, height=100, key=f"ticket_work_activity_desc_{ticket['id']}")
                        save_work_activity = st.form_submit_button("Registrar atividade do chamado", disabled=not ticket_lock_owned)
                    if save_work_activity:
                        if not can_manage_tickets():
                            st.error("Sua permissão para atualizar chamados foi revogada.")
                            st.stop()
                        if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                            st.error("O bloqueio global do chamado expirou. A atividade não foi salva; encerre e reabra a edição.")
                            st.stop()
                        clean_work_desc = work_description.strip()
                        if not clean_work_desc:
                            st.error("Informe a descrição da atividade do chamado.")
                        elif len(clean_work_desc) > MAX_ACTIVITY_DESCRIPTION:
                            st.error(f"A descrição deve ter até {MAX_ACTIVITY_DESCRIPTION} caracteres.")
                        elif work_end <= work_start:
                            st.error("A hora de fim deve ser posterior à hora de início.")
                        else:
                            stamp = now()
                            start_text, end_text = work_start.strftime("%H:%M"), work_end.strftime("%H:%M")
                            with db() as conn:
                                exists = conn.execute("SELECT id FROM tickets WHERE id=?", (ticket["id"],)).fetchone()
                                if not exists:
                                    st.error("O chamado não está mais disponível.")
                                    st.stop()
                                cur = conn.execute("INSERT INTO ticket_activities(ticket_id,activity_date,start_time,end_time,description,created_by,created_at) VALUES(?,?,?,?,?,?,?)", (ticket["id"], work_day.isoformat(), start_text, end_text, clean_work_desc, current_user()["username"], stamp))
                                summary = f"{work_day.isoformat()} {start_text}-{end_text}: {clean_work_desc}"
                                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Atividade do chamado','',?,?,?,'activity')", (ticket["id"], summary, current_user()["username"], stamp))
                                conn.execute("UPDATE tickets SET updated_at=? WHERE id=?", (stamp, ticket["id"]))
                                audit_event("ADD_TICKET_ACTIVITY", "ticket", ticket["id"], {"ticket_activity_id": cur.lastrowid, "activity_date": work_day.isoformat(), "start_time": start_text, "end_time": end_text, "description_chars": len(clean_work_desc)}, connection=conn)
                            send_ticket_telegram_notification(ticket["id"], "movement", "Nova atividade registrada no chamado")
                            st.success("Atividade estruturada registrada no chamado.")
                            st.rerun()
            if ticket_is_editing and can_manage_tickets() and not ticket["is_archived"]:
                with st.form(f"ticket_state_{ticket['id']}"):
                    state_cols = st.columns(3)
                    status_options = ["Novo", "Em triagem", "Em andamento", "Aguardando cliente", "Resolvido", "Fechado", "Cancelado"]
                    current_status = ticket["status"] if ticket["status"] in status_options else "Novo"
                    terminal_statuses = {"Resolvido", "Fechado", "Cancelado"}
                    status_correction = current_status in terminal_statuses and is_admin()
                    visible_status_options = status_options if current_status not in terminal_statuses or status_correction else [current_status]
                    changed_status = state_cols[0].selectbox("Status", visible_status_options, index=visible_status_options.index(current_status), key=f"ticket_status_{ticket['id']}", disabled=current_status in terminal_statuses and not status_correction)
                    priority_options = ["Baixa", "Normal", "Alta", "Urgente"]
                    current_priority = ticket["priority"] if ticket["priority"] in priority_options else "Normal"
                    changed_priority = state_cols[1].selectbox("Prioridade", priority_options, index=priority_options.index(current_priority), key=f"ticket_priority_{ticket['id']}")
                    assign_options = {"Sem responsável": None, **{f"{row['full_name']} (@{row['username']})": int(row["id"]) for row in active_ticket_users}}
                    assigned_label = next((label for label, value in assign_options.items() if value == ticket["assigned_to"]), "Sem responsável")
                    changed_assignee_label = state_cols[2].selectbox("Responsável", list(assign_options), index=list(assign_options).index(assigned_label), key=f"ticket_assignee_{ticket['id']}")
                    correction_reason = ""
                    if current_status in terminal_statuses and is_admin():
                        correction_reason = st.text_area("Justificativa da correção de status", max_chars=500, key=f"ticket_status_correction_reason_{ticket['id']}", help="Obrigatória quando o administrador altera um chamado resolvido, fechado ou cancelado.")
                    update_state = st.form_submit_button("Salvar status, prioridade e responsável", key=f"update_ticket_state_{ticket['id']}", disabled=not ticket_lock_owned)
                if update_state:
                    if not can_manage_tickets():
                        st.error("A permissão de edição foi revogada.")
                        st.stop()
                    if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                        st.error("O bloqueio global do chamado expirou. Nenhuma alteração foi salva; encerre e reabra a edição.")
                        st.stop()
                    notification_events = []
                    with db() as conn:
                        fresh = conn.execute("SELECT status,priority,assigned_to,resolved_at FROM tickets WHERE id=?", (ticket["id"],)).fetchone()
                        if not fresh:
                            st.error("O chamado foi removido.")
                            st.stop()
                        fresh_actor = conn.execute("SELECT role,active FROM users WHERE id=?", (current_user()["id"],)).fetchone()
                        terminal_statuses = {"Resolvido", "Fechado", "Cancelado"}
                        correcting_terminal = fresh["status"] in terminal_statuses and changed_status != fresh["status"]
                        if correcting_terminal and (not fresh_actor or not fresh_actor["active"] or fresh_actor["role"] != "admin"):
                            st.error("Somente um administrador ativo pode corrigir o status de um chamado resolvido, fechado ou cancelado.")
                            st.stop()
                        if correcting_terminal and not correction_reason.strip():
                            st.error("Informe a justificativa para corrigir o status terminal do chamado.")
                            st.stop()
                        new_assignee = assign_options[changed_assignee_label]
                        stamp = now()
                        previous_values = {"status": fresh["status"], "priority": fresh["priority"], "assigned_to": fresh["assigned_to"]}
                        new_values = {"status": changed_status, "priority": changed_priority, "assigned_to": new_assignee}
                        for field, new_value in (("status", changed_status), ("priority", changed_priority), ("assigned_to", new_assignee)):
                            old_value = fresh[field]
                            if old_value != new_value:
                                history_event = "Correção administrativa de status" if field == "status" and correcting_terminal else field
                                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,?,?,?,?,?,'system')", (ticket["id"], history_event, str(old_value or ""), str(new_value or ""), current_user()["username"], stamp))
                        if changed_status != fresh["status"] and not correcting_terminal:
                            final_events = {"Resolvido": "resolved", "Fechado": "closure", "Cancelado": "cancelled"}
                            event = final_events.get(changed_status)
                            if event:
                                notification_events.append((event, f"Status: {fresh['status']} → {changed_status}"))
                        if new_assignee is not None and new_assignee != fresh["assigned_to"]:
                            notification_events.append(("assignment", "Responsável designado ou alterado"))
                        resolved_at = stamp if changed_status in terminal_statuses and fresh["status"] not in terminal_statuses else "" if changed_status not in terminal_statuses else fresh["resolved_at"]
                        conn.execute("UPDATE tickets SET status=?,priority=?,assigned_to=?,resolved_at=?,updated_at=? WHERE id=?", (changed_status, changed_priority, new_assignee, resolved_at, stamp, ticket["id"]))
                        audit_details = {"previous": previous_values, "new": new_values}
                        if correcting_terminal:
                            audit_details["reason"] = correction_reason.strip()[:500]
                        audit_event("CORRECT_TICKET_STATUS" if correcting_terminal else "UPDATE_TICKET", "ticket", ticket["id"], audit_details, connection=conn)
                    for event_type, event_details in notification_events:
                        send_ticket_telegram_notification(ticket["id"], event_type, event_details)
                    st.rerun()
                if ticket["status"] not in ("Fechado", "Cancelado") and not ticket["activity_id"] and not ticket["is_archived"]:
                    with st.expander("Triagem: associar cliente e máquina"):
                        category_options = {"Sem cliente / sem categorização": None}
                        for client in clients:
                            category_options[f"{company_label(client)} (#{client['id']})"] = int(client["id"])
                        category_label = next((label for label, value in category_options.items() if value == ticket["client_id"]), "Sem cliente / sem categorização")
                        new_category_label = st.selectbox("Cliente do chamado", list(category_options), index=list(category_options).index(category_label), key=f"ticket_client_{ticket['id']}")
                        selected_category_client = category_options[new_category_label]
                        with db() as conn:
                            category_machines = conn.execute("SELECT id,name,client_machine_number FROM machines WHERE client_id=? ORDER BY name COLLATE NOCASE,id", (selected_category_client,)).fetchall() if selected_category_client else []
                        machine_category_options = {"Sem máquina": None, **{f"{row['name']} (ID{row['client_machine_number']:04d})": int(row["id"]) for row in category_machines}}
                        current_machine_label = next((label for label, value in machine_category_options.items() if value == ticket["machine_id"]), "Sem máquina")
                        new_machine_label = st.selectbox("Máquina do chamado", list(machine_category_options), index=list(machine_category_options).index(current_machine_label), key=f"ticket_machine_{ticket['id']}")
                        if st.button("Salvar categorização", key=f"ticket_save_category_{ticket['id']}", disabled=not ticket_lock_owned):
                            if not can_manage_tickets():
                                st.error("A permissão de edição foi revogada.")
                                st.stop()
                            if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                                st.error("O bloqueio global do chamado expirou. A categorização não foi salva; encerre e reabra a edição.")
                                st.stop()
                            chosen_machine = machine_category_options[new_machine_label]
                            if chosen_machine and not selected_category_client:
                                st.error("Selecione um cliente antes de associar uma máquina.")
                            else:
                                new_category = "Manual" if selected_category_client else "Sem categorização"
                                category_changed = False
                                with db() as conn:
                                    fresh = conn.execute("SELECT client_id,machine_id FROM tickets WHERE id=?", (ticket["id"],)).fetchone()
                                    stamp = now()
                                    if fresh["client_id"] != selected_category_client or fresh["machine_id"] != chosen_machine:
                                        category_changed = True
                                        conn.execute("UPDATE tickets SET client_id=?,machine_id=?,categorization=?,categorization_note='',status=CASE WHEN status='Novo' THEN 'Em triagem' ELSE status END,updated_at=? WHERE id=?", (selected_category_client, chosen_machine, new_category, stamp, ticket["id"]))
                                        conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Categorização',?,?,?,?,'system')", (ticket["id"], f"cliente={fresh['client_id']}; máquina={fresh['machine_id']}", f"cliente={selected_category_client}; máquina={chosen_machine}", current_user()["username"], stamp))
                                        audit_event("TRIAGE_TICKET", "ticket", ticket["id"], {"client_id": selected_category_client, "machine_id": chosen_machine}, connection=conn)
                                # A triagem/categorização, isoladamente, não gera notificação.
                                st.rerun()
                if ticket["machine_id"] and not ticket["activity_id"] and ticket["status"] not in ("Fechado", "Cancelado") and not ticket["is_archived"] and can_log_ticket_activity():
                    with st.expander("Registrar atividade de máquina após execução"):
                        st.warning("Use somente depois que o trabalho estiver executado. A gravação exige confirmação explícita e fica na trilha do chamado e na auditoria.")
                        try:
                            client_preferences = json.loads(ticket["ticket_notify_channels"] or "[]")
                        except (TypeError, json.JSONDecodeError):
                            client_preferences = []
                        client_preferences = [channel for channel in client_preferences if channel in ("E-mail", "Telegram")] if isinstance(client_preferences, list) else []
                        client_email_options = {"Não enviar e-mail": ""}
                        if ticket["client_id"]:
                            with db() as conn:
                                client_email_rows = conn.execute("SELECT email FROM clients WHERE id=? AND TRIM(COALESCE(email,''))<>'' UNION ALL SELECT email FROM client_emails WHERE client_id=? ORDER BY email", (ticket["client_id"], ticket["client_id"])).fetchall()
                            for index, email_row in enumerate(client_email_rows, start=1):
                                address = email_row["email"].strip()
                                if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address):
                                    client_email_options[f"{address} · contato {index}"] = address
                        with st.form(f"ticket_activity_{ticket['id']}"):
                            activity_day = st.date_input("Data da atividade", value=date.today(), key=f"ticket_activity_date_{ticket['id']}")
                            time_cols = st.columns(2)
                            activity_start = time_cols[0].time_input("Hora de início", value=dt_time(9, 0), key=f"ticket_activity_start_{ticket['id']}")
                            activity_end = time_cols[1].time_input("Hora de fim", value=dt_time(10, 0), key=f"ticket_activity_end_{ticket['id']}")
                            activity_description = st.text_area("Descrição executada", max_chars=MAX_ACTIVITY_DESCRIPTION, key=f"ticket_activity_desc_{ticket['id']}")
                            confirm_executed = st.checkbox("Confirmo que a atividade foi realmente executada", key=f"ticket_activity_confirm_{ticket['id']}")
                            notify_client_selected = st.checkbox("Notificar também o cliente (opcional)", value=False, key=f"ticket_activity_notify_client_{ticket['id']}")
                            client_channels_selected = st.multiselect("Canais para este aviso ao cliente", ["E-mail", "Telegram"], default=client_preferences, key=f"ticket_activity_client_channels_{ticket['id']}")
                            client_email_label = st.selectbox("E-mail cadastrado do cliente", list(client_email_options), key=f"ticket_activity_client_email_{ticket['id']}")
                            if ticket["ticket_telegram_chat_id"]:
                                st.caption("Chat Telegram do cliente configurado.")
                            elif "Telegram" in client_channels_selected:
                                st.warning("O cliente não tem ID de chat Telegram cadastrado.")
                            save_activity = st.form_submit_button("Registrar atividade e resolver chamado", disabled=not ticket_lock_owned)
                        if save_activity:
                            if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                                st.error("O bloqueio global do chamado expirou. A atividade de máquina não foi salva; encerre e reabra a edição.")
                                st.stop()
                            if not can_log_ticket_activity() or not confirm_executed:
                                st.error("A autorização precisa estar ativa e a execução deve ser confirmada.")
                            elif not activity_description.strip() or activity_end <= activity_start:
                                st.error("Informe a descrição e um horário final posterior ao início.")
                            elif notify_client_selected and (not client_channels_selected or ("E-mail" in client_channels_selected and not client_email_options[client_email_label]) or ("Telegram" in client_channels_selected and not ticket["ticket_telegram_chat_id"])):
                                st.error("Para notificar o cliente, selecione pelo menos um canal e informe e-mail cadastrado ou ID Telegram válido para o canal escolhido.")
                            else:
                                stamp = now()
                                with db() as conn:
                                    fresh = conn.execute("SELECT machine_id,activity_id,status FROM tickets WHERE id=?", (ticket["id"],)).fetchone()
                                    if not fresh or not fresh["machine_id"] or fresh["activity_id"]:
                                        st.error("O chamado não tem máquina associada ou já possui atividade registrada.")
                                        st.stop()
                                    activity_cur = conn.execute("INSERT INTO machine_activities(machine_id,activity_date,start_time,end_time,description,created_at) VALUES(?,?,?,?,?,?)", (fresh["machine_id"], activity_day.isoformat(), activity_start.strftime("%H:%M"), activity_end.strftime("%H:%M"), activity_description.strip(), stamp))
                                    conn.execute("UPDATE tickets SET activity_id=?,status='Resolvido',resolved_at=?,updated_at=? WHERE id=?", (activity_cur.lastrowid, stamp, stamp, ticket["id"]))
                                    conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Atividade registrada','',?,?,?,'activity')", (ticket["id"], f"machine_activity_id={activity_cur.lastrowid}; atividade executada e confirmada", current_user()["username"], stamp))
                                    audit_event("CREATE_TICKET_MACHINE_ACTIVITY", "ticket", ticket["id"], {"machine_id": fresh["machine_id"], "activity_id": activity_cur.lastrowid, "description_chars": len(activity_description.strip())}, connection=conn)
                                if fresh["status"] != "Resolvido":
                                    send_ticket_telegram_notification(ticket["id"], "resolved", "Atividade de máquina registrada; chamado resolvido")
                                if notify_client_selected:
                                    selected_email = client_email_options[client_email_label] if "E-mail" in client_channels_selected else ""
                                    selected_chat = ticket["ticket_telegram_chat_id"] if "Telegram" in client_channels_selected else ""
                                    customer_notice = notify_client_ticket_activity(ticket["id"], email_address=selected_email, telegram_chat_id=selected_chat, details=activity_description.strip())
                                    if customer_notice["failed"]:
                                        st.session_state["ticket_client_notice_failed"] = True
                                st.rerun()
            with db() as conn:
                history = conn.execute("SELECT event_type,old_value,new_value,actor,created_at,COALESCE(entry_kind,'system') AS entry_kind FROM ticket_history WHERE ticket_id=? ORDER BY created_at DESC,id DESC LIMIT 100", (ticket["id"],)).fetchall()
                ticket_activities = conn.execute("SELECT activity_date,start_time,end_time,description,created_by,created_at FROM ticket_activities WHERE ticket_id=? ORDER BY activity_date DESC,start_time DESC,id DESC LIMIT 100", (ticket["id"],)).fetchall()
            ticket_comments = [row for row in history if row["entry_kind"] == "comment"]
            with st.expander(f"Comentários ({len(ticket_comments)})"):
                if ticket_comments:
                    st.dataframe([{"Data": row["created_at"], "Tipo": row["event_type"], "Comentário": row["new_value"], "Autor": row["actor"]} for row in ticket_comments], width="stretch", hide_index=True)
                else:
                    st.caption("Sem comentários registrados.")
            with st.expander(f"Atividades do chamado ({len(ticket_activities)})"):
                if ticket_activities:
                    st.dataframe([{"Data": display_date(row["activity_date"]), "Início": row["start_time"], "Fim": row["end_time"], "Descrição": row["description"], "Responsável": row["created_by"]} for row in ticket_activities], width="stretch", hide_index=True)
                else:
                    st.caption("Sem atividades estruturadas registradas neste chamado.")
            with st.expander(f"Histórico completo ({len(history)})"):
                if history:
                    st.dataframe([{"Data": row["created_at"], "Categoria": row["entry_kind"], "Evento": row["event_type"], "Anterior": row["old_value"], "Novo": row["new_value"], "Responsável": row["actor"]} for row in history], width="stretch", hide_index=True)
                else:
                    st.caption("Sem eventos de histórico.")
            if ticket_is_editing and can_delete("tickets"):
                if ticket["is_archived"]:
                    if st.button("Restaurar chamado", key=f"restore_ticket_{ticket['id']}", disabled=not ticket_lock_owned):
                        if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                            st.error("O bloqueio global do chamado expirou. A restauração não foi executada; encerre e reabra a edição.")
                            st.stop()
                        stamp = now()
                        with db() as conn:
                            fresh = conn.execute("SELECT is_archived FROM tickets WHERE id=?", (ticket["id"],)).fetchone()
                            if fresh and fresh["is_archived"]:
                                conn.execute("UPDATE tickets SET is_archived=0,archived_at='',archived_by='',updated_at=? WHERE id=?", (stamp, ticket["id"]))
                                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Restauração','Arquivado','Ativo',?,?,'system')", (ticket["id"], current_user()["username"], stamp))
                                audit_event("RESTORE_TICKET", "ticket", ticket["id"], {"status": ticket["status"]}, connection=conn)
                        st.rerun()
                else:
                    if st.button("Arquivar chamado", key=f"archive_ticket_{ticket['id']}", disabled=not ticket_lock_owned):
                        if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                            st.error("O bloqueio global do chamado expirou. O arquivamento não foi executado; encerre e reabra a edição.")
                            st.stop()
                        stamp = now()
                        with db() as conn:
                            fresh = conn.execute("SELECT is_archived FROM tickets WHERE id=?", (ticket["id"],)).fetchone()
                            if fresh and not fresh["is_archived"]:
                                conn.execute("UPDATE tickets SET is_archived=1,archived_at=?,archived_by=?,updated_at=? WHERE id=?", (stamp, current_user()["username"], stamp, ticket["id"]))
                                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(?,'Arquivamento','Ativo','Arquivado',?,?,'system')", (ticket["id"], current_user()["username"], stamp))
                                audit_event("ARCHIVE_TICKET", "ticket", ticket["id"], {"status": ticket["status"]}, connection=conn)
                        st.rerun()
                if st.session_state.get("pending_ticket_delete_id") == ticket["id"]:
                    st.warning("A exclusão é permanente. O histórico do chamado será removido; o evento de exclusão ficará na auditoria.")
                    with st.form(f"confirm_delete_ticket_{ticket['id']}"):
                        confirm_ticket_delete = st.checkbox("Confirmo a exclusão permanente deste chamado", key=f"confirm_ticket_delete_{ticket['id']}")
                        delete_col, cancel_col = st.columns(2)
                        delete_ticket_submit = delete_col.form_submit_button("Excluir chamado permanentemente", type="primary", disabled=not ticket_lock_owned)
                        cancel_ticket_delete = cancel_col.form_submit_button("Cancelar")
                    if cancel_ticket_delete:
                        st.session_state.pop("pending_ticket_delete_id", None)
                        st.rerun()
                    if delete_ticket_submit:
                        if not confirm_ticket_delete:
                            st.error("Marque a confirmação antes de excluir.")
                        elif not can_delete("tickets"):
                            st.error("A permissão especial foi revogada.")
                            st.stop()
                        elif not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                            st.error("O bloqueio global do chamado expirou. A exclusão foi cancelada; encerre e reabra a edição.")
                            st.stop()
                        else:
                            with db() as conn:
                                fresh = conn.execute("SELECT id,status,is_archived FROM tickets WHERE id=?", (ticket["id"],)).fetchone()
                                if fresh:
                                    audit_event("DELETE_TICKET", "ticket", ticket["id"], {"status": fresh["status"], "was_archived": bool(fresh["is_archived"])}, connection=conn)
                                    conn.execute("DELETE FROM tickets WHERE id=?", (ticket["id"],))
                            release_ui_record_lock("ticket", ticket["id"])
                            st.session_state.pop("active_record_edit", None)
                            st.session_state.pop("pending_ticket_delete_id", None)
                            st.success(f"Chamado #{ticket['id']} excluído e registrado na auditoria.")
                            st.rerun()
                elif st.button("Excluir chamado…", key=f"request_delete_ticket_{ticket['id']}", disabled=not ticket_lock_owned):
                    st.session_state["pending_ticket_delete_id"] = ticket["id"]
                    st.rerun()

elif page == "Usuários":
    if not is_admin():
        st.error("Acesso restrito a administradores.")
        st.stop()
    st.subheader("Contas e perfis de acesso")
    st.caption("Senhas de login são armazenadas como hashes PBKDF2. Senhas de acesso a serviços permanecem criptografadas e só podem ser reveladas por administradores ou usuários autorizados. Operadores só excluem quando autorizados.")
    with st.container(border=True):
        st.markdown("**Tempo de abandono de edição (bloqueio de registros)**")
        st.caption(
            "Define por quantos minutos (1 a 15) um item aberto para edição ou cadastro (clientes, máquinas, acessos, chamados ou financeiro) "
            "permanece bloqueado sem atividade antes de ser liberado automaticamente."
        )
        current_lock_timeout = get_edit_lock_timeout_minutes()
        with st.form("edit_lock_timeout_config_form"):
            lt_c1, lt_c2 = st.columns([3, 1.2])
            new_lock_timeout = lt_c1.number_input(
                "Tempo de abandono de operação (minutos)",
                min_value=MIN_EDIT_LOCK_TIMEOUT_MINUTES,
                max_value=MAX_EDIT_LOCK_TIMEOUT_MINUTES,
                value=current_lock_timeout,
                step=1,
                key="admin_edit_lock_timeout_minutes",
            )
            lt_c2.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
            save_lock_timeout = lt_c2.form_submit_button("Salvar tempo", type="primary", width="stretch")
            if save_lock_timeout:
                try:
                    saved_timeout = set_edit_lock_timeout_minutes(int(new_lock_timeout))
                except (ValueError, PermissionError) as exc:
                    st.error(str(exc))
                else:
                    st.success(f"Tempo de abandono de edição atualizado para {saved_timeout} minuto(s).")
                    st.rerun()
    role_labels = {"Usuário": "operator", "Visualizador": "viewer", "Administrador": "admin"}
    all_clients_for_scope = get_clients(respect_scope=False)
    scope_client_map = {f"{company_label(c)} (#{c['id']})": int(c["id"]) for c in all_clients_for_scope}
    scope_label_by_id = {cid: lbl for lbl, cid in scope_client_map.items()}
    with st.expander("Criar usuário", expanded=True):
        role_new_label = st.selectbox("Perfil da nova conta", list(role_labels), key="new_user_role")
        role_new_value = role_labels[role_new_label]
        with st.form("create_user_form"):
            c1, c2 = st.columns(2)
            username_new = c1.text_input("Nome de usuário")
            fullname_new = c2.text_input("Nome completo")
            email_new = st.text_input("E-mail do usuário para alertas (opcional)")
            telegram_chat_id_new = st.text_input("ID numérico do grupo Telegram do usuário (opcional)", help="Usado para avisar o responsável quando um chamado for atribuído a esta conta. O bot precisa estar no grupo e ter permissão para enviar mensagens.")
            password_new = st.text_input("Senha inicial (mínimo 12 caracteres)", type="password")
            module_level_labels = {"Sem acesso": "none", "Visualizar": "view", "Criar/editar": "edit"}
            st.markdown("**Permissões por módulo**")
            module_levels_new = {}
            if role_new_value == "viewer":
                st.caption("Para o perfil Visualizador, selecione somente quais módulos poderão ser consultados. Não há permissões de cadastro ou edição.")
                module_cols = st.columns(3)
                viewer_modules_new = {}
                for index, (module_key, module_name) in enumerate(APP_MODULES.items()):
                    viewer_modules_new[module_key] = module_cols[index % 3].checkbox(module_name, value=False, key=f"new_view_module_{module_key}")
                    module_levels_new[module_key] = "Visualizar" if viewer_modules_new[module_key] else "Sem acesso"
            elif role_new_value == "admin":
                st.caption("Administradores têm acesso completo a todos os módulos.")
                module_levels_new = {module: "Criar/editar" for module in APP_MODULES}
            else:
                module_cols = st.columns(3)
                for index, (module_key, module_name) in enumerate(APP_MODULES.items()):
                    module_levels_new[module_key] = module_cols[index % 3].selectbox(
                        module_name, list(module_level_labels), index=0, key=f"new_module_{module_key}",
                    )
            if role_new_value == "operator":
                st.markdown("**Permissões especiais**")
                c3, c4 = st.columns(2)
                allow_delete_clients_new = c3.checkbox("Autorizar exclusão de clientes", value=False)
                allow_delete_machines_new = c4.checkbox("Autorizar exclusão de máquinas", value=False)
                c5, c6 = st.columns(2)
                allow_passwords_new = c5.checkbox("Autorizar revelação de senhas de acesso", value=False)
                allow_delete_tickets_new = c6.checkbox("Autorizar arquivar/restaurar e excluir chamados", value=False)
                allow_ticket_activity_new = st.checkbox("Autorizar registro de atividade de máquina a partir de chamado", value=False, key="user_ticket_activity_new")
            else:
                allow_delete_clients_new = allow_delete_machines_new = allow_passwords_new = allow_delete_tickets_new = allow_ticket_activity_new = False
            allow_payment_alerts_new = st.checkbox("Ser avisado sobre Pagamentos dos Clientes", value=False, key="user_payment_alerts_new")
            if role_new_value != "admin":
                st.markdown("**Escopo de clientes autorizados**")
                restrict_clients_new = st.checkbox("Restringir acesso somente aos clientes selecionados abaixo", value=False, key="new_user_restrict_clients")
                selected_scope_labels_new = st.multiselect("Clientes autorizados para esta conta", list(scope_client_map.keys()), key="new_user_client_scopes")
            else:
                restrict_clients_new = False
                selected_scope_labels_new = []
            idle_timeout_new = st.selectbox("Tempo máximo ocioso antes de sair (minutos)", SESSION_TIMEOUT_OPTIONS, index=2)
            create_user = st.form_submit_button("Criar conta", type="primary")
            if create_user:
                if not username_new.strip() or not fullname_new.strip():
                    st.error("Informe usuário e nome completo.")
                elif len(password_new) < 12:
                    st.error("A senha deve conter pelo menos 12 caracteres.")
                elif email_new.strip() and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email_new.strip()):
                    st.error("Informe um endereço de e-mail válido ou deixe o campo vazio.")
                elif telegram_chat_id_new.strip() and not re.fullmatch(r"-?[0-9]{1,32}", telegram_chat_id_new.strip()):
                    st.error("Informe um ID numérico válido do chat Telegram ou deixe o campo vazio.")
                else:
                    role_value = role_new_value
                    delete_clients_value = int(role_value == "admin" or (role_value == "operator" and allow_delete_clients_new))
                    delete_machines_value = int(role_value == "admin" or (role_value == "operator" and allow_delete_machines_new))
                    passwords_value = int(role_value == "admin" or (role_value == "operator" and allow_passwords_new))
                    module_permissions_value = {module: (module_level_labels[label] if label in module_level_labels else label) for module, label in module_levels_new.items()}
                    if role_value == "admin":
                        module_permissions_value = {module: "edit" for module in APP_MODULES}
                    elif role_value == "viewer":
                        module_permissions_value = {module: "view" if value != "none" else "none" for module, value in module_permissions_value.items()}
                    reports_value = int(role_value == "admin" or module_permissions_value["reports"] != "none")
                    tickets_value = int(role_value == "admin" or module_permissions_value["tickets"] != "none")
                    ticket_activity_value = int(role_value == "admin" or (role_value == "operator" and module_permissions_value["tickets"] == "edit" and allow_ticket_activity_new))
                    delete_tickets_value = int(role_value == "admin" or (role_value == "operator" and allow_delete_tickets_new))
                    alerts_value = int(allow_payment_alerts_new)
                    finance_level_value = "full" if role_value == "admin" or module_permissions_value["finance"] == "edit" else "view" if module_permissions_value["finance"] == "view" else "none"
                    finance_value = int(finance_level_value != "none")
                    module_permissions_json = json.dumps(module_permissions_value, separators=(",", ":"))
                    try:
                        with db() as conn:
                            cursor = conn.execute("INSERT INTO users(username,full_name,role,password_hash,active,can_delete_clients,can_delete_machines,can_access_reports,can_view_access_passwords,email,telegram_chat_id,can_receive_payment_alerts,can_access_finance,finance_access_level,idle_timeout_minutes,can_access_tickets,can_log_ticket_activity,can_delete_tickets,module_permissions,created_at,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (username_new.strip(), fullname_new.strip(), role_value, hash_password(password_new), 1, delete_clients_value, delete_machines_value, reports_value, passwords_value, email_new.strip(), telegram_chat_id_new.strip(), alerts_value, finance_value, finance_level_value, idle_timeout_new, tickets_value, ticket_activity_value, delete_tickets_value, module_permissions_json, now(), current_user()["username"]))
                            eff_restrict_new, eff_scope_ids_new = set_user_client_scope(
                                conn, cursor.lastrowid, bool(restrict_clients_new),
                                [scope_client_map[lbl] for lbl in selected_scope_labels_new if lbl in scope_client_map],
                                now(),
                            )
                        audit_event("CREATE_USER", "user", cursor.lastrowid, {"username": username_new.strip(), "role": role_value, "idle_timeout_minutes": idle_timeout_new, "module_permissions": module_permissions_value, "restrict_clients": eff_restrict_new, "scoped_clients_count": len(eff_scope_ids_new), "telegram_chat_id_configured": bool(telegram_chat_id_new.strip()), "can_delete_clients": bool(delete_clients_value), "can_delete_machines": bool(delete_machines_value), "can_view_access_passwords": bool(passwords_value), "can_delete_tickets": bool(delete_tickets_value), "can_log_ticket_activity": bool(ticket_activity_value), "can_receive_payment_alerts": bool(alerts_value), "finance_access_level": finance_level_value})
                        st.success("Conta criada.")
                        st.rerun()
                    except sqlite3.IntegrityError:
                        st.error("Esse nome de usuário já existe.")
    with db() as conn:
        accounts = conn.execute("SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
    for account in accounts:
        account = dict(account)
        account_module_permissions = parse_module_permissions(account)
        with db() as conn:
            curr_restrict_clients, curr_scoped_ids = get_user_client_scope(conn, account["id"])
        with st.expander(f"{account['full_name']} (@{account['username']}) · {account['role']}" + (" · desativada" if not account["active"] else "") + (f" · {len(curr_scoped_ids)} cliente(s)" if curr_restrict_clients else "")):
            role_codes = list(role_labels.values())
            role_current = account["role"]
            role_edit_label = st.selectbox("Perfil", list(role_labels), index=role_codes.index(role_current) if role_current in role_codes else 0, key=f"edit_user_role_{account['id']}")
            role_edit_value = role_labels[role_edit_label]
            with st.form(f"edit_user_{account['id']}"):
                fullname_edit = st.text_input("Nome completo", account["full_name"])
                email_edit = st.text_input("E-mail do usuário para alertas (opcional)", account.get("email", "") or "")
                telegram_chat_id_edit = st.text_input("ID numérico do grupo Telegram do usuário (opcional)", value=account.get("telegram_chat_id", "") or "", help="Usado para avisar o responsável quando um chamado for atribuído a esta conta.")
                active_edit = st.checkbox("Conta ativa", value=bool(account["active"]))
                st.markdown("**Permissões por módulo**")
                module_levels_edit = {}
                module_level_options = {"Sem acesso": "none", "Visualizar": "view", "Criar/editar": "edit"}
                if role_edit_value == "viewer":
                    st.caption("Para o perfil Visualizador, selecione somente quais módulos poderão ser consultados. Não há permissões de cadastro ou edição.")
                    module_cols = st.columns(3)
                    viewer_modules_edit = {}
                    for index, (module_key, module_name) in enumerate(APP_MODULES.items()):
                        viewer_modules_edit[module_key] = module_cols[index % 3].checkbox(
                            f"Visualizar: {module_name}", value=account_module_permissions[module_key] == "view",
                            key=f"edit_view_module_{account['id']}_{module_key}",
                        )
                        module_levels_edit[module_key] = "Visualizar" if viewer_modules_edit[module_key] else "Sem acesso"
                elif role_edit_value == "admin":
                    st.caption("Administradores têm acesso completo a todos os módulos.")
                    module_levels_edit = {module: "Criar/editar" for module in APP_MODULES}
                else:
                    module_cols = st.columns(3)
                    for index, (module_key, module_name) in enumerate(APP_MODULES.items()):
                        saved_level = account_module_permissions[module_key]
                        saved_label = next((label for label, value in module_level_options.items() if value == saved_level), "Sem acesso")
                        module_levels_edit[module_key] = module_cols[index % 3].selectbox(
                            module_name, list(module_level_options), index=list(module_level_options).index(saved_label),
                            key=f"edit_module_{account['id']}_{module_key}",
                        )
                if role_edit_value == "operator":
                    st.markdown("**Permissões especiais**")
                    c1, c2 = st.columns(2)
                    del_clients_edit = c1.checkbox("Pode excluir clientes", value=bool(account["can_delete_clients"]))
                    del_machines_edit = c2.checkbox("Pode excluir máquinas", value=bool(account["can_delete_machines"]))
                    passwords_edit = st.checkbox("Pode revelar senhas de acesso", value=bool(account["role"] == "admin" or account["can_view_access_passwords"]))
                    allow_delete_tickets_edit = st.checkbox("Pode arquivar/restaurar e excluir chamados", value=bool(account["role"] == "admin" or account.get("can_delete_tickets")), key=f"user_delete_tickets_{account['id']}")
                    ticket_activity_edit = st.checkbox("Pode registrar atividade de máquina a partir de chamado", value=bool(account["role"] == "admin" or account.get("can_log_ticket_activity")), key=f"user_ticket_activity_edit_{account['id']}")
                else:
                    del_clients_edit = del_machines_edit = passwords_edit = allow_delete_tickets_edit = ticket_activity_edit = False
                alerts_edit = st.checkbox("Ser avisado sobre Pagamentos dos Clientes", value=bool(account.get("can_receive_payment_alerts")), key=f"user_payment_alerts_edit_{account['id']}")
                if role_edit_value != "admin":
                    st.markdown("**Escopo de clientes autorizados**")
                    restrict_clients_edit = st.checkbox("Restringir acesso somente aos clientes selecionados abaixo", value=curr_restrict_clients, key=f"edit_user_restrict_clients_{account['id']}")
                    default_scope_labels = [scope_label_by_id[cid] for cid in curr_scoped_ids if cid in scope_label_by_id]
                    selected_scope_labels_edit = st.multiselect("Clientes autorizados para esta conta", list(scope_client_map.keys()), default=default_scope_labels, key=f"edit_user_client_scopes_{account['id']}")
                else:
                    restrict_clients_edit = False
                    selected_scope_labels_edit = []
                idle_options = list(SESSION_TIMEOUT_OPTIONS)
                idle_current = int(account.get("idle_timeout_minutes") or 15)
                idle_edit = st.selectbox("Tempo máximo ocioso antes de sair (minutos)", idle_options, index=idle_options.index(idle_current) if idle_current in idle_options else 2)
                password_reset = st.text_input("Nova senha (vazio mantém a atual)", type="password")
                reset_mfa = st.checkbox("Redefinir MFA deste usuário (revoga sessões e exige novo cadastro)", value=False, key=f"reset_mfa_{account['id']}")
                mfa_exempt_edit = st.checkbox("Isentar esta conta da exigência de MFA", value=bool(account.get("mfa_exempt", 0)), key=f"mfa_exempt_{account['id']}", help="Por padrão, todas as contas precisam cadastrar e usar MFA. A exceção fica registrada em auditoria e revoga as sessões existentes.")
                save_user = st.form_submit_button("Salvar usuário", type="primary")
                if save_user:
                    role_value = role_edit_value
                    with db() as conn:
                        admins_left = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND id<>?", (account["id"],)).fetchone()[0]
                    if role_value != "admin" or not active_edit:
                        if account["role"] == "admin" and account["active"] and admins_left == 0:
                            st.error("Não é possível desativar ou rebaixar o último administrador ativo.")
                            continue
                    if password_reset and len(password_reset) < 12:
                        st.error("A nova senha deve conter pelo menos 12 caracteres.")
                    elif reset_mfa and account["id"] == current_user()["id"]:
                        st.error("Para evitar bloqueio da própria conta, peça a outro administrador para redefinir seu MFA.")
                    elif email_edit.strip() and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email_edit.strip()):
                        st.error("Informe um endereço de e-mail válido ou deixe o campo vazio.")
                    elif telegram_chat_id_edit.strip() and not re.fullmatch(r"-?[0-9]{1,32}", telegram_chat_id_edit.strip()):
                        st.error("Informe um ID numérico válido do chat Telegram ou deixe o campo vazio.")
                    else:
                        delete_clients_value = int(role_value == "admin" or (role_value == "operator" and del_clients_edit))
                        delete_machines_value = int(role_value == "admin" or (role_value == "operator" and del_machines_edit))
                        passwords_value = int(role_value == "admin" or (role_value == "operator" and passwords_edit))
                        module_permissions_value = {module: (module_level_options[label] if label in module_level_options else label) for module, label in module_levels_edit.items()}
                        if role_value == "admin":
                            module_permissions_value = {module: "edit" for module in APP_MODULES}
                        elif role_value == "viewer":
                            module_permissions_value = {module: "view" if value != "none" else "none" for module, value in module_permissions_value.items()}
                        reports_value = int(role_value == "admin" or module_permissions_value["reports"] != "none")
                        tickets_value = int(role_value == "admin" or module_permissions_value["tickets"] != "none")
                        ticket_activity_value = int(role_value == "admin" or (role_value == "operator" and module_permissions_value["tickets"] == "edit" and ticket_activity_edit))
                        delete_tickets_value = int(role_value == "admin" or (role_value == "operator" and allow_delete_tickets_edit))
                        alerts_value = int(alerts_edit)
                        finance_level_value = "full" if role_value == "admin" or module_permissions_value["finance"] == "edit" else "view" if module_permissions_value["finance"] == "view" else "none"
                        finance_value = int(finance_level_value != "none")
                        module_permissions_json = json.dumps(module_permissions_value, separators=(",", ":"))
                        old_module_permissions = {module: "edit" for module in APP_MODULES} if account["role"] == "admin" else account_module_permissions
                        old_delete_clients = int(account["role"] == "admin" or account["can_delete_clients"])
                        old_delete_machines = int(account["role"] == "admin" or account["can_delete_machines"])
                        old_passwords = int(account["role"] == "admin" or account["can_view_access_passwords"])
                        old_delete_tickets = int(account["role"] == "admin" or account.get("can_delete_tickets", 0))
                        old_ticket_activity = int(account["role"] == "admin" or account.get("can_log_ticket_activity", 0))
                        new_scope_ids_edit = sorted({scope_client_map[lbl] for lbl in selected_scope_labels_edit if lbl in scope_client_map}) if (role_value != "admin" and restrict_clients_edit) else []
                        scope_changed = (bool(role_value != "admin" and restrict_clients_edit) != curr_restrict_clients) or (new_scope_ids_edit != curr_scoped_ids)
                        authorization_changed = any((
                            role_value != account["role"], bool(active_edit) != bool(account["active"]),
                            module_permissions_value != old_module_permissions,
                            delete_clients_value != old_delete_clients,
                            delete_machines_value != old_delete_machines,
                            passwords_value != old_passwords,
                            delete_tickets_value != old_delete_tickets,
                            ticket_activity_value != old_ticket_activity,
                            scope_changed,
                        ))
                        with db() as conn:
                            if password_reset:
                                conn.execute("UPDATE users SET full_name=?,email=?,telegram_chat_id=?,role=?,active=?,can_delete_clients=?,can_delete_machines=?,can_access_reports=?,can_view_access_passwords=?,can_receive_payment_alerts=?,can_access_finance=?,finance_access_level=?,idle_timeout_minutes=?,can_access_tickets=?,can_log_ticket_activity=?,can_delete_tickets=?,module_permissions=?,password_hash=? WHERE id=?", (fullname_edit.strip(), email_edit.strip(), telegram_chat_id_edit.strip(), role_value, int(active_edit), delete_clients_value, delete_machines_value, reports_value, passwords_value, alerts_value, finance_value, finance_level_value, idle_edit, tickets_value, ticket_activity_value, delete_tickets_value, module_permissions_json, hash_password(password_reset), account["id"]))
                            else:
                                conn.execute("UPDATE users SET full_name=?,email=?,telegram_chat_id=?,role=?,active=?,can_delete_clients=?,can_delete_machines=?,can_access_reports=?,can_view_access_passwords=?,can_receive_payment_alerts=?,can_access_finance=?,finance_access_level=?,idle_timeout_minutes=?,can_access_tickets=?,can_log_ticket_activity=?,can_delete_tickets=?,module_permissions=? WHERE id=?", (fullname_edit.strip(), email_edit.strip(), telegram_chat_id_edit.strip(), role_value, int(active_edit), delete_clients_value, delete_machines_value, reports_value, passwords_value, alerts_value, finance_value, finance_level_value, idle_edit, tickets_value, ticket_activity_value, delete_tickets_value, module_permissions_json, account["id"]))
                            eff_restrict_edit, eff_scope_ids_edit = set_user_client_scope(
                                conn, account["id"], bool(restrict_clients_edit), new_scope_ids_edit, now()
                            )
                            mfa_exemption_changed = bool(mfa_exempt_edit) != bool(account.get("mfa_exempt", 0))
                            conn.execute("UPDATE users SET mfa_exempt=? WHERE id=?", (int(mfa_exempt_edit), account["id"]))
                            if reset_mfa:
                                conn.execute("UPDATE users SET mfa_enabled=0,mfa_secret_encrypted=NULL,mfa_recovery_hashes='[]',mfa_last_counter=-1 WHERE id=?", (account["id"],))
                            if not active_edit or password_reset or reset_mfa or authorization_changed or mfa_exemption_changed:
                                conn.execute("DELETE FROM auth_sessions WHERE user_id=?", (account["id"],))
                        audit_event("UPDATE_USER", "user", account["id"], {"username": account["username"], "role": role_value, "active": bool(active_edit), "idle_timeout_minutes": idle_edit, "password_reset": bool(password_reset), "mfa_reset": bool(reset_mfa), "mfa_exempt": bool(mfa_exempt_edit), "module_permissions": module_permissions_value, "restrict_clients": eff_restrict_edit, "scoped_clients_count": len(eff_scope_ids_edit), "telegram_chat_id_configured": bool(telegram_chat_id_edit.strip()), "can_log_ticket_activity": bool(ticket_activity_value), "can_delete_clients": bool(delete_clients_value), "can_delete_machines": bool(delete_machines_value), "can_view_access_passwords": bool(passwords_value), "can_delete_tickets": bool(delete_tickets_value), "can_receive_payment_alerts": bool(alerts_value), "finance_access_level": finance_level_value})
                        st.success("Conta atualizada.")
                        st.rerun()
            if account["id"] == current_user()["id"]:
                st.caption("Por segurança, não é possível excluir a conta que está sendo usada nesta sessão.")
            elif st.session_state.get("pending_user_delete_id") == account["id"]:
                st.warning(f"A exclusão removerá permanentemente a conta @{account['username']}, encerrará as sessões ativas e apagará as preferências visuais desse usuário. Os registros de auditoria existentes serão preservados.")
                with st.form(f"confirm_delete_user_{account['id']}"):
                    confirm_user_delete = st.checkbox(f"Confirmo a exclusão permanente da conta @{account['username']}", key=f"confirm_user_delete_{account['id']}")
                    confirm_col, cancel_col = st.columns(2)
                    delete_user_submit = confirm_col.form_submit_button("Excluir conta permanentemente", type="primary")
                    cancel_user_delete = cancel_col.form_submit_button("Cancelar")
                    if cancel_user_delete:
                        st.session_state.pop("pending_user_delete_id", None)
                        st.rerun()
                    if delete_user_submit:
                        if not confirm_user_delete:
                            st.error("Marque a confirmação antes de excluir a conta.")
                        else:
                            delete_error = None
                            deleted_account = None
                            revoked_sessions = 0
                            with db() as conn:
                                target = conn.execute("SELECT id,username,full_name,role,active FROM users WHERE id=?", (account["id"],)).fetchone()
                                if not target:
                                    delete_error = "A conta não existe mais. Atualize a página."
                                elif target["id"] == current_user()["id"]:
                                    delete_error = "Não é possível excluir a conta usada nesta sessão."
                                else:
                                    active_admins = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND id<>?", (target["id"],)).fetchone()[0]
                                    if target["role"] == "admin" and target["active"] and active_admins == 0:
                                        delete_error = "Não é possível excluir o último administrador ativo. Crie ou ative outro administrador primeiro."
                                    else:
                                        deleted_account = dict(target)
                                        revoked_sessions = conn.execute("DELETE FROM auth_sessions WHERE user_id=?", (target["id"],)).rowcount
                                        conn.execute("DELETE FROM users WHERE id=?", (target["id"],))
                            if delete_error:
                                st.error(delete_error)
                            else:
                                audit_event("DELETE_USER", "user", account["id"], {"username": deleted_account["username"], "full_name": deleted_account["full_name"], "role": deleted_account["role"], "active": bool(deleted_account["active"]), "sessions_revoked": revoked_sessions})
                                st.session_state.pop("pending_user_delete_id", None)
                                st.success(f"A conta @{deleted_account['username']} foi excluída. A auditoria histórica foi mantida.")
                                st.rerun()
            elif st.button("Excluir conta", key=f"request_delete_user_{account['id']}"):
                st.session_state["pending_user_delete_id"] = account["id"]
                st.rerun()

elif page == "Auditoria":
    if not is_admin():
        st.error("Auditoria disponível somente para administradores.")
        st.stop()
    st.subheader("Auditoria do sistema")
    st.caption("Registro cronológico de logins, navegação e operações. Senhas e chaves não são armazenadas no log.")
    with st.expander("Autoauditoria de segurança", expanded=False):
        st.caption("Executa verificações somente leitura no banco, permissões locais, chave de criptografia e certificado. Nenhum segredo é exibido ou incluído no evento de auditoria.")
        full_integrity_check = st.checkbox("Executar também PRAGMA integrity_check completo (pode levar tempo em bancos grandes)", key="self_audit_full_integrity")
        if st.button("Auditar segurança do sistema", type="primary", key="run_security_self_audit"):
            security_results = run_security_self_audit(full_integrity=full_integrity_check)
            st.session_state["security_self_audit_results"] = security_results
            error_count = sum(item["Resultado"] == "Erro" for item in security_results)
            warning_count = sum(item["Resultado"] == "Atenção" for item in security_results)
            problems = [item for item in security_results if item["Resultado"] in ("Erro", "Atenção")]
            if problems:
                digest = hashlib.sha256(json.dumps(problems, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()[:20]
                create_admin_alert(f"manual-audit:{now()}:{digest}", "Problemas detectados na auditoria do sistema", f"Auditoria manual: {error_count} erro(s), {warning_count} atenção(ões). Abra Auditoria para consultar os resultados.")
            audit_event("SECURITY_SELF_AUDIT", "system_security", details={"checks": len(security_results), "errors": error_count, "warnings": warning_count, "full_integrity_check": full_integrity_check})
        if st.session_state.get("security_self_audit_results"):
            current_results = st.session_state["security_self_audit_results"]
            error_count = sum(item["Resultado"] == "Erro" for item in current_results)
            warning_count = sum(item["Resultado"] == "Atenção" for item in current_results)
            st.write(f"Verificações: {len(current_results)} · Erros: {error_count} · Atenções: {warning_count}")
            st.dataframe(current_results, width="stretch", hide_index=True)
            st.caption("A autoauditoria não comprova a configuração do proxy/firewall, TLS efetivo ou permissões equivalentes no Windows. Corrija problemas e valide a implantação fora do aplicativo.")
    with st.expander("Verificação manual de consistência dos dados", expanded=False):
        st.caption("A verificação não é executada automaticamente. Ela lê o banco e procura erros de integridade, referências, documentos, datas, IPs, valores, identificadores de máquinas e conciliações. Nenhum valor pessoal ou segredo é exibido; não há reparo ou alteração automática.")
        if st.button("Verificar inconsistências do banco", key="run_database_consistency_audit"):
            consistency_results = run_database_consistency_audit()
            st.session_state["database_consistency_audit_results"] = consistency_results
            problem_results = [item for item in consistency_results if item["Resultado"] != "OK"]
            issue_count = sum(item["Ocorrências"] for item in problem_results)
            if problem_results:
                digest = hashlib.sha256(json.dumps(problem_results, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()[:20]
                create_admin_alert(f"manual-consistency:{now()}:{digest}", "Inconsistências de dados detectadas", f"Verificação manual encontrou {issue_count} ocorrência(s). Abra Auditoria para consultar tipos e recomendações.")
            audit_event("DATABASE_CONSISTENCY_AUDIT", "database", details={"checks": len(consistency_results), "problem_checks": len(problem_results), "issue_count": issue_count})
        if st.session_state.get("database_consistency_audit_results"):
            consistency_results = st.session_state["database_consistency_audit_results"]
            issue_count = sum(item["Ocorrências"] for item in consistency_results if item["Resultado"] != "OK")
            st.write(f"Verificações: {len(consistency_results)} · Ocorrências encontradas: {issue_count}")
            st.dataframe(consistency_results, width="stretch", hide_index=True)
            st.caption("A auditoria sugere ações; não corrige dados. Faça backup, avalie o impacto e registre qualquer reparo em etapa aprovada.")
    username_filter = st.text_input("Filtrar pelo nome de usuário (opcional)")
    with db() as conn:
        if username_filter.strip():
            events = conn.execute("SELECT id,created_at,username,action,entity_type,entity_id,details FROM audit_logs WHERE username LIKE ? ORDER BY id DESC LIMIT 5000", (f"%{username_filter.strip()}%",)).fetchall()
        else:
            events = conn.execute("SELECT id,created_at,username,action,entity_type,entity_id,details FROM audit_logs ORDER BY id DESC LIMIT 5000").fetchall()
    st.caption(f"Exibindo {len(events)} eventos mais recentes (máximo 5.000).")
    event_dicts = [dict(event) for event in events]
    if events:
        st.dataframe(event_dicts, width="stretch", hide_index=True)
    else:
        st.info("Nenhum evento de auditoria encontrado.")
    audit_pdf_signature = json.dumps([username_filter.strip(), [event["id"] for event in event_dicts if event["action"] != "EXPORT_AUDIT_PDF"]], ensure_ascii=False)
    if st.session_state.get("audit_pdf_signature") != audit_pdf_signature:
        st.session_state.pop("audit_pdf", None)
        st.session_state.pop("audit_pdf_filename", None)
        st.session_state["audit_pdf_signature"] = audit_pdf_signature
    if st.button("Gerar PDF da auditoria", type="primary", disabled=not event_dicts, key="generate_audit_pdf"):
        audit_rows = [[
            str(event["id"]), event["created_at"], event["username"], event["action"],
            event["entity_type"] or "—", event["entity_id"] or "—",
            json.dumps(json.loads(event["details"] or "{}"), ensure_ascii=False, sort_keys=True),
        ] for event in event_dicts]
        pdf_summary = [f"Eventos incluídos: {len(event_dicts)} (máximo de 5.000)"]
        if username_filter.strip():
            pdf_summary.append(f"Filtro de usuário: {username_filter.strip()}")
        st.session_state["audit_pdf"] = build_report_artifacts(
            "Relatório de auditoria",
            pdf_summary,
            [{"title": "Registros de auditoria", "headers": ["ID", "Data e hora", "Usuário", "Ação", "Entidade", "ID da entidade", "Detalhes"], "rows": audit_rows}],
            "Synapse Admin",
        )
        st.session_state["audit_pdf_filename"] = f"auditoria_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        audit_event("EXPORT_AUDIT_PDF", "audit_logs", details={"events_exported": len(event_dicts), "username_filter": username_filter.strip()})
    if st.session_state.get("audit_pdf"):
        st.download_button("Baixar PDF da auditoria", data=st.session_state["audit_pdf"], file_name=st.session_state["audit_pdf_filename"], mime="application/pdf", key="download_audit_pdf")

elif page == "Certificado HTTPS":
    if not is_admin():
        st.error("O gerenciamento do certificado HTTPS está disponível somente para administradores.")
        st.stop()
    st.subheader("Certificado HTTPS do servidor")
    st.caption("Configure o certificado e a chave privada TLS do servidor Streamlit. As alterações entram em vigor após reiniciar pelo script run_https.sh.")
    try:
        active_cert = current_tls_certificate()
    except Exception as exc:
        active_cert = None
        st.error(f"A configuração de certificado existente está incompleta ou inválida: {exc}")
    if active_cert:
        valid_from, valid_until = certificate_dates(active_cert)
        remaining_days = (valid_until - datetime.now(timezone.utc)).days
        self_signed = active_cert.issuer == active_cert.subject
        st.write(f"**Emissor:** {'Autoassinado' if self_signed else active_cert.issuer.rfc4514_string()}")
        st.write(f"**Nome do certificado:** {active_cert.subject.rfc4514_string()}")
        st.write(f"**Validade:** {valid_from.strftime('%d/%m/%Y %H:%M UTC')} até {valid_until.strftime('%d/%m/%Y %H:%M UTC')}")
        st.write(f"**Dias restantes:** {max(remaining_days, 0)}")
        if remaining_days < 0:
            st.error("O certificado expirou. Instale um certificado renovado ou gere outro autoassinado.")
        elif remaining_days <= 30:
            st.warning("O certificado expira em breve.")
        if self_signed and remaining_days <= 30:
            renew_host = certificate_host_hint(active_cert)
            if st.button("Renovar certificado autoassinado por mais 1 ano", type="primary"):
                try:
                    generate_self_signed_certificate(renew_host)
                    audit_event("RENEW_TLS_CERTIFICATE", "tls_certificate", details={"hostname": renew_host, "validity_days": 365})
                    st.success("Novo certificado autoassinado gerado. Reinicie com run_https.sh para aplicá-lo.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Não foi possível renovar o certificado: {exc}")
        elif not self_signed and remaining_days <= 30:
            st.info("Certificado assinado por uma autoridade: solicite a renovação ao emissor e envie o novo certificado e a chave abaixo.")
    else:
        st.warning("Nenhum certificado HTTPS válido está instalado. Envie um certificado existente ou gere um autoassinado abaixo.")

    suggested_host = certificate_host_hint(active_cert) if active_cert else ""
    cert_hostname = st.text_input("Nome DNS ou IP usado pelos usuários para acessar o painel", value=suggested_host, placeholder="painel.exemplo.com ou IP do servidor")
    with st.form("upload_tls_certificate_form"):
        st.markdown("**Já possui um certificado? Envie o certificado PEM (ou fullchain) e a chave privada correspondente.**")
        uploaded_cert = st.file_uploader("Certificado PEM / fullchain", type=["pem", "crt", "cer"], key="tls_certificate_upload")
        uploaded_key = st.file_uploader("Chave privada PEM", type=["pem", "key"], key="tls_private_key_upload")
        uploaded_key_password = st.text_input("Senha da chave privada (se houver)", type="password")
        install_tls = st.form_submit_button("Validar e instalar certificado")
        if install_tls:
            if not uploaded_cert or not uploaded_key:
                st.error("Envie tanto o certificado quanto a chave privada correspondente.")
            else:
                try:
                    installed = install_uploaded_certificate(uploaded_cert.getvalue(), uploaded_key.getvalue(), uploaded_key_password, cert_hostname)
                    audit_event("INSTALL_TLS_CERTIFICATE", "tls_certificate", details={"subject": installed.subject.rfc4514_string(), "expires": certificate_dates(installed)[1].isoformat()})
                    st.success("Certificado instalado. Reinicie o aplicativo com run_https.sh para habilitar HTTPS.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Não foi possível instalar o certificado: {exc}")

    st.divider()
    st.markdown("**Não possui certificado? Gere um autoassinado válido por 1 ano.**")
    st.warning("Certificados autoassinados criptografam a conexão, mas os navegadores exibem um aviso de confiança. Para uso público, prefira um certificado de uma autoridade certificadora confiável.")
    if st.button("Gerar certificado autoassinado por 1 ano", type="primary"):
        try:
            generated = generate_self_signed_certificate(cert_hostname)
            audit_event("GENERATE_TLS_CERTIFICATE", "tls_certificate", details={"subject": generated.subject.rfc4514_string(), "expires": certificate_dates(generated)[1].isoformat()})
            st.success("Certificado criado. Reinicie o aplicativo com run_https.sh para habilitar HTTPS.")
            st.rerun()
        except Exception as exc:
            st.error(f"Não foi possível gerar o certificado: {exc}")

elif page == "Backup e restauração":
    if not is_admin():
        st.error("Backup e restauração disponíveis somente para administradores.")
        st.stop()
    st.subheader("Backup criptografado e restauração")
    st.warning("A senha deste backup não é armazenada. Você precisará da mesma senha para restaurar. A restauração substitui o banco atual; os logs de auditoria já presentes serão preservados e mesclados.")
    control = get_system_control()
    with st.expander("Modo de manutenção", expanded=bool(control["maintenance_enabled"])):
        if control["maintenance_enabled"]:
            st.error(f"Manutenção ATIVA desde {control['updated_at']} (por {control['updated_by'] or 'não informado'}). Usuários não administradores estão bloqueados.")
            st.caption("A ativação revoga as demais sessões. A barreira impede novas interações autenticadas; ela não interrompe uma execução que já estava em andamento nem outros processos que acessem diretamente o SQLite.")
            with st.form("disable_maintenance_form"):
                disable_phrase = st.text_input("Digite DESATIVAR para confirmar", key="disable_maintenance_phrase")
                disable_maintenance = st.form_submit_button("Desativar modo de manutenção")
                if disable_maintenance:
                    if disable_phrase.strip() != "DESATIVAR":
                        st.error("Digite exatamente DESATIVAR para confirmar.")
                    else:
                        set_maintenance_mode(False)
                        st.success("Modo de manutenção desativado.")
                        st.rerun()
        else:
            st.info("Manutenção desativada. Ao ativar, os demais usuários serão desconectados e somente administradores poderão usar o painel.")
            with st.form("enable_maintenance_form"):
                enable_phrase = st.text_input("Digite ATIVAR para confirmar", key="enable_maintenance_phrase")
                enable_maintenance = st.form_submit_button("Ativar modo de manutenção", type="primary")
                if enable_maintenance:
                    if enable_phrase.strip() != "ATIVAR":
                        st.error("Digite exatamente ATIVAR para confirmar.")
                    else:
                        revoked = set_maintenance_mode(True)
                        st.success(f"Modo de manutenção ativado. Sessões revogadas: {revoked}.")
                        st.rerun()
    if st.button("Recriar banco de dados", key="open_recreate_database_from_backup", type="secondary"):
        st.session_state.current_page = "Recriar banco"
        st.rerun()
    with st.form("encrypted_backup_form"):
        backup_password = st.text_input("Senha forte do backup (mínimo 12 caracteres)", type="password")
        backup_confirm = st.text_input("Confirme a senha do backup", type="password")
        make_backup = st.form_submit_button("Preparar backup criptografado", type="primary")
        if make_backup:
            if len(backup_password) < 12:
                st.error("Use uma senha de pelo menos 12 caracteres.")
            elif backup_password != backup_confirm:
                st.error("As senhas não conferem.")
            else:
                try:
                    audit_event("CREATE_ENCRYPTED_BACKUP", "database", details={"format": "CLIENTESDB-ENC-v1"})
                    st.session_state.encrypted_backup = create_encrypted_backup(backup_password)
                    st.session_state.encrypted_backup_name = f"backup_clientes_{datetime.now().strftime('%Y%m%d_%H%M%S')}.enc"
                    st.success("Backup criado. Baixe o arquivo pelo botão abaixo e guarde também a senha em local seguro.")
                except Exception as exc:
                    st.error(f"Não foi possível criar o backup: {exc}")
    if st.session_state.get("encrypted_backup"):
        st.download_button("Baixar backup criptografado", data=st.session_state.encrypted_backup, file_name=st.session_state.encrypted_backup_name, mime="application/octet-stream")

    st.divider()
    st.markdown("**Backup automático e política de retenção**")
    st.caption(
        "Backups automáticos usam o mesmo formato criptografado CLIENTESDB-ENC-v1 (compatível com restauração manual) "
        "com senha derivada de SYNAPSE_AUTO_BACKUP_KEY (ou APP_ENCRYPTION_KEY), nunca salva no banco. "
        "Ao atingir 90% do espaço configurado da pasta, backups automáticos antigos são removidos primeiro; "
        "se não bastar, o administrador é alertado e nenhum dado de negócio nem auditoria recente é removido."
    )
    try:
        saved_auto_cfg = load_integration_setting("automatic_backup")
    except RuntimeError as exc:
        saved_auto_cfg = {}
        st.error(str(exc))
    try:
        saved_auto_state = load_integration_setting("automatic_backup_state")
    except RuntimeError:
        saved_auto_state = {}
    auto_cfg = {**DEFAULT_AUTO_BACKUP_CONFIG, **saved_auto_cfg}
    if not auto_cfg.get("destination"):
        auto_cfg["destination"] = str((BASE_DIR / "backups_auto").resolve())
    weekday_labels = ["Segunda-feira", "Terça-feira", "Quarta-feira", "Quinta-feira", "Sexta-feira", "Sábado", "Domingo"]
    schedule_labels = {"weekly": "Semanal", "monthly": "Mensal"}
    status_cols = st.columns(3)
    status_cols[0].metric("Backup automático", "Ativo" if auto_cfg.get("enabled") else "Desativado")
    status_cols[1].metric("Última execução", saved_auto_state.get("last_run") or "Nunca executado")
    next_run_text = "—"
    if auto_cfg.get("enabled"):
        try:
            next_run_text = next_backup_run(auto_cfg).strftime("%d/%m/%Y %H:%M")
        except Exception:
            next_run_text = "Configuração inválida"
    status_cols[2].metric("Próxima execução", next_run_text)
    try:
        dest_usage_bytes = folder_usage_bytes(auto_cfg["destination"])
        dest_usage_mb = dest_usage_bytes / (1024.0 * 1024.0)
        limit_mb = float(auto_cfg.get("storage_limit_mb") or 1024)
        usage_pct = (dest_usage_mb / limit_mb * 100.0) if limit_mb > 0 else 0.0
        st.caption(f"Uso atual da pasta configurada ({auto_cfg['destination']}): {dest_usage_mb:.2f} MB de {limit_mb:.0f} MB ({usage_pct:.1f}%).")
        if usage_pct >= 90.0:
            st.warning("A pasta de backups está em 90% ou mais do limite configurado. Revise arquivos externos na pasta ou amplie o limite; dados de negócio e auditoria recente não são apagados.")
    except OSError:
        st.caption("Não foi possível medir o uso atual da pasta configurada.")
    with st.form("automatic_backup_config_form"):
        auto_enabled = st.checkbox("Habilitar backup automático criptografado", value=bool(auto_cfg.get("enabled", False)), key="auto_backup_enabled")
        c1, c2, c3 = st.columns(3)
        auto_schedule = c1.selectbox("Frequência", ["weekly", "monthly"], index=0 if auto_cfg.get("schedule", "weekly") == "weekly" else 1, format_func=lambda k: schedule_labels[k], key="auto_backup_schedule")
        current_weekday = int(auto_cfg.get("weekday", 6)) if 0 <= int(auto_cfg.get("weekday", 6)) <= 6 else 6
        auto_weekday_label = c2.selectbox("Dia da semana (semanal)", weekday_labels, index=current_weekday, key="auto_backup_weekday")
        auto_month_day = c3.number_input("Dia do mês (mensal, 1 a 28)", min_value=1, max_value=28, value=max(1, min(28, int(auto_cfg.get("month_day", 1)))), step=1, key="auto_backup_month_day")
        c4, c5 = st.columns([1, 2])
        auto_time = c4.text_input("Horário (HH:MM)", value=str(auto_cfg.get("time", "02:00")), help="Padrão aprovado: 02:00.", key="auto_backup_time")
        auto_destination = c5.text_input("Pasta local de destino (caminho absoluto)", value=str(auto_cfg.get("destination", "")), key="auto_backup_destination")
        c6, c7, c8 = st.columns(3)
        auto_max_copies = c6.number_input("Máximo de cópias", min_value=1, max_value=100, value=max(1, min(100, int(auto_cfg.get("max_copies", 12)))), step=1, key="auto_backup_max_copies")
        auto_retention_years = c7.number_input("Retenção de backups (anos, até 5)", min_value=1, max_value=5, value=max(1, min(5, int(auto_cfg.get("retention_years", 5)))), step=1, key="auto_backup_retention_years")
        auto_storage_limit_mb = c8.number_input("Limite da pasta (MB)", min_value=10, max_value=1048576, value=max(10, int(float(auto_cfg.get("storage_limit_mb", 1024)))), step=64, key="auto_backup_storage_limit_mb")
        save_auto_backup = st.form_submit_button("Salvar configuração de backup automático", type="primary")
    if save_auto_backup:
        new_auto_cfg = {
            "enabled": bool(auto_enabled),
            "schedule": auto_schedule,
            "weekday": weekday_labels.index(auto_weekday_label),
            "month_day": int(auto_month_day),
            "time": auto_time.strip(),
            "destination": auto_destination.strip(),
            "max_copies": int(auto_max_copies),
            "retention_years": int(auto_retention_years),
            "storage_limit_mb": int(auto_storage_limit_mb),
        }
        try:
            validate_auto_backup_config(new_auto_cfg)
        except ValueError as exc:
            st.error(f"Configuração inválida de backup automático: {exc}")
        else:
            save_integration_setting("automatic_backup", new_auto_cfg)
            audit_event("UPDATE_AUTO_BACKUP_CONFIG", "backup", "automatic_backup", {
                "enabled": new_auto_cfg["enabled"],
                "schedule": new_auto_cfg["schedule"],
                "weekday": new_auto_cfg["weekday"],
                "month_day": new_auto_cfg["month_day"],
                "time": new_auto_cfg["time"],
                "max_copies": new_auto_cfg["max_copies"],
                "retention_years": new_auto_cfg["retention_years"],
                "storage_limit_mb": new_auto_cfg["storage_limit_mb"],
            })
            st.success("Configuração de backup automático salva cifrada.")
            st.rerun()
    auto_action_cols = st.columns(2)
    if auto_action_cols[0].button("Executar backup automático agora", key="run_auto_backup_now", disabled=not bool(saved_auto_cfg.get("enabled"))):
        try:
            executed = run_auto_backup_once(str(DB_PATH), os.getenv("APP_ENCRYPTION_KEY", ""), dedicated_key=os.getenv("SYNAPSE_AUTO_BACKUP_KEY", "") or None)
            audit_event("RUN_AUTO_BACKUP_MANUAL", "backup", "automatic_backup", {"executed": bool(executed)})
            if executed:
                st.success("Backup automático criptografado gerado na pasta configurada.")
            else:
                st.info("Backup automático está desabilitado.")
            st.rerun()
        except Exception as exc:
            audit_event("RUN_AUTO_BACKUP_FAILED", "backup", "automatic_backup", {"error_type": type(exc).__name__})
            st.error(f"Não foi possível executar o backup automático: {exc}")
    if auto_action_cols[1].button("Expurgar auditoria com mais de 5 anos", key="purge_expired_audit_now"):
        try:
            purged_count = purge_expired_audit_logs(str(DB_PATH), actor=current_user()["username"])
            if purged_count > 0:
                st.success(f"{purged_count} registro(s) de auditoria com mais de 5 anos foram expurgados e o evento AUDIT_RETENTION_PURGE foi gravado.")
            else:
                st.info("Nenhum registro de auditoria excedeu o prazo de 5 anos. Nada foi removido.")
        except Exception as exc:
            st.error(f"Não foi possível executar o expurgo de auditoria: {exc}")
    st.caption("Política de auditoria: registros de auditoria são preservados por 5 anos e expurgados somente após esse prazo, de forma transacional e auditável.")

    st.divider()
    st.markdown("**Restaurar um backup**")
    if not control["maintenance_enabled"]:
        st.warning("A restauração só fica disponível com o modo de manutenção ativo.")
    uploaded_backup = st.file_uploader("Arquivo de backup criptografado (.enc)", type=None, key="restore_backup_file")
    restore_password = st.text_input("Senha usada para criar este backup", type="password", key="restore_backup_password")
    if st.button("Restaurar backup", type="primary", disabled=(not uploaded_backup or not control["maintenance_enabled"])):
        try:
            restore_encrypted_backup(uploaded_backup.getvalue(), restore_password)
            st.session_state.clear()
            st.session_state.flash_message = "Backup restaurado. Entre novamente usando uma conta presente no backup restaurado."
            st.rerun()
        except Exception as exc:
            audit_event("RESTORE_FAILED", "database", details={"error": str(exc)[:300]})
            st.error(f"Falha ao restaurar: {exc}")

if page == "Recriar banco":
    if not is_admin():
        st.error("Somente administradores podem recriar os dados.")
        st.stop()
    st.subheader("Recriar banco de dados")
    st.error("Esta ação remove os dados da empresa prestadora, clientes, máquinas e acessos. As contas de usuário e a auditoria serão preservadas.")
    st.write("Uma cópia criptografada será criada antes do reset. Defina uma senha forte e guarde-a: ela será necessária para restaurar o backup.")
    with st.form("recreate_database_form"):
        confirmation = st.text_input("Para confirmar, digite RECRIAR")
        backup_password = st.text_input("Senha para criptografar o backup pré-reset", type="password")
        backup_password_confirm = st.text_input("Confirme a senha do backup", type="password")
        submitted = st.form_submit_button("Fazer backup e recriar banco", type="primary")
        if submitted:
            if confirmation.strip() != "RECRIAR":
                st.error("Confirmação incorreta. Digite exatamente RECRIAR para prosseguir.")
            elif len(backup_password) < 12:
                st.error("Use uma senha de backup com pelo menos 12 caracteres.")
            elif backup_password != backup_password_confirm:
                st.error("As senhas do backup não conferem.")
            else:
                try:
                    backup_path = recreate_database(backup_password)
                    if backup_path:
                        st.success(f"Dados recriados. Backup criptografado salvo em: {backup_path}")
                    else:
                        st.success("Dados recriados.")
                except Exception as exc:
                    st.error(f"Não foi possível recriar o banco: {exc}")

elif page == "Minha empresa":
    if not is_admin():
        st.error("Acesso restrito a administradores.")
        st.stop()
    st.subheader("Dados da empresa prestadora de serviços")
    st.caption("Cadastre aqui os dados da sua empresa, que atua como prestadora. Este cadastro é único e separado dos clientes atendidos.")
    with db() as conn:
        provider = conn.execute("SELECT * FROM provider_company WHERE id=1").fetchone()
    p = dict(provider) if provider else {}
    with st.form("provider_company_form"):
        st.markdown("**Identificação da empresa**")
        c1, c2 = st.columns(2)
        trade_name = c1.text_input("Nome fantasia *", p.get("trade_name", ""))
        legal_name = c2.text_input("Razão social", p.get("legal_name", ""))
        c3, c4 = st.columns(2)
        cnpj = c3.text_input("CNPJ", format_document(p.get("cnpj", ""), "CNPJ"), placeholder="00.000.000/0000-00 ou alfanumérico", help="Será validado e salvo sem pontuação.")
        tax_regime = c4.selectbox("Regime tributário", ["", "MEI", "Simples Nacional", "Lucro Presumido", "Lucro Real", "Outro"], index=["", "MEI", "Simples Nacional", "Lucro Presumido", "Lucro Real", "Outro"].index(p.get("tax_regime", "")) if p.get("tax_regime", "") in ["", "MEI", "Simples Nacional", "Lucro Presumido", "Lucro Real", "Outro"] else 0)
        c5, c6 = st.columns(2)
        state_registration = c5.text_input("Inscrição estadual", p.get("state_registration", ""))
        municipal_registration = c6.text_input("Inscrição municipal", p.get("municipal_registration", ""))
        service_description = st.text_input("Atividade / serviços prestados", p.get("service_description", ""), placeholder="Ex.: suporte técnico, manutenção e gerenciamento de TI")

        st.markdown("**Contato**")
        c1, c2 = st.columns(2)
        contact_name = c1.text_input("Responsável / contato", p.get("contact_name", ""))
        email = c2.text_input("E-mail comercial", p.get("email", ""))
        c3, c4, c5 = st.columns(3)
        phone = c3.text_input("Telefone", p.get("phone", ""))
        whatsapp = c4.text_input("WhatsApp", p.get("whatsapp", ""))
        website = c5.text_input("Site", p.get("website", ""))

        st.markdown("**Endereço**")
        c1, c2, c3 = st.columns([1, 2, 1])
        zip_code = c1.text_input("CEP", p.get("zip_code", ""))
        street = c2.text_input("Logradouro", p.get("street", ""))
        address_number = c3.text_input("Número", p.get("address_number", ""))
        c4, c5, c6 = st.columns(3)
        address_complement = c4.text_input("Complemento", p.get("address_complement", ""))
        neighborhood = c5.text_input("Bairro", p.get("neighborhood", ""))
        city = c6.text_input("Cidade", p.get("city", ""))
        c7, c8 = st.columns(2)
        state = c7.text_input("Estado / UF", p.get("state", ""))
        country = c8.text_input("País", p.get("country", "Brasil"))
        notes = st.text_area("Observações", p.get("notes", ""), max_chars=MAX_NOTES, height=120, help="Até 5.000 caracteres.")
        save_provider = st.form_submit_button("Salvar dados da empresa", type="primary")
        if save_provider:
            if not trade_name.strip():
                st.error("Informe o nome fantasia ou nome de identificação da empresa.")
            else:
                try:
                    cnpj_normalized = normalize_document(cnpj, "CNPJ")
                except ValueError as exc:
                    st.error(str(exc))
                else:
                    values = (trade_name.strip(), legal_name.strip(), cnpj_normalized, state_registration.strip(), municipal_registration.strip(), tax_regime, service_description.strip(), contact_name.strip(), email.strip(), phone.strip(), whatsapp.strip(), website.strip(), zip_code.strip(), street.strip(), address_number.strip(), address_complement.strip(), neighborhood.strip(), city.strip(), state.strip(), country.strip(), clean_notes(notes), now())
                    with db() as conn:
                        conn.execute("""INSERT INTO provider_company(id,trade_name,legal_name,cnpj,state_registration,municipal_registration,tax_regime,service_description,contact_name,email,phone,whatsapp,website,zip_code,street,address_number,address_complement,neighborhood,city,state,country,notes,updated_at)
                            VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                            ON CONFLICT(id) DO UPDATE SET trade_name=excluded.trade_name,legal_name=excluded.legal_name,cnpj=excluded.cnpj,state_registration=excluded.state_registration,municipal_registration=excluded.municipal_registration,tax_regime=excluded.tax_regime,service_description=excluded.service_description,contact_name=excluded.contact_name,email=excluded.email,phone=excluded.phone,whatsapp=excluded.whatsapp,website=excluded.website,zip_code=excluded.zip_code,street=excluded.street,address_number=excluded.address_number,address_complement=excluded.address_complement,neighborhood=excluded.neighborhood,city=excluded.city,state=excluded.state,country=excluded.country,notes=excluded.notes,updated_at=excluded.updated_at""", values)
                    audit_event("UPDATE", "provider_company", 1, {"trade_name": trade_name.strip()})
                    st.success("Dados da empresa prestadora salvos.")
                    st.rerun()

elif page == "Visão geral":
    all_machines = get_machines()
    machine_total = len(all_machines)
    client_total = len(clients)
    st.subheader("Estatísticas gerais")
    avg = machine_total / client_total if client_total else 0
    with db() as conn:
        ov_allowed = current_user_allowed_client_ids(conn)
        ov_c_clause, ov_c_params = sql_client_filter("c.id", ov_allowed)
        ov_m_clause, ov_m_params = sql_client_filter("m.client_id", ov_allowed)
        ov_m_where = f" WHERE {ov_m_clause}" if ov_m_clause else ""
        ov_c_where = f" WHERE {ov_c_clause}" if ov_c_clause else ""
        access_total = conn.execute(f"SELECT COUNT(*) FROM accesses a JOIN machines m ON m.id=a.machine_id{ov_m_where}", ov_m_params).fetchone()[0]
    a, b, c, d = st.columns(4)
    a.metric("Clientes", client_total)
    b.metric("Máquinas", machine_total)
    c.metric("Média de máquinas por cliente", f"{avg:.1f}")
    d.metric("Acessos cadastrados", access_total)

    with db() as conn:
        distribution = conn.execute(f"""SELECT machine_count AS machines_per_client, COUNT(*) AS clients
            FROM (SELECT c.id, COUNT(m.id) AS machine_count FROM clients c
            LEFT JOIN machines m ON m.client_id=c.id{ov_c_where} GROUP BY c.id)
            GROUP BY machine_count ORDER BY machine_count""", ov_c_params).fetchall()
        os_counts = conn.execute(f"""SELECT COALESCE(NULLIF(TRIM(m.operating_system),''),'Não informado') AS operating_system,
            COUNT(*) AS machines FROM machines m{ov_m_where} GROUP BY COALESCE(NULLIF(TRIM(m.operating_system),''),'Não informado')
            ORDER BY machines DESC, operating_system""", ov_m_params).fetchall()
        access_counts = conn.execute(f"""SELECT COALESCE(NULLIF(TRIM(a.service_name),''),'Não informado') AS acesso,
            COUNT(*) AS quantidade FROM accesses a JOIN machines m ON m.id=a.machine_id{ov_m_where} GROUP BY COALESCE(NULLIF(TRIM(a.service_name),''),'Não informado')
            ORDER BY quantidade DESC, acesso COLLATE NOCASE""", ov_m_params).fetchall()

    st.subheader("Distribuição de máquinas por cliente")
    if distribution:
        st.dataframe([{"Máquinas por cliente": row["machines_per_client"], "Quantidade de clientes": row["clients"]} for row in distribution], width="stretch", hide_index=True)
    else:
        st.info("Ainda não há clientes cadastrados.")

    st.subheader("Sistemas operacionais")
    if os_counts:
        st.dataframe([dict(row) for row in os_counts], width="stretch", hide_index=True)
    else:
        st.info("Ainda não há sistemas operacionais cadastrados.")

    service_counts = {}
    for machine in all_machines:
        for service_name in (machine["services"] or "").split(","):
            service_name = service_name.strip()
            if service_name:
                service_counts[service_name] = service_counts.get(service_name, 0) + 1
    st.subheader("Serviços cadastrados")
    if service_counts:
        st.dataframe([{"Serviço": name, "Ocorrências": count} for name, count in sorted(service_counts.items(), key=lambda item: (-item[1], item[0].casefold()))], width="stretch", hide_index=True)
    else:
        st.info("Ainda não há serviços cadastrados.")

    st.subheader("Acessos cadastrados")
    if access_counts:
        st.dataframe([dict(row) for row in access_counts], width="stretch", hide_index=True)
    else:
        st.info("Ainda não há acessos cadastrados.")


elif page == "Relatórios":
    if not can_access_reports():
        st.error("Você não tem permissão para acessar os relatórios.")
        st.stop()
    if not can_access_reports():
        st.error("Relatórios disponíveis somente para administradores e usuários autorizados.")
        st.stop()
    st.subheader("Relatórios em PDF")
    with db() as conn:
        report_settings_row = conn.execute("SELECT * FROM report_settings WHERE id=1").fetchone()
        provider_row = conn.execute("SELECT trade_name,legal_name FROM provider_company WHERE id=1").fetchone()
    report_settings = dict(report_settings_row) if report_settings_row else {}
    provider_name = (provider_row["trade_name"] or provider_row["legal_name"] or "") if provider_row else ""
    saved_report_logo = bytes(report_settings["logo_png"]) if report_settings.get("logo_png") else None
    with st.expander("Personalização do relatório", expanded=False):
        st.caption("Defina um título, o nome da sua empresa e, opcionalmente, um logo. As alterações serão aplicadas aos próximos PDFs.")
        custom_report_title = st.text_input("Título do relatório (opcional)", value=report_settings.get("report_title", ""), key="report_custom_title")
        custom_company_name = st.text_input("Nome da minha empresa", value=report_settings.get("company_name", "") or provider_name, key="report_custom_company_name")
        uploaded_report_logo = st.file_uploader("Logo opcional (PNG/JPEG, até 2 MB)", type=["png", "jpg", "jpeg"], key="report_logo_upload")
        if saved_report_logo:
            st.image(BytesIO(saved_report_logo), caption="Logo atualmente salvo", width=180)
        remove_report_logo = st.checkbox("Remover logo salvo", key="report_remove_logo")
        if st.button("Salvar personalização", key="save_report_customization"):
            try:
                if uploaded_report_logo is not None:
                    report_logo_to_save = prepare_report_logo(uploaded_report_logo.getvalue())
                elif remove_report_logo:
                    report_logo_to_save = None
                else:
                    report_logo_to_save = saved_report_logo
            except ValueError as exc:
                st.error(str(exc))
            else:
                with db() as conn:
                    conn.execute("UPDATE report_settings SET report_title=?,company_name=?,logo_png=?,updated_at=? WHERE id=1", (custom_report_title.strip(), custom_company_name.strip(), report_logo_to_save, now()))
                audit_event("UPDATE", "report_settings", 1, {"company_name": custom_company_name.strip(), "custom_title": bool(custom_report_title.strip()), "logo_saved": bool(report_logo_to_save)})
                st.success("Personalização dos relatórios salva.")
                st.rerun()
    custom_report_title = report_settings.get("report_title", "") or ""
    report_company_name = report_settings.get("company_name", "") or provider_name
    report_logo_bytes = saved_report_logo
    report_scope_options = ["Geral — todos os clientes", "Individual — um cliente"]
    if can_access_module("monitoring"):
        report_scope_options.append("Monitoramento — relatórios personalizados")
    report_scope = st.selectbox("Escopo", report_scope_options)
    if report_scope.startswith("Monitoramento"):
        mon_enriched, mon_snmp_rows = load_monitoring_snapshot_for_reports(db, DB_PATH, current_user_allowed_client_ids())
        render_monitoring_reports_ui(
            st,
            enriched=mon_enriched,
            snmp_rows=mon_snmp_rows,
            clients=clients,
            company_label=company_label,
            db_path=DB_PATH,
            build_report_pdf_fn=build_report_artifacts,
            audit_event=audit_event,
            report_company_name=report_company_name,
            report_logo_bytes=report_logo_bytes,
            custom_report_title=custom_report_title,
            key_prefix="reports_page_mon",
        )
        st.stop()
    report_sections = []
    report_summary = []
    report_title = "Relatório geral"
    client_for_report = None
    selected_machine_ids = []
    client_machines = []
    client_machine_total = 0
    report_machine_total = get_machine_count()
    all_report_machines = get_machines(limit=MAX_REPORT_MACHINE_ROWS + 1)
    report_limit_exceeded = False
    if report_machine_total > MAX_REPORT_MACHINE_ROWS:
        st.warning(f"Há {report_machine_total} máquinas cadastradas; exportações contendo máquinas são limitadas a {MAX_REPORT_MACHINE_ROWS} registros por PDF. Use um cliente específico ou filtros para reduzir o escopo.")
    currency = lambda value: "R$ " + f"{float(value or 0):,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
    include_activities = False
    include_machine_accesses = False
    period_valid = True
    activity_date_from = ""
    activity_date_to = ""

    def show_activity_period(key_prefix):
        st.caption("Informe o período das atividades que serão incluídas. Deixe os dois campos vazios para incluir todas as datas.")
        p1, p2 = st.columns(2)
        raw_from = p1.text_input("Data inicial (DD/MM/AAAA)", key=f"{key_prefix}_activity_from", placeholder="Sem limite inicial")
        raw_to = p2.text_input("Data final (DD/MM/AAAA)", key=f"{key_prefix}_activity_to", placeholder="Sem limite final")
        try:
            parsed_from = normalize_date(raw_from) if raw_from.strip() else ""
            parsed_to = normalize_date(raw_to) if raw_to.strip() else ""
            if parsed_from and parsed_to and parsed_from > parsed_to:
                raise ValueError("A data inicial deve ser anterior ou igual à data final.")
            return parsed_from, parsed_to, True
        except ValueError as exc:
            st.error(str(exc))
            return "", "", False

    if report_scope.startswith("Geral"):
        report_category = st.selectbox("Tipo de relatório geral", ["Geral", "Estatísticas da visão geral", "Máquinas", "Contratos", "Valores"])
        if report_category in ("Estatísticas da visão geral", "Máquinas") and report_machine_total > MAX_REPORT_MACHINE_ROWS:
            report_limit_exceeded = True
        include_activities = st.checkbox("Incluir atividades no relatório", value=True, key="general_report_include_activities") if report_category == "Máquinas" else False
        if include_activities:
            activity_date_from, activity_date_to, period_valid = show_activity_period("general")
        with db() as conn:
            machine_counts = {row["client_id"]: row["machine_count"] for row in conn.execute("SELECT client_id,COUNT(*) AS machine_count FROM machines GROUP BY client_id")}
        monthly_total = sum(float(client["monthly_fee"] or 0) for client in clients)
        report_summary = [f"Clientes cadastrados: {len(clients)}", f"Máquinas cadastradas: {report_machine_total}"]
        if report_category == "Estatísticas da visão geral":
            report_title = "Relatório de estatísticas da visão geral"
            average_machines = report_machine_total / len(clients) if clients else 0
            with db() as conn:
                rep_allowed = current_user_allowed_client_ids(conn)
                rep_c_clause, rep_c_params = sql_client_filter("c.id", rep_allowed)
                rep_m_clause, rep_m_params = sql_client_filter("m.client_id", rep_allowed)
                rep_c_where = f" WHERE {rep_c_clause}" if rep_c_clause else ""
                rep_m_where = f" WHERE {rep_m_clause}" if rep_m_clause else ""
                overview_distribution = conn.execute(f"""SELECT machine_count AS machines_per_client, COUNT(*) AS clients
                    FROM (SELECT c.id, COUNT(m.id) AS machine_count FROM clients c
                    LEFT JOIN machines m ON m.client_id=c.id{rep_c_where} GROUP BY c.id)
                    GROUP BY machine_count ORDER BY machine_count""", rep_c_params).fetchall()
                overview_os_counts = conn.execute(f"""SELECT COALESCE(NULLIF(TRIM(m.operating_system),''),'Não informado') AS label,
                    COUNT(*) AS quantity FROM machines m{rep_m_where} GROUP BY COALESCE(NULLIF(TRIM(m.operating_system),''),'Não informado')
                    ORDER BY quantity DESC, label COLLATE NOCASE""", rep_m_params).fetchall()
                overview_access_counts = conn.execute(f"""SELECT COALESCE(NULLIF(TRIM(a.service_name),''),'Não informado') AS label,
                    COUNT(*) AS quantity FROM accesses a JOIN machines m ON m.id=a.machine_id{rep_m_where} GROUP BY COALESCE(NULLIF(TRIM(a.service_name),''),'Não informado')
                    ORDER BY quantity DESC, label COLLATE NOCASE""", rep_m_params).fetchall()
            overview_service_counts = {}
            for machine in all_report_machines:
                for service_name in (machine["services"] or "").split(","):
                    service_name = service_name.strip()
                    if service_name:
                        overview_service_counts[service_name] = overview_service_counts.get(service_name, 0) + 1
            distribution_rows = [[row["machines_per_client"], row["clients"]] for row in overview_distribution]
            os_rows = [[row["label"], row["quantity"]] for row in overview_os_counts]
            service_rows = [[name, count] for name, count in sorted(overview_service_counts.items(), key=lambda item: (-item[1], item[0].casefold()))]
            access_rows = [[row["label"], row["quantity"]] for row in overview_access_counts]
            access_total = sum(row["quantity"] for row in overview_access_counts)
            report_summary = [
                f"Clientes cadastrados: {len(clients)}",
                f"Máquinas cadastradas: {report_machine_total}",
                f"Média de máquinas por cliente: {average_machines:.1f}",
                f"Acessos cadastrados: {access_total}",
            ]
            report_sections = [
                {"title": "Distribuição de máquinas por cliente", "headers": ["Máquinas por cliente", "Quantidade de clientes"], "rows": distribution_rows or [[0, 0]], "chart": build_horizontal_bar_chart([(f"{row[0]} máquinas/cliente", row[1]) for row in distribution_rows]), "description": "Quantidade de clientes por faixa de número de máquinas, sem identificação individual."},
                {"title": "Sistemas operacionais", "headers": ["Sistema operacional", "Máquinas"], "rows": os_rows or [["Nenhum sistema cadastrado", 0]], "chart": build_horizontal_bar_chart(os_rows), "description": "Contagem de máquinas por sistema operacional."},
                {"title": "Serviços cadastrados", "headers": ["Serviço", "Ocorrências"], "rows": service_rows or [["Nenhum serviço cadastrado", 0]], "chart": build_horizontal_bar_chart(service_rows), "description": "Serviços declarados nos cadastros das máquinas."},
                {"title": "Acessos cadastrados", "headers": ["Tipo de acesso / serviço", "Acessos"], "rows": access_rows or [["Nenhum acesso cadastrado", 0]], "chart": build_horizontal_bar_chart(access_rows), "description": "Contagem de registros de acesso por tipo/serviço. Senhas não são consultadas nem incluídas."},
            ]
        elif report_category == "Geral":
            report_title = "Relatório geral de clientes"
            rows = [[company_label(client), client["name"], client["contract_type"] or "—", display_date(client["contract_expiration"]) or "—", client["sla"] or "—", str(machine_counts.get(client["id"], 0)), currency(client["monthly_fee"])] for client in clients]
            report_summary.append(f"Valor mensal contratado: {currency(monthly_total)}")
            report_sections = [{"title": "Resumo por cliente", "headers": ["Empresa", "Contato", "Contrato", "Vencimento", "SLA", "Máquinas", "Valor mensal"], "rows": rows}]
        elif report_category == "Máquinas":
            report_title = "Relatório geral de máquinas"
            machine_rows = [[f"{machine['client_company'] or machine['client_name']}", f"ID{machine['client_machine_number']:04d}", machine["name"], machine["ip_address"] or "—", machine["operating_system"] or "—", machine["services"] or "—", machine_virtualization_summary(machine), machine["notes"] or "—"] for machine in all_report_machines]
            report_sections = [{"title": "Máquinas de todos os clientes", "headers": ["Empresa", "ID", "Nome", "IP", "Sistema", "Serviços", "Virtualização", "Observações"], "rows": machine_rows}]
            if include_activities:
                activity_rows = []
                activities_by_machine = get_machine_activities_bulk(all_report_machines, activity_date_from, activity_date_to)
                for machine in all_report_machines:
                    for activity in activities_by_machine.get(machine["id"], []):
                        activity_rows.append([f"{machine['client_company'] or machine['client_name']}", f"ID{machine['client_machine_number']:04d}", machine["name"], display_date(activity["activity_date"]), activity["start_time"], activity["end_time"], activity["description"]])
                report_sections.append({"title": "Atividades das máquinas no período", "headers": ["Empresa", "ID", "Máquina", "Data", "Início", "Fim", "Descrição"], "rows": activity_rows})
        elif report_category == "Contratos":
            report_title = "Relatório de contratos"
            contract_rows = [[company_label(client), client["name"], client["contract_type"] or "—", display_date(client["contract_expiration"]) or "—", client["sla"] or "—"] for client in clients]
            report_sections = [{"title": "Contratos por cliente", "headers": ["Empresa", "Contato", "Tipo de contrato", "Vencimento", "SLA"], "rows": contract_rows}]
        else:
            st.caption("A projeção considera os dias restantes até o vencimento de cada contrato; sem vencimento, vai até 31/12 do ano corrente. Meses parciais são proporcionais aos dias e contratos vencidos têm projeção zero.")
            report_title = "Relatório de valores"
            projection_as_of = date.today()
            value_rows = []
            total_projection = 0.0
            for client in clients:
                projected, _, cutoff_label = project_contract_value(client["monthly_fee"], client["contract_expiration"], projection_as_of)
                total_projection += projected
                value_rows.append([company_label(client), client["name"], currency(client["monthly_fee"]), currency(projected), cutoff_label, client["payment_type"] or "—"])
            report_summary.append(f"Total mensal contratado: {currency(monthly_total)} · Projeção até vencimentos/fim do ano: {currency(total_projection)}")
            report_summary.append("Estimativa proporcional aos dias, do dia de emissão até o limite indicado para cada contrato; contratos vencidos têm projeção zero.")
            report_sections = [{"title": "Valores por cliente", "headers": ["Empresa", "Contato", "Valor mensal", "Projeção estimada", "Projetado até", "Forma de pagamento"], "rows": value_rows}]
        report_signature = json.dumps([report_scope, report_category, include_activities, activity_date_from, activity_date_to], ensure_ascii=False)
    else:
        if not clients:
            st.info("Cadastre ao menos um cliente para emitir um relatório individual.")
            report_signature = "individual-sem-clientes"
        else:
            client_labels = {f"{company_label(client)} · {client['name']} (#{client['id']})": client["id"] for client in clients}
            selected_client_label = st.selectbox("Cliente", list(client_labels))
            client_for_report = next(client for client in clients if client["id"] == client_labels[selected_client_label])
            individual_type = st.selectbox("Conteúdo", ["Contrato e valores", "Todas as máquinas", "Máquinas específicas", "Completo (contrato, valores e máquinas)", "Estatísticas de sistemas operacionais e serviços", "Somente atividades"])
            machine_content_types = ("Todas as máquinas", "Máquinas específicas", "Completo (contrato, valores e máquinas)")
            include_activities = individual_type == "Somente atividades"
            include_machine_accesses = False
            if individual_type in machine_content_types:
                include_activities = st.checkbox("Incluir atividades no relatório", value=True, key=f"individual_include_activities_{client_for_report['id']}_{individual_type}")
                if can_view_access_passwords():
                    include_machine_accesses = st.checkbox(
                        "Incluir acessos cadastrados das máquinas (senhas nunca são incluídas)",
                        value=False,
                        key=f"individual_include_accesses_{client_for_report['id']}_{individual_type}",
                    )
                else:
                    st.caption("A inclusão de dados de acesso exige perfil autorizado a visualizar acessos.")
            machine_related_report = individual_type in machine_content_types or individual_type in ("Estatísticas de sistemas operacionais e serviços", "Somente atividades")
            if machine_related_report:
                client_machine_total = get_machine_count(client_id=client_for_report["id"])
                client_machines = get_machines(limit=MAX_REPORT_MACHINE_ROWS + 1, client_id=client_for_report["id"])
                if client_machine_total > MAX_REPORT_MACHINE_ROWS:
                    report_limit_exceeded = True
                    st.warning(f"Este cliente possui {client_machine_total} máquinas; relatórios individuais com dados de máquinas são limitados a {MAX_REPORT_MACHINE_ROWS} registros por PDF.")
            if individual_type == "Máquinas específicas":
                machine_options = {f"ID{machine['client_machine_number']:04d} · {machine['name']} · {machine['operating_system'] or machine['category'] or 'Sistema não informado'}": machine["id"] for machine in client_machines}
                selected_labels = st.multiselect("Selecione uma ou mais máquinas", list(machine_options))
                selected_machine_ids = [machine_options[label] for label in selected_labels]
                client_machines = [machine for machine in client_machines if machine["id"] in selected_machine_ids]
            if include_activities:
                activity_date_from, activity_date_to, period_valid = show_activity_period("individual")
            report_title = f"Relatório de {company_label(client_for_report)} — {individual_type}"
            report_summary = [f"Cliente: {company_label(client_for_report)}", f"Contato: {client_for_report['name']}"]
            if individual_type in ("Contrato e valores", "Completo (contrato, valores e máquinas)"):
                st.caption("A projeção considera os dias restantes até o vencimento do contrato; sem vencimento, vai até 31/12 do ano corrente. Meses parciais são proporcionais aos dias e contratos vencidos têm projeção zero.")
                report_sections.append({"title": "Contrato", "headers": ["Tipo", "Vencimento", "SLA"], "rows": [[client_for_report["contract_type"] or "—", display_date(client_for_report["contract_expiration"]) or "—", client_for_report["sla"] or "—"]]})
                projected, _, cutoff_label = project_contract_value(client_for_report["monthly_fee"], client_for_report["contract_expiration"])
                report_sections.append({"title": "Valores", "headers": ["Valor mensal", "Projeção estimada", "Projetado até", "Forma de pagamento"], "rows": [[currency(client_for_report["monthly_fee"]), currency(projected), cutoff_label, client_for_report["payment_type"] or "—"]], "description": "Estimativa proporcional aos dias, do dia de emissão até o limite indicado; contratos vencidos têm projeção zero."})
            if individual_type in machine_content_types:
                machine_rows = [[f"ID{machine['client_machine_number']:04d}", machine["name"], machine["hostname"] or "—", machine["ip_address"] or "—", machine["operating_system"] or "—", machine["category"] or "—", machine["services"] or "—", machine_virtualization_summary(machine), machine["serial_number"] or "—", machine["notes"] or "—"] for machine in client_machines]
                report_sections.append({"title": "Máquinas selecionadas" if individual_type == "Máquinas específicas" else "Máquinas do cliente", "headers": ["ID", "Nome", "Hostname", "IP", "Sistema", "Tipo", "Serviços", "Virtualização", "Nº de série", "Observações"], "rows": machine_rows})
                if include_machine_accesses:
                    access_rows = build_machine_access_report_rows(client_machines)
                    report_sections.append({
                        "title": "Acessos cadastrados por máquina (senhas omitidas)",
                        "headers": ["ID", "Máquina", "Sistema / serviço", "Usuário", "Endereço / URL", "Observações"],
                        "rows": access_rows,
                        "description": "As senhas não são consultadas nem incluídas neste relatório.",
                    })
            elif individual_type == "Estatísticas de sistemas operacionais e serviços":
                report_summary.append(f"Máquinas analisadas: {len(client_machines)}")
                report_sections.extend(build_client_statistics_sections(client_machines))
            if include_activities:
                activity_rows = []
                activities_by_machine = get_machine_activities_bulk(client_machines, activity_date_from, activity_date_to)
                for machine in client_machines:
                    for activity in activities_by_machine.get(machine["id"], []):
                        activity_rows.append([f"ID{machine['client_machine_number']:04d}", machine["name"], display_date(activity["activity_date"]), activity["start_time"], activity["end_time"], activity["description"]])
                section_title = "Atividades do cliente no período" if individual_type == "Somente atividades" else "Atividades das máquinas no período"
                report_sections.append({"title": section_title, "headers": ["ID", "Máquina", "Data", "Início", "Fim", "Descrição"], "rows": activity_rows})
            report_signature = json.dumps([report_scope, client_for_report["id"], individual_type, selected_machine_ids, include_activities, include_machine_accesses, activity_date_from, activity_date_to], ensure_ascii=False)

    if include_activities:
        period_label = "Todas as datas" if not activity_date_from and not activity_date_to else f"{display_date(activity_date_from) or '...'} a {display_date(activity_date_to) or '...'}"
        report_summary.append(f"Período das atividades incluídas: {period_label}")

    effective_report_title = custom_report_title.strip() or report_title
    if custom_report_title.strip() and custom_report_title.strip() != report_title:
        report_summary.insert(0, f"Tipo de relatório: {report_title}")
    branding_signature = hashlib.sha256(report_logo_bytes).hexdigest() if report_logo_bytes else ""
    base_report_signature = json.dumps([report_signature, effective_report_title, report_company_name, branding_signature], ensure_ascii=False)
    report_signature = base_report_signature
    if st.session_state.get("report_signature") != report_signature:
        st.session_state.pop("report_pdf", None)
        st.session_state["report_signature"] = report_signature
    if not period_valid:
        st.session_state.pop("report_pdf", None)
    if report_limit_exceeded:
        st.session_state.pop("report_pdf", None)
        st.warning("Reduza o escopo do relatório para gerar o PDF; nenhuma exportação parcial será criada.")
    if st.button("Gerar relatório PDF", type="primary", key="generate_report_pdf", disabled=(not period_valid or report_limit_exceeded)):
        try:
            pdf_bytes = build_report_artifacts(effective_report_title, report_summary, report_sections, report_company_name, report_logo_bytes)
            safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", effective_report_title).strip("_").lower() or "relatorio"
            st.session_state.report_pdf = pdf_bytes
            st.session_state.report_filename = f"{safe_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            details = {"scope": "general" if report_scope.startswith("Geral") else "individual", "title": effective_report_title, "client_id": client_for_report["id"] if client_for_report else None, "machine_count": sum(len(section["rows"]) for section in report_sections if "Máquinas" in section["title"]), "activity_count": sum(len(section["rows"]) for section in report_sections if "Atividades" in section["title"]), "access_count": sum(len(section["rows"]) for section in report_sections if section["title"].startswith("Acessos cadastrados por máquina")), "accesses_included": include_machine_accesses, "activity_date_from": activity_date_from, "activity_date_to": activity_date_to}
            audit_event("GENERATE_REPORT", "report", effective_report_title, details)
        except Exception as exc:
            st.error(f"Não foi possível gerar o relatório: {exc}")
    if st.session_state.get("report_pdf"):
        st.download_button("Baixar relatório PDF", data=st.session_state.report_pdf, file_name=st.session_state.report_filename, mime="application/pdf", key="download_report_pdf")

elif page == "Visualizar clientes":
    if not can_access_module("clients"):
        st.error("Você não tem permissão para visualizar clientes.")
        st.stop()
    st.subheader("Clientes cadastrados")
    if not clients:
        st.info("Nenhum cliente cadastrado.")
    for client in clients:
        with st.expander(f"{company_label(client)} — {client['name']}"):
            st.write(f"**Empresa:** {client['company'] or '—'}")
            st.write(f"**Contato:** {client['name']} · {client['email'] or '—'} · {client['phone'] or '—'}")
            if client["document_number"]:
                st.write(f"**Documento:** {client['document_type']} {format_document(client['document_number'], client['document_type'])}")
            st.write(f"**Contrato:** {client['contract_type'] or '—'} · vencimento {display_date(client['contract_expiration']) or '—'} · SLA {client['sla'] or '—'}")
            due_day_label = f"dia {int(client['invoice_due_day']):02d}" if client["invoice_due_day"] else "não configurado"
            st.write(f"**Vencimento mensal da fatura:** {due_day_label}")
            emails = get_client_emails(client["id"])
            if emails:
                st.write("**E-mails adicionais:** " + " · ".join(f"{e['description']}: {e['email']}" for e in emails))
            try:
                shown_domains = json.loads(client["client_domains"] or "[]")
            except (TypeError, json.JSONDecodeError):
                shown_domains = []
            st.write("**Domínios para triagem de chamados:** " + (", ".join(shown_domains) if shown_domains else "—"))
            invoice_key = f"view_client_invoice_{client['id']}"
            if st.button("Visualizar dados para emissão de notas" if not st.session_state.get(invoice_key) else "Ocultar dados para emissão de notas", key=f"toggle_invoice_{client['id']}"):
                st.session_state[invoice_key] = not st.session_state.get(invoice_key, False)
            if st.session_state.get(invoice_key):
                st.markdown("**Dados para emissão de notas fiscais**")
                st.write(f"**Nome / razão social:** {client['invoice_name'] or '—'}")
                invoice_doc = format_document(client["invoice_document"] or "")
                st.write(f"**CPF/CNPJ:** {invoice_doc or '—'}")
                st.write(f"**E-mail para envio:** {client['invoice_email'] or '—'}")
                st.write(f"**Inscrição municipal:** {client['invoice_municipal_registration'] or '—'}")
                st.write(f"**Código do serviço (NFS-e):** {client['invoice_service_code'] or '—'}")
                st.write(f"**Instruções complementares:** {client['invoice_notes'] or '—'}")
            notes_key = f"view_client_notes_{client['id']}"
            if st.button("Visualizar observações" if not st.session_state.get(notes_key) else "Ocultar observações", key=f"toggle_client_notes_{client['id']}"):
                st.session_state[notes_key] = not st.session_state.get(notes_key, False)
            if st.session_state.get(notes_key):
                st.caption(f"Observações ({len(client['notes'] or '')}/{MAX_NOTES})")
                st.write(client["notes"] or "Nenhuma observação cadastrada.")

elif page == "Cadastrar clientes":
    if not can_edit_module("clients"):
        st.error("Você não tem permissão para cadastrar ou editar clientes.")
        st.stop()
    st.subheader("Cadastrar cliente")
    active_edit = st.session_state.get("active_record_edit")
    new_target = ("new_client", 0)
    if active_edit == new_target:
        st.caption("Novo cadastro de cliente")
    elif st.button("Cadastrar/Editar", key="open_new_client", type="primary", disabled=active_edit is not None):
        if acquire_ui_record_lock("client", "__new__"):
            st.session_state["active_record_edit"] = new_target
            st.rerun()
    elif active_edit is not None:
        st.caption("Finalize ou cancele a edição atual antes de iniciar outro cadastro.")
    if active_edit == new_target:
        new_client_lock_owned = ui_record_lock_owned("client", "__new__")
        if not new_client_lock_owned:
            st.error("O bloqueio global do cadastro expirou ou foi perdido. Cancele e abra o formulário novamente.")
        with st.form("new_client", clear_on_submit=True):
            c1, c2 = st.columns(2)
            name = c1.text_input("Nome do contato *")
            company = c2.text_input("Empresa")
            c3, c4 = st.columns(2)
            email = c3.text_input("E-mail principal")
            phone = c4.text_input("Telefone")
            c5, c6 = st.columns(2)
            doc_type = c5.selectbox("Tipo de documento", ["", "CPF", "CNPJ"], format_func=lambda x: x or "Selecione")
            doc_number = c6.text_input("Número do CPF/CNPJ", placeholder="CPF: 000.000.000-00 · CNPJ: 00.000.000/0000-00", help="O sistema valida os dígitos verificadores e salva apenas os caracteres do documento.")
            st.markdown("**E-mails adicionais**")
            st.caption("Adicione vários endereços e identifique cada um, por exemplo: Financeiro, Técnico, Gerência.")
            extra_emails = st.data_editor(pd.DataFrame([{"Descrição": "", "E-mail": ""}]), num_rows="dynamic", width="stretch", hide_index=True, key="new_client_emails", column_config={"Descrição": st.column_config.TextColumn("Descrição", help="Ex.: Financeiro, Técnico, Gerência"), "E-mail": st.column_config.TextColumn("E-mail")})
            client_domains_input = st.text_area("Domínios do cliente para triagem automática de chamados", height=75, placeholder="exemplo.com.br\nsubsidiaria.exemplo.com.br", help="Separe por linha, vírgula ou ponto e vírgula. Um remetente só será associado quando corresponder a um único cliente.")
            st.markdown("**Preferências de aviso ao cliente sobre chamados**")
            client_ticket_channels = st.multiselect("Canais preferidos para avisos opcionais", ["E-mail", "Telegram"], default=[], key="new_client_ticket_channels")
            client_ticket_telegram_id = st.text_input("ID numérico do chat Telegram do cliente", help="Pode ser um chat individual ou grupo autorizado do cliente.")

            st.markdown("**Contrato, SLA e cobrança**")
            c1, c2, c3 = st.columns(3)
            contract_type = c1.selectbox("Tipo de contrato", ["", "Mensal", "Anual", "Por demanda", "Prazo determinado", "Outro"], format_func=lambda x: x or "Selecione")
            contract_expiration = c2.text_input("Vencimento do contrato", placeholder="DD/MM/AAAA", help="Data válida será salva no banco como AAAA-MM-DD.")
            monthly_fee = c3.number_input("Valor mensal (R$)", min_value=0.0, value=0.0, step=50.0, format="%.2f")
            c4, c5 = st.columns(2)
            sla = c4.text_input("SLA", placeholder="Ex.: atendimento em até 4 horas úteis")
            payment_type = c5.selectbox("Tipo de pagamento", ["", *get_financial_payment_methods()], format_func=lambda x: x or "Selecione")
            due_day_options = [None, *range(1, 32)]
            invoice_due_day = st.selectbox("Dia fixo mensal de vencimento da fatura", due_day_options, index=0, format_func=lambda x: "Não configurado" if x is None else f"Dia {x:02d}", help="Os alertas para emitir fatura/nota começam sete dias antes do vencimento.")

            st.markdown("**Dados para notas fiscais**")
            c1, c2 = st.columns(2)
            invoice_name = c1.text_input("Nome / razão social para a nota")
            invoice_document = c2.text_input("CPF/CNPJ para a nota", placeholder="000.000.000-00 ou 00.000.000/0000-00")
            c3, c4 = st.columns(2)
            invoice_email = c3.text_input("E-mail para envio da nota")
            invoice_municipal_registration = c4.text_input("Inscrição municipal do tomador")
            invoice_service_code = st.text_input("Código do serviço (NFS-e)")
            invoice_notes = st.text_area("Instruções / dados complementares para emissão", max_chars=MAX_NOTES, height=90)
            notes = st.text_area("Observações", max_chars=MAX_NOTES, height=130, help="Até 5.000 caracteres.")
            add_col, cancel_col = st.columns(2)
            submitted = add_col.form_submit_button("Adicionar cliente", type="primary", width="stretch", disabled=not new_client_lock_owned)
            cancel_new = cancel_col.form_submit_button("Cancelar", width="stretch")
            if cancel_new:
                release_ui_record_lock("client", "__new__")
                st.session_state.pop("active_record_edit", None)
                st.rerun()
            if submitted and ui_record_lock_owned("client", "__new__", renew=False):
                if not name.strip():
                    st.error("Informe o nome do contato.")
                elif doc_number.strip() and not doc_type:
                    st.error("Selecione se o documento informado é CPF ou CNPJ.")
                else:
                    try:
                        document_normalized = normalize_document(doc_number, doc_type) if doc_number.strip() else ""
                        invoice_type = infer_document_type(invoice_document)
                        invoice_document_normalized = normalize_document(invoice_document, invoice_type) if invoice_document.strip() else ""
                        expiration_normalized = normalize_date(contract_expiration)
                        client_domains_json = json.dumps(normalize_client_domains(client_domains_input), ensure_ascii=False)
                        if "Telegram" in client_ticket_channels and not re.fullmatch(r"-?[0-9]{1,32}", client_ticket_telegram_id.strip()):
                            raise ValueError("Informe um ID numérico válido para o chat Telegram do cliente.")
                    except ValueError as exc:
                        st.error(str(exc))
                    else:
                        with db() as conn:
                            cursor = conn.execute("""INSERT INTO clients(name,company,email,phone,document_type,document_number,contract_type,contract_expiration,sla,monthly_fee,payment_type,invoice_name,invoice_document,invoice_email,invoice_municipal_registration,invoice_service_code,invoice_notes,invoice_due_day,client_domains,ticket_notify_channels,ticket_telegram_chat_id,notes,created_at)
                                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (name.strip(), company.strip(), email.strip(), phone.strip(), doc_type if document_normalized else "", document_normalized, contract_type, expiration_normalized, sla.strip(), monthly_fee, payment_type, invoice_name.strip(), invoice_document_normalized, invoice_email.strip(), invoice_municipal_registration.strip(), invoice_service_code.strip(), clean_notes(invoice_notes), invoice_due_day, client_domains_json, json.dumps(client_ticket_channels, ensure_ascii=False), client_ticket_telegram_id.strip(), clean_notes(notes), now()))
                            save_client_emails(conn, cursor.lastrowid, extra_emails.to_dict("records"))
                        create_permission_alert("clients", f"client-created:{cursor.lastrowid}", "Novo cliente cadastrado", f"Um novo cadastro de cliente (#{cursor.lastrowid}) está disponível para conferência.", "Visualizar clientes")
                        audit_event("CREATE", "client", cursor.lastrowid, {"company": company.strip(), "contact": name.strip()})
                        st.session_state.pop("active_record_edit", None)
                        st.success("Cliente cadastrado.")
                        release_ui_record_lock("client", "__new__")
                        st.rerun()
            elif submitted:
                st.error("O bloqueio global do cadastro expirou. Nenhuma alteração foi salva; cancele e abra o formulário novamente.")
    st.divider()
    st.subheader("Clientes cadastrados")
    active_edit = st.session_state.get("active_record_edit")
    for client in clients:
        with st.expander(f"{client['name']}" + (f" — {client['company']}" if client['company'] else "")):
            client_edit_target = ("client", client["id"])
            if active_edit != client_edit_target:
                if st.button("Editar cliente", key=f"open_edit_client_{client['id']}", disabled=active_edit is not None):
                    if acquire_ui_record_lock("client", client["id"]):
                        st.session_state["active_record_edit"] = client_edit_target
                        st.rerun()
                if active_edit is not None:
                    st.caption("Finalize ou cancele a edição atual antes de editar outro registro.")
                continue
            if st.button("Cancelar edição do cliente", key=f"cancel_edit_client_{client['id']}"):
                release_ui_record_lock("client", client["id"])
                st.session_state.pop("active_record_edit", None)
                st.rerun()
            client_lock_owned = ui_record_lock_owned("client", client["id"])
            if not client_lock_owned:
                st.error("Seu bloqueio global de edição expirou ou pertence a outra sessão. Nenhuma gravação será aceita; cancele e reabra o registro.")
            existing_emails = get_client_emails(client["id"])
            email_rows = [{"Descrição": row["description"], "E-mail": row["email"]} for row in existing_emails] or [{"Descrição": "", "E-mail": ""}]
            with st.form(f"edit_client_{client['id']}"):
                c1, c2 = st.columns(2)
                n = c1.text_input("Nome do contato", client["name"])
                co = c2.text_input("Empresa", client["company"])
                c3, c4 = st.columns(2)
                em = c3.text_input("E-mail principal", client["email"])
                ph = c4.text_input("Telefone", client["phone"])
                c5, c6 = st.columns(2)
                document_types = ["", "CPF", "CNPJ"]
                dt = c5.selectbox("Tipo de documento", document_types, index=document_types.index(client["document_type"] or "") if (client["document_type"] or "") in document_types else 0)
                dn = c6.text_input("Número do CPF/CNPJ", format_document(client["document_number"] or "", client["document_type"] or ""), placeholder="CPF: 000.000.000-00 · CNPJ: 00.000.000/0000-00", help="Validado e salvo sem pontuação.")
                st.markdown("**E-mails adicionais**")
                emails_edit = st.data_editor(pd.DataFrame(email_rows), num_rows="dynamic", width="stretch", hide_index=True, key=f"edit_client_emails_{client['id']}", column_config={"Descrição": st.column_config.TextColumn("Descrição", help="Ex.: Financeiro, Técnico, Gerência"), "E-mail": st.column_config.TextColumn("E-mail")})
                try:
                    current_domains = json.loads(client["client_domains"] or "[]")
                except (TypeError, json.JSONDecodeError):
                    current_domains = []
                client_domains_edit = st.text_area("Domínios do cliente para triagem automática de chamados", value="\n".join(current_domains), height=75, key=f"client_domains_{client['id']}", help="Separe por linha, vírgula ou ponto e vírgula. Domínios duplicados entre clientes geram chamado sem categorização.")
                try:
                    current_ticket_channels = json.loads(client["ticket_notify_channels"] or "[]")
                except (TypeError, json.JSONDecodeError):
                    current_ticket_channels = []
                current_ticket_channels = [channel for channel in current_ticket_channels if channel in ("E-mail", "Telegram")] if isinstance(current_ticket_channels, list) else []
                st.markdown("**Preferências de aviso ao cliente sobre chamados**")
                ticket_channels_edit = st.multiselect("Canais preferidos para avisos opcionais", ["E-mail", "Telegram"], default=current_ticket_channels, key=f"client_ticket_channels_{client['id']}")
                ticket_telegram_id_edit = st.text_input("ID numérico do chat Telegram do cliente", value=client["ticket_telegram_chat_id"] or "", key=f"client_ticket_telegram_id_{client['id']}")

                st.markdown("**Contrato, SLA e cobrança**")
                c1, c2, c3 = st.columns(3)
                contract_options = ["", "Mensal", "Anual", "Por demanda", "Prazo determinado", "Outro"]
                ct = c1.selectbox("Tipo de contrato", contract_options, index=contract_options.index(client["contract_type"] or "") if (client["contract_type"] or "") in contract_options else 0)
                ce = c2.text_input("Vencimento do contrato", display_date(client["contract_expiration"] or ""), placeholder="DD/MM/AAAA", help="Data válida será salva no banco como AAAA-MM-DD.")
                mf = c3.number_input("Valor mensal (R$)", min_value=0.0, value=float(client["monthly_fee"] or 0), step=50.0, format="%.2f")
                c4, c5 = st.columns(2)
                sl = c4.text_input("SLA", client["sla"] or "")
                payment_options = ["", *get_financial_payment_methods()]
                if client["payment_type"] and client["payment_type"] not in payment_options:
                    payment_options.append(client["payment_type"])
                pt = c5.selectbox("Tipo de pagamento", payment_options, index=payment_options.index(client["payment_type"] or "") if (client["payment_type"] or "") in payment_options else 0)
                due_day_options = [None, *range(1, 32)]
                current_due_day = client["invoice_due_day"]
                due_day_index = due_day_options.index(int(current_due_day)) if current_due_day and int(current_due_day) in due_day_options else 0
                dday = st.selectbox("Dia fixo mensal de vencimento da fatura", due_day_options, index=due_day_index, format_func=lambda x: "Não configurado" if x is None else f"Dia {x:02d}", help="Os alertas para emitir fatura/nota começam sete dias antes do vencimento.")

                st.markdown("**Dados para notas fiscais**")
                c1, c2 = st.columns(2)
                iname = c1.text_input("Nome / razão social para a nota", client["invoice_name"] or "")
                idoc = c2.text_input("CPF/CNPJ para a nota", format_document(client["invoice_document"] or ""), placeholder="000.000.000-00 ou 00.000.000/0000-00")
                c3, c4 = st.columns(2)
                iemail = c3.text_input("E-mail para envio da nota", client["invoice_email"] or "")
                imr = c4.text_input("Inscrição municipal do tomador", client["invoice_municipal_registration"] or "")
                isc = st.text_input("Código do serviço (NFS-e)", client["invoice_service_code"] or "")
                ino = st.text_area("Instruções / dados complementares para emissão", client["invoice_notes"] or "", max_chars=MAX_NOTES, height=80)
                no = st.text_area("Observações", client["notes"], max_chars=MAX_NOTES, height=120)
                u, d = st.columns(2)
                save = u.form_submit_button("Salvar alterações", type="primary", disabled=not client_lock_owned)
                delete = d.form_submit_button("Excluir cliente", help="A exclusão também remove as máquinas e acessos vinculados.", disabled=not client_lock_owned) if can_delete("clients") else False
                if save and ui_record_lock_owned("client", client["id"], renew=False):
                    if dn.strip() and not dt:
                        st.error("Selecione se o documento informado é CPF ou CNPJ.")
                    else:
                        try:
                            document_normalized = normalize_document(dn, dt) if dn.strip() else ""
                            invoice_type = infer_document_type(idoc)
                            invoice_document_normalized = normalize_document(idoc, invoice_type) if idoc.strip() else ""
                            expiration_normalized = normalize_date(ce)
                            client_domains_json = json.dumps(normalize_client_domains(client_domains_edit), ensure_ascii=False)
                            if "Telegram" in ticket_channels_edit and not re.fullmatch(r"-?[0-9]{1,32}", ticket_telegram_id_edit.strip()):
                                raise ValueError("Informe um ID numérico válido para o chat Telegram do cliente.")
                        except ValueError as exc:
                            st.error(str(exc))
                        else:
                            with db() as conn:
                                conn.execute("""UPDATE clients SET name=?,company=?,email=?,phone=?,document_type=?,document_number=?,contract_type=?,contract_expiration=?,sla=?,monthly_fee=?,payment_type=?,invoice_name=?,invoice_document=?,invoice_email=?,invoice_municipal_registration=?,invoice_service_code=?,invoice_notes=?,invoice_due_day=?,client_domains=?,ticket_notify_channels=?,ticket_telegram_chat_id=?,notes=? WHERE id=?""", (n.strip(), co.strip(), em.strip(), ph.strip(), dt if document_normalized else "", document_normalized, ct, expiration_normalized, sl.strip(), mf, pt, iname.strip(), invoice_document_normalized, iemail.strip(), imr.strip(), isc.strip(), clean_notes(ino), dday, client_domains_json, json.dumps(ticket_channels_edit, ensure_ascii=False), ticket_telegram_id_edit.strip(), clean_notes(no), client["id"]))
                                save_client_emails(conn, client["id"], emails_edit.to_dict("records"))
                            audit_event("UPDATE", "client", client["id"], {"company": co.strip(), "contact": n.strip()})
                            st.session_state.pop("active_record_edit", None)
                            st.success("Cliente atualizado.")
                            release_ui_record_lock("client", client["id"])
                            st.rerun()
                elif save:
                    st.error("O bloqueio global expirou. Nenhuma alteração foi salva; cancele e reabra o registro.")
                if delete and ui_record_lock_owned("client", client["id"], renew=False):
                    with db() as conn:
                        conn.execute("DELETE FROM clients WHERE id=?", (client["id"],))
                    audit_event("DELETE", "client", client["id"], {"company": client["company"], "contact": client["name"]})
                    st.session_state.pop("active_record_edit", None)
                    st.success("Cliente e registros vinculados excluídos.")
                    release_ui_record_lock("client", client["id"])
                    st.rerun()
                elif delete:
                    st.error("O bloqueio global expirou. Nenhuma exclusão foi feita; cancele e reabra o registro.")
            if client["notes"]:
                st.caption(f"Observações ({len(client['notes'])}/{MAX_NOTES})")

elif page == "Visualizar máquinas":
    if not can_access_module("machines"):
        st.error("Você não tem permissão para visualizar máquinas.")
        st.stop()
    st.subheader("Máquinas cadastradas")
    companies = get_companies()
    selected_company = st.selectbox("Filtrar por empresa", ["Todas as empresas", *companies], key="machine_view_company_filter") if companies else "Todas as empresas"
    total_view_machines = get_machine_count(selected_company)
    view_page_size, view_page_number = machine_pagination_controls(total_view_machines, "machine_view")
    view_machines = get_machines(selected_company, limit=view_page_size, offset=(view_page_number - 1) * view_page_size)
    view_activities = get_machine_activities_bulk(view_machines)
    if not view_machines:
        st.info("Nenhuma máquina cadastrada para esta empresa.")
    for machine in view_machines:
        with st.expander(f"{machine['client_company'] or machine['client_name']} · {machine['name']} · ID{machine['client_machine_number']:04d}"):
            st.write(f"**Hostname:** {machine['hostname'] or '—'} · **Tipo:** {machine['category'] or '—'}")
            st.write(f"**Sistema:** {machine['operating_system'] or '—'} · **IP:** {machine['ip_address'] or '—'} · **Série:** {machine['serial_number'] or '—'}")
            if machine["virtualization_role"] == "Virtualizador":
                st.write(f"**Virtualização:** Virtualizador · {machine['virtualization_platform'] or 'Plataforma não informada'}")
                hosted_vms = machine.get("hosted_vms", [])
                st.write("**VMs hospedadas:** " + (", ".join(f"{vm['name']} (ID{vm['client_machine_number']:04d})" for vm in hosted_vms) if hosted_vms else "Nenhuma VM vinculada"))
            elif machine["virtualization_role"] == "VM":
                host_label = f"{machine['virtualization_host_name']} (ID{machine['virtualization_host_number']:04d})" if machine["virtualization_host_name"] else "Não selecionado"
                st.write(f"**Virtualização:** VM · **Virtualizador:** {host_label}")
            st.write(f"**Serviços:** {machine['services'] or '—'}")
            notes_key = f"view_machine_notes_{machine['id']}"
            if st.button("Visualizar observações" if not st.session_state.get(notes_key) else "Ocultar observações", key=f"toggle_machine_notes_{machine['id']}"):
                st.session_state[notes_key] = not st.session_state.get(notes_key, False)
            if st.session_state.get(notes_key):
                st.caption(f"Observações ({len(machine['notes'] or '')}/{MAX_NOTES})")
                st.write(machine["notes"] or "Nenhuma observação cadastrada.")
            activities = view_activities.get(machine["id"], [])
            st.markdown(f"**Atividades registradas ({len(activities)})**")
            if activities:
                st.dataframe([{"Data": display_date(row["activity_date"]), "Início": row["start_time"], "Fim": row["end_time"], "Descrição": row["description"]} for row in activities], width="stretch", hide_index=True)
            else:
                st.caption("Nenhuma atividade cadastrada.")

elif page == "Cadastrar máquinas":
    if not can_edit_module("machines"):
        st.error("Você não tem permissão para cadastrar ou editar máquinas.")
        st.stop()
    st.subheader("Cadastrar máquina")
    active_edit = st.session_state.get("active_record_edit")
    new_target = ("new_machine", 0)
    if active_edit == new_target:
        st.caption("Novo cadastro de máquina")
    elif st.button("Cadastrar", key="open_new_machine", type="primary", disabled=active_edit is not None or not clients):
        if acquire_ui_record_lock("machine", "__new__"):
            st.session_state["active_record_edit"] = new_target
            st.rerun()
    elif active_edit is not None:
        st.caption("Finalize ou cancele a edição atual antes de iniciar outro cadastro.")
    if not clients:
        st.info("Cadastre um cliente antes de adicionar máquinas.")
    elif active_edit == new_target:
            new_machine_lock_owned = ui_record_lock_owned("machine", "__new__")
            if not new_machine_lock_owned:
                st.error("O bloqueio global do cadastro expirou ou foi perdido. Cancele e abra o formulário novamente.")
            owner_label = st.selectbox("Empresa / cliente *", list(client_map), key="new_machine_owner")
            new_client_id = client_map[owner_label]
            category_options = ["Servidor", "Desktop", "Notebook", "Firewall", "Roteador", "NAS/Storage", "Máquina virtual", "Outro"]
            category = st.selectbox("Tipo", category_options, key="new_machine_category")
            virtualization_role_choice = st.selectbox("Classificação de virtualização", ["Nenhuma", "Virtualizador", "VM"], disabled=category != "Servidor", help="Disponível quando o tipo da máquina é Servidor.", key="new_machine_virtualization_role")
            virtualization_role = virtualization_role_choice if category == "Servidor" and virtualization_role_choice != "Nenhuma" else ""
            virtualization_platform = ""
            virtualization_host_id = None
            selected_vm_ids = []
            if virtualization_role == "Virtualizador":
                virtualization_platform = st.selectbox("Software de virtualização *", ["Hyper-V", "ProxMoX", "VMWare", "Xen", "VirtuaBox", "KVM", "Nutanix"], key="new_machine_virtualization_platform")
                vm_candidates = get_virtualization_candidates(new_client_id, "VM")
                vm_labels = {f"ID{vm['client_machine_number']:04d} · {vm['name']}": vm["id"] for vm in vm_candidates}
                selected_vm_labels = st.multiselect("VMs deste cliente hospedadas neste virtualizador", list(vm_labels), help="Selecione máquinas do mesmo cliente já classificadas como VM.", key=f"new_machine_hosted_vms_{new_client_id}")
                selected_vm_ids = [vm_labels[label] for label in selected_vm_labels]
            elif virtualization_role == "VM":
                host_candidates = get_virtualization_candidates(new_client_id, "Virtualizador")
                host_labels = {f"ID{host['client_machine_number']:04d} · {host['name']}": host["id"] for host in host_candidates}
                selected_host_label = st.selectbox("Servidor de virtualização *", ["Selecione um virtualizador", *host_labels], key=f"new_machine_vm_host_{new_client_id}")
                virtualization_host_id = host_labels.get(selected_host_label)
                if not host_candidates:
                    st.info("Cadastre primeiro um servidor do mesmo cliente como Virtualizador para poder associar esta VM.")
            new_mon_mode = st.selectbox(
                "Monitoramento da máquina",
                list(MONITORING_MODES),
                format_func=lambda m: MONITORING_MODE_LABELS[m],
                key=f"new_machine_mon_mode_{new_client_id}",
            )
            new_mon_interval = DEFAULT_INTERVAL_SECONDS
            new_mon_is_collector = False
            new_mon_collector_id = None
            new_mon_snmp_ver = "v2c"
            new_mon_mib_ids: list[int] = []
            if new_mon_mode == "agent":
                mc1, mc2 = st.columns([1.6, 2.4])
                new_mon_interval = mc1.selectbox(
                    "Intervalo do agente",
                    list(AGENT_INTERVAL_OPTIONS),
                    index=list(AGENT_INTERVAL_OPTIONS).index(DEFAULT_INTERVAL_SECONDS),
                    format_func=lambda s: AGENT_INTERVAL_LABELS[s],
                    key=f"new_machine_mon_int_{new_client_id}",
                )
                new_mon_is_collector = mc2.checkbox(
                    "Este agente também atua como coletor SNMP (pode coletar várias máquinas)",
                    value=False,
                    key=f"new_machine_mon_coll_{new_client_id}",
                )
            elif new_mon_mode == "snmp":
                with db() as conn:
                    collectors_new = list_snmp_collector_agents(conn, client_id=new_client_id)
                    mib_list_new = list_mib_profiles(conn)
                if not collectors_new:
                    st.warning("Nenhum agente coletor SNMP ativo encontrado para este cliente. Habilite primeiro uma máquina como Agente + Coletor SNMP.")
                else:
                    coll_map_new = {
                        f"ID{int(c['client_machine_number']):04d} · {c['machine_name']} ({c['snmp_machines_count']} máq. SNMP)": int(c["machine_id"])
                        for c in collectors_new
                    }
                    sc1, sc2 = st.columns([2.2, 1.2])
                    new_mon_collector_id = coll_map_new[sc1.selectbox("Agente coletor SNMP responsável *", list(coll_map_new), key=f"new_machine_snmp_coll_{new_client_id}")]
                    new_mon_snmp_ver = sc2.selectbox("Versão SNMP", list(SNMP_VERSIONS), index=1, key=f"new_machine_snmp_ver_{new_client_id}")
                    if mib_list_new:
                        mib_map_new = {f"{p['name']} ({p['vendor'] or 'Genérico'})": int(p["id"]) for p in mib_list_new}
                        sel_mibs_new = st.multiselect("Perfis de MIB específicos (opcionais)", list(mib_map_new), key=f"new_machine_snmp_mibs_{new_client_id}")
                        new_mon_mib_ids = [mib_map_new[l] for l in sel_mibs_new]
            with st.form("new_machine", clear_on_submit=True):
                c1, c2 = st.columns(2)
                name = c1.text_input("Nome/apelido da máquina *")
                hostname = c2.text_input("Hostname")
                operating_system = st.text_input("Sistema operacional / versão")
                c5, c6 = st.columns(2)
                ip = c5.text_input("Endereço IP", placeholder="IPv4 ou IPv6", help="Aceita IPv4 e IPv6. Nomes de host e redes CIDR não são aceitos neste campo.")
                serial = c6.text_input("Número de série")
                services = st.text_input("Serviços instalados (separados por vírgula)", help="Ex.: banco de dados, VPN, ERP, backup")
                new_snmp_host = ""
                new_snmp_port = 161
                new_snmp_comm = ""
                new_snmp_v3_user = ""
                new_snmp_v3_lvl = "authPriv"
                new_snmp_v3_ap = "SHA256"
                new_snmp_v3_apass = ""
                new_snmp_v3_pp = "AES"
                new_snmp_v3_ppass = ""
                if new_mon_mode == "snmp":
                    st.markdown("**Credenciais SNMP (armazenadas criptografadas com Fernet e enviadas cifradas ao coletor)**")
                    sf1, sf2 = st.columns([2.2, 1])
                    new_snmp_host = sf1.text_input("IP/Host SNMP (vazio = usa o Endereço IP da máquina)")
                    new_snmp_port = sf2.number_input("Porta UDP SNMP", 1, 65535, 161)
                    if new_mon_snmp_ver in ("v1", "v2c"):
                        new_snmp_comm = st.text_input("Community SNMP *", type="password")
                    else:
                        v1c, v2c_col = st.columns(2)
                        new_snmp_v3_user = v1c.text_input("Usuário SNMP v3 *")
                        new_snmp_v3_lvl = v2c_col.selectbox("Nível de segurança v3", list(SNMP_V3_SECURITY_LEVELS), index=2)
                        va1, va2 = st.columns(2)
                        new_snmp_v3_ap = va1.selectbox("Protocolo auth v3", list(SNMP_V3_AUTH_PROTOCOLS), index=2)
                        new_snmp_v3_apass = va2.text_input("Senha auth v3", type="password")
                        vp1, vp2 = st.columns(2)
                        new_snmp_v3_pp = vp1.selectbox("Protocolo privacidade v3", list(SNMP_V3_PRIV_PROTOCOLS), index=1)
                        new_snmp_v3_ppass = vp2.text_input("Senha privacidade v3", type="password")
                notes = st.text_area("Observações", max_chars=MAX_NOTES, height=130)
                add_col, cancel_col = st.columns(2)
                submitted = add_col.form_submit_button("Adicionar máquina", type="primary", width="stretch", disabled=not new_machine_lock_owned)
                cancel_new = cancel_col.form_submit_button("Cancelar", width="stretch")
                if cancel_new:
                    release_ui_record_lock("machine", "__new__")
                    st.session_state.pop("active_record_edit", None)
                    st.rerun()
                if submitted and ui_record_lock_owned("machine", "__new__", renew=False):
                    if not name.strip():
                        st.error("Informe o nome da máquina.")
                    elif virtualization_role == "VM" and not virtualization_host_id:
                        st.error("Selecione um servidor de virtualização existente do mesmo cliente antes de cadastrar a VM.")
                    else:
                        try:
                            ip_normalized = normalize_ip(ip)
                        except ValueError as exc:
                            st.error(str(exc))
                        else:
                            try:
                                with db() as conn:
                                    conn.execute("BEGIN IMMEDIATE")
                                    client_id = new_client_id
                                    if virtualization_role == "VM" and not conn.execute("SELECT 1 FROM machines WHERE id=? AND client_id=? AND virtualization_role='Virtualizador'", (virtualization_host_id, client_id)).fetchone():
                                        raise ValueError("O virtualizador selecionado não pertence mais a este cliente ou não está marcado como Virtualizador.")
                                    machine_number = next_machine_number(conn, client_id)
                                    cursor = conn.execute("INSERT INTO machines(client_id,client_machine_number,name,hostname,category,operating_system,ip_address,serial_number,services,notes,virtualization_role,virtualization_platform,virtualization_host_id,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (client_id, machine_number, name.strip(), hostname.strip(), category, operating_system.strip(), ip_normalized, serial.strip(), services.strip(), clean_notes(notes), virtualization_role, virtualization_platform, virtualization_host_id, now()))
                                    machine_id = cursor.lastrowid
                                    if virtualization_role == "Virtualizador":
                                        for vm_id in selected_vm_ids:
                                            updated = conn.execute("UPDATE machines SET virtualization_host_id=? WHERE id=? AND client_id=? AND virtualization_role='VM'", (machine_id, vm_id, client_id))
                                            if updated.rowcount != 1:
                                                raise ValueError("Uma das máquinas selecionadas deixou de ser uma VM deste cliente. Atualize a tela e tente novamente.")
                                    mon_res = configure_machine_monitoring(
                                        conn,
                                        machine_id,
                                        monitoring_mode=new_mon_mode,
                                        fernet=get_fernet(),
                                        is_snmp_collector=bool(new_mon_is_collector),
                                        interval_seconds=int(new_mon_interval),
                                        snmp_collector_machine_id=new_mon_collector_id,
                                        snmp_config={
                                            "name": name.strip(),
                                            "host": (new_snmp_host.strip() or ip_normalized),
                                            "port": int(new_snmp_port),
                                            "version": new_mon_snmp_ver,
                                            "community": new_snmp_comm,
                                            "v3_username": new_snmp_v3_user,
                                            "v3_security_level": new_snmp_v3_lvl,
                                            "v3_auth_protocol": new_snmp_v3_ap,
                                            "v3_auth_password": new_snmp_v3_apass,
                                            "v3_priv_protocol": new_snmp_v3_pp,
                                            "v3_priv_password": new_snmp_v3_ppass,
                                            "mib_profile_ids": new_mon_mib_ids,
                                        } if new_mon_mode == "snmp" else None,
                                        actor_username=user["username"],
                                    )
                                    if mon_res.get("provisioned"):
                                        st.session_state["machine_fresh_agent_token"] = {**mon_res["provisioned"], "machine_name": name.strip(), "interval_seconds": int(new_mon_interval)}
                                    audit_event("CREATE", "machine", f"{client_id}:ID{machine_number:04d}", {"client_id": client_id, "machine_name": name.strip(), "virtualization_role": virtualization_role, "virtualization_platform": virtualization_platform, "virtualization_host_id": virtualization_host_id, "hosted_vm_ids": selected_vm_ids, "monitoring_mode": new_mon_mode, "snmp_collector_machine_id": new_mon_collector_id}, connection=conn)
                                create_permission_alert("machines", f"machine-created:{machine_id}", "Nova máquina cadastrada", f"Uma nova máquina ID{machine_number:04d} foi adicionada ao cadastro.", "Visualizar máquinas")
                                st.session_state.pop("active_record_edit", None)
                                st.success(f"Máquina cadastrada com ID ID{machine_number:04d}.")
                                release_ui_record_lock("machine", "__new__")
                                st.rerun()
                            except ValueError as exc:
                                st.error(str(exc))
                            except sqlite3.IntegrityError:
                                st.error("Outro cadastro usou o mesmo identificador de máquina simultaneamente. Atualize a tela e tente novamente.")
                            except sqlite3.OperationalError as exc:
                                message = "O banco está ocupado por outra gravação. Aguarde alguns segundos e tente novamente." if "locked" in str(exc).lower() or "busy" in str(exc).lower() else "Não foi possível concluir a gravação no SQLite. Verifique o estado do banco e tente novamente."
                                st.error(message)
                elif submitted:
                    st.error("O bloqueio global do cadastro expirou. Nenhuma máquina foi salva; cancele e abra o formulário novamente.")
    st.divider()
    st.subheader("Máquinas cadastradas")
    fresh_mach_tok = st.session_state.pop("machine_fresh_agent_token", None)
    if fresh_mach_tok:
        st.success(
            f"Token inicial do agente gerado para **{fresh_mach_tok['machine_name']}** (válido até `{fresh_mach_tok['enrollment_expires_at']}`). "
            f"Copie agora — também pode ser gerenciado em Monitoramento → Agentes, Chaves e SNMP."
        )
        st.code(fresh_mach_tok["enrollment_token"], language="text")
    companies = get_companies()
    selected_company = st.selectbox("Filtrar por empresa", ["Todas as empresas", *companies], key="machine_company_filter") if companies else "Todas as empresas"
    total_machines = get_machine_count(selected_company)
    edit_page_size, edit_page_number = machine_pagination_controls(total_machines, "machine_edit_list")
    machines = get_machines(selected_company, limit=edit_page_size, offset=(edit_page_number - 1) * edit_page_size)
    if not machines:
        st.info("Nenhuma máquina cadastrada para esta empresa.")
    active_edit = st.session_state.get("active_record_edit")
    for machine in machines:
        mon_mode_row = str(machine["monitoring_mode"] or "none") if "monitoring_mode" in machine.keys() else "none"
        mon_tag = " · [Agente]" if mon_mode_row == "agent" else " · [SNMP]" if mon_mode_row == "snmp" else ""
        with st.expander(f"{machine['client_company'] or machine['client_name']} · {machine['name']} — {machine['operating_system'] or machine['category']} · ID{machine['client_machine_number']:04d}{mon_tag}"):
            machine_edit_target = ("machine", machine["id"])
            if active_edit != machine_edit_target:
                if st.button("Editar máquina e atividades", key=f"open_edit_machine_{machine['id']}", disabled=active_edit is not None):
                    if acquire_ui_record_lock("machine", machine["id"]):
                        st.session_state["active_record_edit"] = machine_edit_target
                        st.rerun()
                if active_edit is not None:
                    st.caption("Finalize ou cancele a edição atual antes de editar outro registro.")
                continue
            if st.button("Cancelar edição da máquina", key=f"cancel_edit_machine_{machine['id']}"):
                release_ui_record_lock("machine", machine["id"])
                st.session_state.pop("active_record_edit", None)
                st.session_state.pop("active_machine_activity_edit_id", None)
                st.rerun()
            machine_lock_owned = ui_record_lock_owned("machine", machine["id"])
            if not machine_lock_owned:
                st.error("Seu bloqueio global da máquina expirou ou pertence a outra sessão. Nenhuma gravação será aceita; cancele e reabra o registro.")
            client_labels = list(client_map)
            current_client_label = next((label for label, cid in client_map.items() if cid == machine["client_id"]), client_labels[0] if client_labels else "")
            owner = st.selectbox("Cliente", client_labels, index=client_labels.index(current_client_label) if current_client_label in client_labels else 0, key=f"edit_machine_owner_{machine['id']}")
            owner_id = client_map[owner]
            category_options = ["Servidor", "Desktop", "Notebook", "Firewall", "Roteador", "NAS/Storage", "Máquina virtual", "Outro"]
            cat = st.selectbox("Tipo", category_options, index=category_options.index(machine["category"]) if machine["category"] in category_options else 7, key=f"edit_machine_category_{machine['id']}")
            role_options = ["Nenhuma", "Virtualizador", "VM"]
            initial_role = machine["virtualization_role"] if machine["virtualization_role"] in role_options else "Nenhuma"
            virtualization_role_choice = st.selectbox("Classificação de virtualização", role_options, index=role_options.index(initial_role), disabled=cat != "Servidor", help="Disponível quando o tipo da máquina é Servidor.", key=f"edit_machine_virtualization_role_{machine['id']}")
            virtualization_role = virtualization_role_choice if cat == "Servidor" and virtualization_role_choice != "Nenhuma" else ""
            virtualization_platform = ""
            virtualization_host_id = None
            selected_vm_ids = []
            if virtualization_role == "Virtualizador":
                platform_options = ["Hyper-V", "ProxMoX", "VMWare", "Xen", "VirtuaBox", "KVM", "Nutanix"]
                initial_platform = machine["virtualization_platform"] if machine["virtualization_platform"] in platform_options else platform_options[0]
                virtualization_platform = st.selectbox("Software de virtualização *", platform_options, index=platform_options.index(initial_platform), key=f"edit_machine_virtualization_platform_{machine['id']}")
                vm_candidates = get_virtualization_candidates(owner_id, "VM", exclude_id=machine["id"])
                vm_labels = {f"ID{vm['client_machine_number']:04d} · {vm['name']}": vm["id"] for vm in vm_candidates}
                current_vm_ids = [vm["id"] for vm in vm_candidates if vm["virtualization_host_id"] == machine["id"]]
                default_vm_labels = [label for label, vm_id in vm_labels.items() if vm_id in current_vm_ids]
                selection_version = "-".join(str(vm_id) for vm_id in current_vm_ids) or "none"
                selected_vm_labels = st.multiselect("VMs deste cliente hospedadas neste virtualizador", list(vm_labels), default=default_vm_labels, help="Selecione máquinas do mesmo cliente já classificadas como VM.", key=f"edit_machine_hosted_vms_{machine['id']}_{owner_id}_{selection_version}")
                selected_vm_ids = [vm_labels[label] for label in selected_vm_labels]
            elif virtualization_role == "VM":
                host_candidates = get_virtualization_candidates(owner_id, "Virtualizador", exclude_id=machine["id"])
                host_labels = {f"ID{host['client_machine_number']:04d} · {host['name']}": host["id"] for host in host_candidates}
                host_options = ["Selecione um virtualizador", *host_labels]
                initial_host_label = next((label for label, host_id in host_labels.items() if host_id == machine["virtualization_host_id"]), host_options[0])
                current_host_key = machine["virtualization_host_id"] or "none"
                selected_host_label = st.selectbox("Servidor de virtualização *", host_options, index=host_options.index(initial_host_label), key=f"edit_machine_vm_host_{machine['id']}_{owner_id}_{current_host_key}")
                virtualization_host_id = host_labels.get(selected_host_label)
                if not host_candidates:
                    st.info("Não há virtualizadores cadastrados para este cliente. Cadastre um servidor como Virtualizador ou altere a classificação desta máquina.")
            with db() as conn:
                ensure_monitoring_schema(conn)
                m_mon_row = conn.execute(
                    "SELECT monitoring_mode, snmp_collector_machine_id, snmp_config_encrypted FROM machines WHERE id=?",
                    (machine["id"],),
                ).fetchone()
                ar_row = conn.execute(
                    "SELECT interval_seconds, snmp_enabled FROM agent_registrations WHERE machine_id=?",
                    (machine["id"],),
                ).fetchone()
                collectors_ed = list_snmp_collector_agents(conn, client_id=owner_id, exclude_machine_id=machine["id"])
                mib_list_ed = list_mib_profiles(conn)
                linked_snmp_cnt = conn.execute(
                    "SELECT COUNT(*) FROM machines WHERE monitoring_mode='snmp' AND snmp_collector_machine_id=?",
                    (machine["id"],),
                ).fetchone()[0]
            cur_mon_mode = str(m_mon_row["monitoring_mode"] or "none") if m_mon_row else "none"
            if cur_mon_mode not in MONITORING_MODES:
                cur_mon_mode = "none"
            ed_mon_mode = st.selectbox(
                "Monitoramento da máquina",
                list(MONITORING_MODES),
                index=list(MONITORING_MODES).index(cur_mon_mode),
                format_func=lambda m: MONITORING_MODE_LABELS[m],
                key=f"edit_machine_mon_mode_{machine['id']}_{owner_id}",
            )
            cur_agent_int = int(ar_row["interval_seconds"]) if ar_row and int(ar_row["interval_seconds"] or 0) in AGENT_INTERVAL_OPTIONS else DEFAULT_INTERVAL_SECONDS
            ed_mon_interval = cur_agent_int
            ed_mon_is_collector = bool(ar_row["snmp_enabled"]) if ar_row else False
            ed_mon_collector_id = m_mon_row["snmp_collector_machine_id"] if m_mon_row else None
            cur_snmp_cfg = decrypt_machine_snmp_config(get_fernet(), m_mon_row["snmp_config_encrypted"]) if m_mon_row and m_mon_row["snmp_config_encrypted"] else {}
            ed_mon_snmp_ver = str(cur_snmp_cfg.get("version") or "v2c")
            if ed_mon_snmp_ver not in SNMP_VERSIONS:
                ed_mon_snmp_ver = "v2c"
            ed_mon_mib_ids: list[int] = list(cur_snmp_cfg.get("mib_profile_ids") or [])
            if ed_mon_mode == "agent":
                em1, em2 = st.columns([1.6, 2.4])
                ed_mon_interval = em1.selectbox(
                    "Intervalo do agente",
                    list(AGENT_INTERVAL_OPTIONS),
                    index=list(AGENT_INTERVAL_OPTIONS).index(cur_agent_int),
                    format_func=lambda s: AGENT_INTERVAL_LABELS[s],
                    key=f"edit_machine_mon_int_{machine['id']}",
                )
                ed_mon_is_collector = em2.checkbox(
                    f"Este agente atua como coletor SNMP (atualmente coleta {linked_snmp_cnt} máquina(s) SNMP)",
                    value=ed_mon_is_collector,
                    key=f"edit_machine_mon_coll_{machine['id']}",
                )
            elif ed_mon_mode == "snmp":
                if not collectors_ed:
                    st.warning("Nenhum agente coletor SNMP disponível para este cliente. Habilite uma máquina do cliente como Agente + Coletor SNMP.")
                    ed_mon_collector_id = None
                else:
                    coll_map_ed = {
                        f"ID{int(c['client_machine_number']):04d} · {c['machine_name']} ({c['snmp_machines_count']} máq. SNMP)": int(c["machine_id"])
                        for c in collectors_ed
                    }
                    coll_keys_ed = list(coll_map_ed.keys())
                    init_coll_lbl = next((lbl for lbl, cid_m in coll_map_ed.items() if cid_m == ed_mon_collector_id), coll_keys_ed[0])
                    ec1, ec2 = st.columns([2.2, 1.2])
                    ed_mon_collector_id = coll_map_ed[ec1.selectbox("Agente coletor SNMP responsável *", coll_keys_ed, index=coll_keys_ed.index(init_coll_lbl), key=f"edit_machine_snmp_coll_{machine['id']}_{owner_id}")]
                    ed_mon_snmp_ver = ec2.selectbox("Versão SNMP", list(SNMP_VERSIONS), index=list(SNMP_VERSIONS).index(ed_mon_snmp_ver), key=f"edit_machine_snmp_ver_{machine['id']}")
                    if mib_list_ed:
                        mib_map_ed = {f"{p['name']} ({p['vendor'] or 'Genérico'})": int(p["id"]) for p in mib_list_ed}
                        def_mibs_ed = [lbl for lbl, pid in mib_map_ed.items() if pid in ed_mon_mib_ids]
                        sel_mibs_ed = st.multiselect("Perfis de MIB específicos", list(mib_map_ed), default=def_mibs_ed, key=f"edit_machine_snmp_mibs_{machine['id']}")
                        ed_mon_mib_ids = [mib_map_ed[l] for l in sel_mibs_ed]
            with st.form(f"edit_machine_{machine['id']}"):
                c1, c2 = st.columns(2)
                n = c1.text_input("Nome/apelido", machine["name"])
                hn = c2.text_input("Hostname", machine["hostname"])
                osys = st.text_input("Sistema operacional / versão", machine["operating_system"])
                c5, c6 = st.columns(2)
                ip = c5.text_input("Endereço IP", machine["ip_address"], placeholder="IPv4 ou IPv6", help="Aceita IPv4 e IPv6; nomes de host e redes CIDR não são aceitos.")
                sn = c6.text_input("Número de série", machine["serial_number"])
                svc = st.text_input("Serviços", machine["services"])
                ed_snmp_host = str(cur_snmp_cfg.get("host") or "")
                ed_snmp_port = int(cur_snmp_cfg.get("port") or 161)
                ed_snmp_comm = ""
                ed_snmp_v3_user = str(cur_snmp_cfg.get("v3_username") or "")
                ed_snmp_v3_lvl = str(cur_snmp_cfg.get("v3_security_level") or "authPriv")
                ed_snmp_v3_ap = str(cur_snmp_cfg.get("v3_auth_protocol") or "SHA256")
                ed_snmp_v3_apass = ""
                ed_snmp_v3_pp = str(cur_snmp_cfg.get("v3_priv_protocol") or "AES")
                ed_snmp_v3_ppass = ""
                if ed_mon_mode == "snmp":
                    st.markdown("**Configuração SNMP da máquina (deixe senhas em branco para manter as atuais)**")
                    ef1, ef2 = st.columns([2.2, 1])
                    ed_snmp_host = ef1.text_input("IP/Host SNMP (vazio = usa Endereço IP da máquina)", value=ed_snmp_host)
                    ed_snmp_port = ef2.number_input("Porta UDP SNMP", 1, 65535, ed_snmp_port)
                    if ed_mon_snmp_ver in ("v1", "v2c"):
                        ed_snmp_comm = st.text_input("Community SNMP (vazio mantém atual)", type="password")
                    else:
                        ev1, ev2 = st.columns(2)
                        ed_snmp_v3_user = ev1.text_input("Usuário SNMP v3 *", value=ed_snmp_v3_user)
                        ed_snmp_v3_lvl = ev2.selectbox("Nível de segurança v3", list(SNMP_V3_SECURITY_LEVELS), index=list(SNMP_V3_SECURITY_LEVELS).index(ed_snmp_v3_lvl) if ed_snmp_v3_lvl in SNMP_V3_SECURITY_LEVELS else 2)
                        eva1, eva2 = st.columns(2)
                        ed_snmp_v3_ap = eva1.selectbox("Protocolo auth v3", list(SNMP_V3_AUTH_PROTOCOLS), index=list(SNMP_V3_AUTH_PROTOCOLS).index(ed_snmp_v3_ap) if ed_snmp_v3_ap in SNMP_V3_AUTH_PROTOCOLS else 2)
                        ed_snmp_v3_apass = eva2.text_input("Senha auth v3 (vazio mantém atual)", type="password")
                        evp1, evp2 = st.columns(2)
                        ed_snmp_v3_pp = evp1.selectbox("Protocolo privacidade v3", list(SNMP_V3_PRIV_PROTOCOLS), index=list(SNMP_V3_PRIV_PROTOCOLS).index(ed_snmp_v3_pp) if ed_snmp_v3_pp in SNMP_V3_PRIV_PROTOCOLS else 1)
                        ed_snmp_v3_ppass = evp2.text_input("Senha privacidade v3 (vazio mantém atual)", type="password")
                no = st.text_area("Observações", machine["notes"], max_chars=MAX_NOTES, height=100)
                s, d = st.columns(2)
                save = s.form_submit_button("Salvar alterações", type="primary", disabled=not machine_lock_owned)
                delete = d.form_submit_button("Excluir máquina", help="A exclusão também remove os acessos associados.", disabled=not machine_lock_owned) if can_delete("machines") else False
                if save and ui_record_lock_owned("machine", machine["id"], renew=False):
                    if virtualization_role == "VM" and not virtualization_host_id:
                        st.error("Selecione um servidor de virtualização do mesmo cliente para esta VM.")
                    else:
                        try:
                            ip_normalized = normalize_ip(ip)
                        except ValueError as exc:
                            st.error(str(exc))
                        else:
                            try:
                                with db() as conn:
                                    conn.execute("BEGIN IMMEDIATE")
                                    if virtualization_role == "VM" and not conn.execute("SELECT 1 FROM machines WHERE id=? AND client_id=? AND virtualization_role='Virtualizador'", (virtualization_host_id, owner_id)).fetchone():
                                        raise ValueError("O virtualizador selecionado não pertence mais a este cliente ou não está marcado como Virtualizador.")
                                    machine_number = machine["client_machine_number"] if owner_id == machine["client_id"] else next_machine_number(conn, owner_id)
                                    conn.execute("UPDATE machines SET client_id=?,client_machine_number=?,name=?,hostname=?,category=?,operating_system=?,ip_address=?,serial_number=?,services=?,notes=?,virtualization_role=?,virtualization_platform=?,virtualization_host_id=? WHERE id=?", (owner_id, machine_number, n.strip(), hn.strip(), cat, osys.strip(), ip_normalized, sn.strip(), svc.strip(), clean_notes(no), virtualization_role, virtualization_platform, virtualization_host_id, machine["id"]))
                                    current_children = conn.execute("SELECT id FROM machines WHERE virtualization_host_id=?", (machine["id"],)).fetchall()
                                    selected_child_ids = set(selected_vm_ids) if virtualization_role == "Virtualizador" else set()
                                    for child in current_children:
                                        if child["id"] not in selected_child_ids:
                                            conn.execute("UPDATE machines SET virtualization_host_id=NULL WHERE id=?", (child["id"],))
                                    if virtualization_role == "Virtualizador":
                                        for vm_id in selected_vm_ids:
                                            updated = conn.execute("UPDATE machines SET virtualization_host_id=? WHERE id=? AND client_id=? AND virtualization_role='VM'", (machine["id"], vm_id, owner_id))
                                            if updated.rowcount != 1:
                                                raise ValueError("Uma das máquinas selecionadas deixou de ser uma VM deste cliente. Atualize a tela e tente novamente.")
                                    mon_res_ed = configure_machine_monitoring(
                                        conn,
                                        machine["id"],
                                        monitoring_mode=ed_mon_mode,
                                        fernet=get_fernet(),
                                        is_snmp_collector=bool(ed_mon_is_collector),
                                        interval_seconds=int(ed_mon_interval),
                                        snmp_collector_machine_id=ed_mon_collector_id,
                                        snmp_config={
                                            "name": n.strip(),
                                            "host": (ed_snmp_host.strip() or ip_normalized),
                                            "port": int(ed_snmp_port),
                                            "version": ed_mon_snmp_ver,
                                            "community": ed_snmp_comm or str(cur_snmp_cfg.get("community") or ""),
                                            "v3_username": ed_snmp_v3_user,
                                            "v3_security_level": ed_snmp_v3_lvl,
                                            "v3_auth_protocol": ed_snmp_v3_ap,
                                            "v3_auth_password": ed_snmp_v3_apass or str(cur_snmp_cfg.get("v3_auth_password") or ""),
                                            "v3_priv_protocol": ed_snmp_v3_pp,
                                            "v3_priv_password": ed_snmp_v3_ppass or str(cur_snmp_cfg.get("v3_priv_password") or ""),
                                            "mib_profile_ids": ed_mon_mib_ids,
                                        } if ed_mon_mode == "snmp" else None,
                                        actor_username=user["username"],
                                    )
                                    if mon_res_ed.get("provisioned"):
                                        st.session_state["machine_fresh_agent_token"] = {**mon_res_ed["provisioned"], "machine_name": n.strip(), "interval_seconds": int(ed_mon_interval)}
                                audit_event("UPDATE", "machine", f"{owner_id}:ID{machine_number:04d}", {"machine_name": n.strip(), "moved": owner_id != machine["client_id"], "virtualization_role": virtualization_role, "virtualization_platform": virtualization_platform, "virtualization_host_id": virtualization_host_id, "hosted_vm_ids": selected_vm_ids, "monitoring_mode": ed_mon_mode, "snmp_collector_machine_id": ed_mon_collector_id})
                                st.session_state.pop("active_record_edit", None)
                                st.session_state.pop("active_machine_activity_edit_id", None)
                                st.success(f"Máquina atualizada. ID atual: ID{machine_number:04d}.")
                                release_ui_record_lock("machine", machine["id"])
                                st.rerun()
                            except ValueError as exc:
                                st.error(str(exc))
                            except sqlite3.IntegrityError:
                                st.error("O cliente de destino já possui uma máquina com esse identificador. Atualize e tente novamente.")
                            except sqlite3.OperationalError as exc:
                                message = "O banco está ocupado por outra gravação. Aguarde alguns segundos e tente novamente." if "locked" in str(exc).lower() or "busy" in str(exc).lower() else "Não foi possível concluir a gravação no SQLite. Verifique o estado do banco e tente novamente."
                                st.error(message)
                elif save:
                    st.error("O bloqueio global da máquina expirou. Nenhuma alteração foi salva; cancele e reabra o registro.")
                if delete and ui_record_lock_owned("machine", machine["id"], renew=False):
                    with db() as conn:
                        conn.execute("DELETE FROM machines WHERE id=?", (machine["id"],))
                    audit_event("DELETE", "machine", f"{machine['client_id']}:ID{machine['client_machine_number']:04d}", {"machine_name": machine["name"]})
                    st.session_state.pop("active_record_edit", None)
                    st.session_state.pop("active_machine_activity_edit_id", None)
                    st.success("Máquina e acessos vinculados excluídos.")
                    release_ui_record_lock("machine", machine["id"])
                    st.rerun()
                elif delete:
                    st.error("O bloqueio global da máquina expirou. Nenhuma exclusão foi realizada; cancele e reabra o registro.")
            st.markdown("**Atividades da máquina**")
            with st.form(f"new_machine_activity_{machine['id']}", clear_on_submit=True):
                activity_date = st.date_input("Data", value=date.today(), key=f"activity_date_{machine['id']}")
                c1, c2 = st.columns(2)
                activity_start = c1.time_input("Hora de início", value=dt_time(9, 0), key=f"activity_start_{machine['id']}")
                activity_end = c2.time_input("Hora de fim", value=dt_time(10, 0), key=f"activity_end_{machine['id']}")
                activity_description = st.text_area("Descrição das atividades (até 1.000 caracteres)", max_chars=MAX_ACTIVITY_DESCRIPTION, height=100, key=f"activity_description_{machine['id']}")
                add_activity = st.form_submit_button("Adicionar atividade", disabled=not machine_lock_owned)
                if add_activity and ui_record_lock_owned("machine", machine["id"], renew=False):
                    start_text, end_text = activity_start.strftime("%H:%M"), activity_end.strftime("%H:%M")
                    description = activity_description.strip()
                    if not description:
                        st.error("Informe a descrição da atividade.")
                    elif end_text <= start_text:
                        st.error("A hora de fim deve ser posterior à hora de início no mesmo dia.")
                    elif len(description) > MAX_ACTIVITY_DESCRIPTION:
                        st.error(f"A descrição pode ter até {MAX_ACTIVITY_DESCRIPTION} caracteres.")
                    else:
                        with db() as conn:
                            cursor = conn.execute("INSERT INTO machine_activities(machine_id,activity_date,start_time,end_time,description,created_at) VALUES(?,?,?,?,?,?)", (machine["id"], activity_date.isoformat(), start_text, end_text, description, now()))
                        audit_event("CREATE", "machine_activity", cursor.lastrowid, {"machine_id": machine["id"], "activity_date": activity_date.isoformat(), "start_time": start_text, "end_time": end_text, "description": description})
                        touch_ui_record_lock("machine", machine["id"])
                        st.success("Atividade registrada.")
                        st.rerun()
                elif add_activity:
                    st.error("O bloqueio global da máquina expirou. A atividade não foi salva; cancele e reabra a edição da máquina.")
            activities = get_machine_activities(machine["id"])
            for activity in activities:
                with st.container(border=True):
                    st.markdown(f"**{display_date(activity['activity_date'])} · {activity['start_time']}–{activity['end_time']}**")
                    st.write(activity["description"])
                    edit_activity_id = st.session_state.get("active_machine_activity_edit_id")
                    if is_admin() and edit_activity_id == activity["id"]:
                        with st.form(f"edit_machine_activity_{activity['id']}"):
                            try:
                                initial_activity_date = date.fromisoformat(activity["activity_date"])
                                initial_activity_start = datetime.strptime(activity["start_time"], "%H:%M").time()
                                initial_activity_end = datetime.strptime(activity["end_time"], "%H:%M").time()
                            except ValueError:
                                initial_activity_date, initial_activity_start, initial_activity_end = date.today(), dt_time(9, 0), dt_time(10, 0)
                            updated_activity_date = st.date_input("Data da atividade", value=initial_activity_date, key=f"edit_activity_date_{activity['id']}")
                            c1, c2 = st.columns(2)
                            updated_activity_start = c1.time_input("Hora de início", value=initial_activity_start, key=f"edit_activity_start_{activity['id']}")
                            updated_activity_end = c2.time_input("Hora de fim", value=initial_activity_end, key=f"edit_activity_end_{activity['id']}")
                            updated_activity_description = st.text_area("Descrição das atividades (até 1.000 caracteres)", value=activity["description"], max_chars=MAX_ACTIVITY_DESCRIPTION, height=100, key=f"edit_activity_description_{activity['id']}")
                            save_activity_col, cancel_activity_col = st.columns(2)
                            save_activity = save_activity_col.form_submit_button("Salvar atividade", type="primary", disabled=not machine_lock_owned)
                            cancel_activity = cancel_activity_col.form_submit_button("Cancelar edição")
                            if save_activity and ui_record_lock_owned("machine", machine["id"], renew=False):
                                try:
                                    update_machine_activity(activity["id"], machine["id"], updated_activity_date, updated_activity_start, updated_activity_end, updated_activity_description)
                                except (ValueError, PermissionError) as exc:
                                    st.error(str(exc))
                                else:
                                    st.session_state.pop("active_machine_activity_edit_id", None)
                                    touch_ui_record_lock("machine", machine["id"])
                                    st.success("Atividade atualizada e registrada na auditoria.")
                                    st.rerun()
                            elif save_activity:
                                st.error("O bloqueio global da máquina expirou. A atividade não foi atualizada; cancele e reabra a máquina.")
                            if cancel_activity:
                                st.session_state.pop("active_machine_activity_edit_id", None)
                                st.rerun()
                    elif is_admin() and st.button("Editar atividade", key=f"edit_activity_button_{activity['id']}", disabled=not machine_lock_owned):
                        st.session_state["active_machine_activity_edit_id"] = activity["id"]
                        st.rerun()
                    if can_delete("machines") and st.button("Excluir atividade", key=f"delete_activity_{activity['id']}", disabled=not machine_lock_owned):
                        if not ui_record_lock_owned("machine", machine["id"], renew=False):
                            st.error("O bloqueio global da máquina expirou. A atividade não foi excluída; cancele e reabra a máquina.")
                        else:
                            with db() as conn:
                                conn.execute("DELETE FROM machine_activities WHERE id=?", (activity["id"],))
                            audit_event("DELETE", "machine_activity", activity["id"], {"machine_id": machine["id"], "activity_date": activity["activity_date"], "start_time": activity["start_time"], "end_time": activity["end_time"], "description": activity["description"]})
                            touch_ui_record_lock("machine", machine["id"])
                            if st.session_state.get("active_machine_activity_edit_id") == activity["id"]:
                                st.session_state.pop("active_machine_activity_edit_id", None)
                            st.rerun()

elif page == "Visualizar acessos":
    if not can_access_module("accesses"):
        st.error("Você não tem permissão para visualizar acessos.")
        st.stop()
    st.subheader("Acessos cadastrados")
    companies = get_companies()
    selected_company = st.selectbox("Filtrar acessos por empresa", ["Todas as empresas", *companies], key="view_access_company_filter") if companies else "Todas as empresas"
    access_query = "SELECT a.id,a.machine_id,a.service_name,a.username,a.url,a.notes,m.id AS machine_pk,m.name AS machine_name,m.client_machine_number AS machine_id_display,c.name AS client_name,c.company AS client_company FROM accesses a JOIN machines m ON m.id=a.machine_id JOIN clients c ON c.id=m.client_id"
    with db() as conn:
        va_conds, va_params = [], []
        if selected_company != "Todas as empresas":
            va_conds.append("COALESCE(NULLIF(c.company,''),c.name)=?")
            va_params.append(selected_company)
        va_scope, va_scope_params = sql_client_filter("m.client_id", current_user_allowed_client_ids(conn))
        if va_scope:
            va_conds.append(va_scope)
            va_params.extend(va_scope_params)
        va_where = (" WHERE " + " AND ".join(va_conds)) if va_conds else ""
        accesses = conn.execute(access_query + va_where + " ORDER BY COALESCE(NULLIF(c.company,''),c.name),m.name,a.service_name", va_params).fetchall()
    if not accesses:
        st.info("Nenhum acesso cadastrado.")
    grouped_accesses = {}
    for access in accesses:
        group_key = (access["machine_pk"], access["client_company"] or access["client_name"], access["machine_name"], access["machine_id_display"])
        grouped_accesses.setdefault(group_key, []).append(access)
    active_edit = st.session_state.get("active_record_edit")
    for (machine_pk, company_name, machine_name, machine_number), machine_accesses in grouped_accesses.items():
        with st.expander(f"{company_name} · {machine_name} (ID{machine_number:04d})"):
            for access in machine_accesses:
                with st.container(border=True):
                    st.markdown(f"**Sistema / serviço:** {access['service_name']}")
                    st.write(f"**Usuário:** {access['username'] or '—'}")
                    st.write(f"**Endereço:** {access['url'] or '—'}")
                    st.write(f"**Observações:** {access['notes'] or '—'}")
                    reveal_key = f"reveal_access_password_{access['id']}"
                    if can_view_access_passwords():
                        is_revealed = bool(st.session_state.get(reveal_key, False))
                        if st.button("Ocultar senha" if is_revealed else "Mostrar senha", key=f"toggle_access_password_{access['id']}"):
                            st.session_state[reveal_key] = not is_revealed
                            if not is_revealed:
                                audit_event("REVEAL_ACCESS_PASSWORD", "access", access["id"], {"machine_id": machine_pk, "service": access["service_name"]})
                            st.rerun()
                    else:
                        st.session_state.pop(reveal_key, None)
                        st.caption("Senha: ••••••••")
                    if can_view_access_passwords() and st.session_state.get(reveal_key, False):
                        with db() as conn:
                            encrypted_row = conn.execute("SELECT password_encrypted FROM accesses WHERE id=? AND machine_id=?", (access["id"], machine_pk)).fetchone()
                        if not encrypted_row:
                            st.error("A credencial não foi encontrada para este acesso.")
                        else:
                            try:
                                plaintext = get_fernet().decrypt(encrypted_row["password_encrypted"]).decode("utf-8")
                                st.code(plaintext, language=None)
                            except (InvalidToken, UnicodeDecodeError):
                                st.error("Não foi possível descriptografar esta senha com a chave APP_ENCRYPTION_KEY atual.")

elif page == "Cadastrar acessos":
    if not can_edit_module("accesses"):
        st.error("Você não tem permissão para cadastrar ou editar acessos.")
        st.stop()
    st.subheader("Cadastrar acesso")
    active_edit = st.session_state.get("active_record_edit")
    machines = get_machines()
    new_target = ("new_access", 0)
    if active_edit == new_target:
        st.caption("Novo cadastro de acesso")
    elif st.button("Cadastrar", key="open_new_access", type="primary", disabled=active_edit is not None or not machines):
        if acquire_ui_record_lock("access", "__new__"):
            st.session_state["active_record_edit"] = new_target
            st.session_state.pop("new_access_client", None)
            st.rerun()
    elif active_edit is not None:
        st.caption("Finalize ou cancele a edição atual antes de iniciar outro cadastro.")
    if not machines:
        st.info("Cadastre ao menos uma máquina antes de adicionar acessos.")
    elif active_edit == new_target:
        new_access_lock_owned = ui_record_lock_owned("access", "__new__")
        if not new_access_lock_owned:
            st.error("O bloqueio global do cadastro expirou ou foi perdido. Cancele e abra o formulário novamente.")
        clients_with_machines = {m["client_id"] for m in machines}
        access_client_options = {label: client_id for label, client_id in client_map.items() if client_id in clients_with_machines}
        client_labels_with_prompt = ["Selecione um cliente", *access_client_options]
        selected_access_client_label = st.selectbox("Cliente *", client_labels_with_prompt, key="new_access_client")
        selected_access_client_id = access_client_options.get(selected_access_client_label)
        if selected_access_client_id:
            client_machines = [m for m in machines if m["client_id"] == selected_access_client_id]
            machine_labels = {f"{m['name']} (ID{m['client_machine_number']:04d})": m["id"] for m in client_machines}
            machine_labels_with_prompt = ["Selecione uma máquina", *machine_labels]
            selected_access_machine_label = st.selectbox("Máquina *", machine_labels_with_prompt, key=f"new_access_machine_{selected_access_client_id}")
            selected_access_machine_id = machine_labels.get(selected_access_machine_label)
        else:
            selected_access_machine_id = None
            st.caption("Selecione um cliente para carregar as máquinas vinculadas a ele.")
        if selected_access_machine_id:
            with st.form("new_access", clear_on_submit=True):
                service = st.text_input("Sistema / serviço *", placeholder="Ex.: Windows, painel do servidor, VPN, banco de dados")
                c1, c2 = st.columns(2)
                username = c1.text_input("Usuário / login")
                password = c2.text_input("Senha", type="password")
                url = st.text_input("URL / endereço de acesso")
                notes = st.text_area("Observações", max_chars=MAX_NOTES, height=130)
                add_col, cancel_col = st.columns(2)
                submitted = add_col.form_submit_button("Salvar acesso criptografado", type="primary", width="stretch", disabled=not new_access_lock_owned)
                cancel_new = cancel_col.form_submit_button("Cancelar", width="stretch")
                if cancel_new:
                    release_ui_record_lock("access", "__new__")
                    st.session_state.pop("active_record_edit", None)
                    st.rerun()
                if submitted and ui_record_lock_owned("access", "__new__", renew=False):
                    if not service.strip() or not password:
                        st.error("Informe o sistema/serviço e a senha.")
                    else:
                        cipher = get_fernet().encrypt(password.encode("utf-8"))
                        with db() as conn:
                            access_cursor = conn.execute("INSERT INTO accesses(machine_id,service_name,username,password_encrypted,url,notes,created_at) VALUES(?,?,?,?,?,?,?)", (selected_access_machine_id, service.strip(), username.strip(), cipher, url.strip(), clean_notes(notes), now()))
                        create_permission_alert("accesses", f"access-created:{access_cursor.lastrowid}", "Novo acesso cadastrado", "Um novo acesso foi adicionado ao cadastro; nenhum dado de credencial foi incluído neste alerta.", "Visualizar acessos")
                        audit_event("CREATE", "access", selected_access_machine_id, {"client_id": selected_access_client_id, "service": service.strip(), "username": username.strip()})
                        st.session_state.pop("active_record_edit", None)
                        st.success("Acesso salvo com senha criptografada.")
                        release_ui_record_lock("access", "__new__")
                        st.rerun()
                elif submitted:
                    st.error("O bloqueio global do cadastro expirou. Nenhum acesso foi salvo; cancele e abra o formulário novamente.")
        elif st.button("Cancelar cadastro de acesso", key="cancel_new_access_before_machine"):
            release_ui_record_lock("access", "__new__")
            st.session_state.pop("active_record_edit", None)
            st.rerun()
    st.divider()
    st.subheader("Acessos registrados")
    companies = get_companies()
    selected_company = st.selectbox("Filtrar acessos por empresa", ["Todas as empresas", *companies], key="access_company_filter") if companies else "Todas as empresas"
    with db() as conn:
        access_query = "SELECT a.id,a.service_name,a.username,a.url,a.notes,m.id AS machine_pk,m.name AS machine_name,m.client_machine_number AS machine_id_display,c.name AS client_name,c.company AS client_company FROM accesses a JOIN machines m ON m.id=a.machine_id JOIN clients c ON c.id=m.client_id"
        ca_conds, ca_params = [], []
        if selected_company != "Todas as empresas":
            ca_conds.append("COALESCE(NULLIF(c.company,''),c.name)=?")
            ca_params.append(selected_company)
        ca_scope, ca_scope_params = sql_client_filter("m.client_id", current_user_allowed_client_ids(conn))
        if ca_scope:
            ca_conds.append(ca_scope)
            ca_params.extend(ca_scope_params)
        ca_where = (" WHERE " + " AND ".join(ca_conds)) if ca_conds else ""
        accesses = conn.execute(access_query + ca_where + " ORDER BY COALESCE(NULLIF(c.company,''),c.name),m.name,a.service_name", ca_params).fetchall()
    if not accesses:
        st.info("Nenhum acesso cadastrado.")
    grouped_accesses = {}
    for access in accesses:
        group_key = (access["machine_pk"], access["client_company"] or access["client_name"], access["machine_name"], access["machine_id_display"])
        grouped_accesses.setdefault(group_key, []).append(access)
    for (machine_pk, company_name, machine_name, machine_number), machine_accesses in grouped_accesses.items():
        with st.expander(f"{company_name} · {machine_name} (ID{machine_number:04d})"):
            for access in machine_accesses:
                with st.container(border=True):
                    st.markdown(f"**Sistema / serviço:** {access['service_name']}")
                    st.write(f"**Usuário:** {access['username'] or '—'}")
                    if access["url"]:
                        st.write(f"**Endereço:** {access['url']}")
                    st.caption("Senha protegida e não exibida nesta tela.")
                    if access["notes"]:
                        st.caption(f"Observações ({len(access['notes'])}/{MAX_NOTES})")
                        st.write(access["notes"])
                    access_edit_target = ("access", access["id"])
                    if active_edit == access_edit_target:
                        if st.button("Cancelar edição do acesso", key=f"cancel_edit_access_{access['id']}"):
                            release_ui_record_lock("access", access["id"])
                            st.session_state.pop("active_record_edit", None)
                            st.rerun()
                        access_lock_owned = ui_record_lock_owned("access", access["id"])
                        if not access_lock_owned:
                            st.error("Seu bloqueio global do acesso expirou ou pertence a outra sessão. Nenhuma gravação será aceita; cancele e reabra o registro.")
                        with st.form(f"edit_access_{access['id']}"):
                            st.markdown("**Editar acesso**")
                            c1, c2 = st.columns(2)
                            service_edit = c1.text_input("Sistema / serviço", access["service_name"])
                            username_edit = c2.text_input("Usuário / login", access["username"])
                            password_edit = st.text_input("Nova senha (deixe vazia para manter a atual)", type="password")
                            url_edit = st.text_input("URL / endereço", access["url"])
                            notes_edit = st.text_area("Observações", access["notes"], max_chars=MAX_NOTES, height=90)
                            a, b = st.columns(2)
                            save = a.form_submit_button("Salvar alterações", type="primary", disabled=not access_lock_owned)
                            delete = b.form_submit_button("Excluir acesso", disabled=not access_lock_owned)
                            if save and ui_record_lock_owned("access", access["id"], renew=False):
                                with db() as conn:
                                    if password_edit:
                                        encrypted = get_fernet().encrypt(password_edit.encode("utf-8"))
                                        conn.execute("UPDATE accesses SET service_name=?,username=?,password_encrypted=?,url=?,notes=? WHERE id=?", (service_edit.strip(), username_edit.strip(), encrypted, url_edit.strip(), clean_notes(notes_edit), access["id"]))
                                    else:
                                        conn.execute("UPDATE accesses SET service_name=?,username=?,url=?,notes=? WHERE id=?", (service_edit.strip(), username_edit.strip(), url_edit.strip(), clean_notes(notes_edit), access["id"]))
                                audit_event("UPDATE", "access", access["id"], {"service": service_edit.strip(), "password_changed": bool(password_edit)})
                                st.session_state.pop("active_record_edit", None)
                                st.success("Acesso atualizado.")
                                release_ui_record_lock("access", access["id"])
                                st.rerun()
                            elif save:
                                st.error("O bloqueio global do acesso expirou. Nenhuma alteração foi salva; cancele e reabra o registro.")
                            if delete and ui_record_lock_owned("access", access["id"], renew=False):
                                with db() as conn:
                                    conn.execute("DELETE FROM accesses WHERE id=?", (access["id"],))
                                audit_event("DELETE", "access", access["id"], {"service": access["service_name"]})
                                st.session_state.pop("active_record_edit", None)
                                st.success("Acesso excluído.")
                                release_ui_record_lock("access", access["id"])
                                st.rerun()
                            elif delete:
                                st.error("O bloqueio global do acesso expirou. Nenhuma exclusão foi realizada; cancele e reabra o registro.")
                    else:
                        if st.button("Editar acesso", key=f"open_edit_access_{access['id']}", disabled=active_edit is not None):
                            if acquire_ui_record_lock("access", access["id"]):
                                st.session_state["active_record_edit"] = access_edit_target
                                st.rerun()
                        if active_edit is not None:
                            st.caption("Finalize ou cancele a edição atual antes de editar outro registro.")

st.divider()
st.caption("Proteja o computador e os backups do banco. O acesso administrativo é um controle básico de aplicação; use HTTPS e controle de rede ao publicar o painel.")
