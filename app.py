# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from __future__ import annotations
from ui_labels import (
    SELECT_ANY, SMTP_NEW_ACCOUNT,
    TICKET_VIEW_DASHBOARD, TICKET_VIEW_LIST, TICKET_VIEW_OPTIONS, TICKET_VIEW_LABELS, TICKET_VIEW_LEGACY,
    MACHINE_VIRT_OPTIONS, MACHINE_VIRT_LABELS, VIRTUALIZATION_ROLE_STORED, label_func as ui_label_func,
    NAV_OVERVIEW, NAV_MONITORING, NAV_LICENSES, NAV_CRM, NAV_PROPOSALS, NAV_FINANCE, NAV_TICKETS, NAV_REPORTS,
    NAV_COMPANY, NAV_HTTPS_CERT, NAV_USERS, NAV_AUDIT, NAV_BACKUP, NAV_RECREATE_DB, NAV_EMAIL, NAV_EMAIL_TICKETS,
    NAV_TICKET_FIELDS, NAV_TELEGRAM, NAV_TICKET_ALERTS, NAV_CLIENTS_VIEW, NAV_CLIENTS_CREATE, NAV_MACHINES_VIEW,
    NAV_MACHINES_CREATE, NAV_ACCESSES_VIEW, NAV_ACCESSES_CREATE,
    MENU_GROUP_CLIENTS, MENU_GROUP_MACHINES, MENU_GROUP_ACCESSES, MENU_GROUP_CRM, MENU_GROUP_SETTINGS,
    MENU_GROUP_LABELS, menu_group_code, nav_code, nav_label,
    FILTER_ALL, COMPANY_ALL_LABEL, is_company_all, TICKET_PRIORITIES, TICKET_PRIORITY_ALL_LABEL,
    TIME_MODE_NONE, TIME_MODE_RANGE, TIME_MODE_STOPWATCH, TIME_MODE_OPTIONS, TIME_MODE_LABELS, time_mode_code,
    TG_EVENT_OPENING, TG_EVENT_MOVEMENT, TG_EVENT_CLOSURE, TG_EVENTS, TG_EVENT_LABELS, tg_event_code,
    ROLE_OPERATOR, ROLE_VIEWER, ROLE_DASHBOARD_VIEWER, ROLE_ADMIN, ROLE_OPTIONS, ROLE_LABELS, role_code, label_func,
)

import base64
import calendar
import hashlib
import hmac
import ipaddress
import json
import html as html_lib
import traceback
import math
import os

import re
import secrets
import shutil
from database import connect as database_connect, default_database_target, is_postgresql, IntegrityError, OperationalError, Error
import stat
import tempfile
import time
from db_batch import executemany
from contextlib import contextmanager
from datetime import datetime, timedelta, date, UTC
from http.cookies import SimpleCookie
from io import BytesIO
from pathlib import Path
from crm import money_to_cents, render_crm_page
from smtp_settings import normalize_accounts_payload, pick_active_smtp_account
from finance_integrations import SMTP_AUTH_ORDER, parse_ofx, send_configured_email, smtp_auth_preset, smtp_auth_provider_from_config, smtp_failure_detail, validate_configured_email, validate_signature_image
from security_events import log_security_event, normalize_ip as _security_normalize_ip, security_log_path
from login_unlock import format_remaining, list_login_blocks, unlock_login_blocks
from proposals import proposals_user_can_view, render_proposals_page, render_public_acceptance_page
from licensing import render_source_offer
from mfa import consume_recovery_code, encode_recovery_digests, generate_recovery_codes, generate_totp_secret, matching_totp_counter, otpauth_uri
from ticket_email import fetch_recent_emails, format_ticket_reply_subject, move_processed_emails, normalize_client_domains, persist_incoming_tickets, test_mailbox_connection, validate_email_classification_rule, validate_mailbox_settings
from ticket_customization import ALLOWED_VARIABLES, DEFAULT_REPLY_TEMPLATES, interpolate_ticket_reply, validate_field_name, validate_option, validate_selected_options, validate_template
from ticket_classification import classification_fields, classification_grid, classification_label, classification_options, descendant_ids, pending_child_fields, selected_path, validate_classification
from ticket_attachments import collect_orphaned_objects, ensure_attachment_scope_values, normalize_attachment_scope, persist_attachment, read_blob, remove_blob, ticket_attachment_scope_supported, validate_uploads
from ticket_retention import RETENTION_PERIODS, count_expired_tickets, validate_retention_config
from ticket_history import administrator_can_reopen_ticket, operator_can_triage, ticket_history_query, ticket_is_read_only
from ticket_sla import ticket_sla_deadline, visible_overdue_ticket_ids
from ticket_dashboard import DEFAULT_TICKET_QUEUE_CATEGORY, aggregate_ticket_activity_by_month, clear_ticket_selection, ticket_chart_style, ticket_month_labels, ticket_queue_predicate, visible_ticket_queue_categories
from ticket_timeline import SERVICE_MODES, TIMELINE_KIND_LABELS, WORK_CAUSES, WORK_RESULTS, activity_time_fields, activity_time_label, build_timeline, format_duration, format_elapsed, format_local_activity_datetime, matching_reply_templates, split_signature, timeline_kind, total_activity_minutes, visible_timeline_events
from ticket_fields_admin import ticket_field_removal_plan
from ticket_field_presets import INDEPENDENT_FIELDS, SUPPORT_TREE, import_ticket_field_preset, preset_definition, preset_summary
from report_layout import report_column_widths
from domain_codes import (ACTIVITY_MODE_MACHINE, ACTIVITY_MODE_TICKET, AUDIT_RESULT_ERROR, AUDIT_RESULT_OK,
                          AUDIT_RESULT_WARN, CATEGORY_STATUS_AMBIGUOUS, CATEGORY_STATUS_DOMAIN,
                          CATEGORY_STATUS_NONE, CATEGORY_STATUS_RULE, TICKET_STATUS_ACTIVE,
                          TICKET_STATUS_CANCELED, TICKET_STATUS_CLOSED, TICKET_STATUS_CODES, TICKET_STATUS_IN_PROGRESS,
                          TICKET_STATUS_NEW, TICKET_STATUS_READ_ONLY, TICKET_STATUS_RESOLVED,
                          TICKET_STATUS_SELECTABLE, TICKET_STATUS_TERMINAL, TICKET_STATUS_TRIAGE,
                          TICKET_STATUS_WAITING_CLIENT,
                          activity_mode_label, ticket_status_label)
from locale_format import currency_symbol, format_brl as _format_brl_locale, pdf_fonts
from activity_reporting import (
    ACTIVITY_ORDER_NEWEST_FIRST,
    ACTIVITY_ORDER_OPTIONS,
    activity_order_label,
    sort_activities_for_report,
)
from pagination_state import page_input_value, reset_page_on_signature_change
from ticket_notifications import format_ticket_notification, send_telegram_message, validate_telegram_settings
from ticket_worker import start_background_worker
from predictive_worker import start_background_worker as start_predictive_worker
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
from backup_streaming import (
    backup_database_limit_bytes,
)
from postgres_backup import create_encrypted_postgres_backup, restore_encrypted_postgres_backup
from client_scope import client_selector_options, ensure_client_scope_schema, get_allowed_client_ids, get_user_client_scope, is_client_allowed, set_user_client_scope, sql_client_filter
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
    clear_monitoring_schema_cache,
    mark_monitoring_schema_ready,
    open_telemetry_db,
    list_mib_profiles,
    list_snmp_collector_agents,
)
from monitoring_ui import render_monitoring_page
from monitoring_host_tags import normalize_monitoring_host_tags, replace_monitoring_host_tags
from monitoring_reports import load_monitoring_snapshot_for_reports, render_monitoring_reports_ui
from server_time import format_server_datetime, server_now_iso, parse_timestamp
from session_logging import configure_session_logger, log_session_event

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
from reportlab.platypus import Flowable, Image as ReportImage, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
import log_paths

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(dotenv_path=BASE_DIR / ".env", override=False)
# PostgreSQL is the sole runtime backend; DATABASE_URL is authoritative.
DATABASE_URL = default_database_target()
DB_PATH = DATABASE_URL
TLS_CERT_PATH = Path(os.getenv("TLS_CERT_PATH", str(BASE_DIR / "tls" / "server.crt")))
TLS_KEY_PATH = Path(os.getenv("TLS_KEY_PATH", str(BASE_DIR / "tls" / "server.key")))
PUBLIC_APP_URL = os.getenv("PUBLIC_APP_URL", "").strip()
SESSION_COOKIE_GATEWAY_URL = os.getenv("SESSION_COOKIE_GATEWAY_URL", "").strip()
MAX_NOTES = 5000
MAX_ACTIVITY_DESCRIPTION = 5000
MAX_REPORT_LOGO_BYTES = 2 * 1024 * 1024
MAX_REPORT_MACHINE_ROWS = 5000
SESSION_TIMEOUT_OPTIONS = (5, 10, 15, 20, 25, 30, 35)
TICKET_POLL_INTERVAL_OPTIONS = (2, 5, 10, 15, 20)
CLIENT_SERVICE_TYPE_OPTIONS = ("VIP", "NORMAL", "AVULSO")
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
    "monitoring": "Monitoração",
}
AUTH_COOKIE_NAME = "synapse_admin_session_v2"
LEGACY_AUTH_COOKIE_NAME = "controle_clientes_session_v1"
AUTH_COOKIE_CONTROLLER_KEY = "controle_clientes_cookie_controller"
BACKUP_KDF_ITERATIONS = 600_000
INTERFACE_PALETTES = {
    "Escuro": {
        "Azul ártico": {"background": "#0E1117", "surface": "#161B22", "text": "#E6EDF3", "muted": "#A7B3C2", "accent": "#55C2E8", "button": "#1C6EA4", "border": "#303B49"},
        "Violeta noturno": {"background": "#100D18", "surface": "#1A1625", "text": "#F0EAF8", "muted": "#B7ACC8", "accent": "#B79CFF", "button": "#6A4FC8", "border": "#3A304A"},
        "Verde profundo": {"background": "#0C1512", "surface": "#14221C", "text": "#E5F3EA", "muted": "#A7C0B0", "accent": "#53D69A", "button": "#1C7F55", "border": "#2B4638"},
        "Rubi": {"background": "#111015", "surface": "#1D1920", "text": "#F4EDF0", "muted": "#C1AAB2", "accent": "#F27A92", "button": "#B23A55", "border": "#45313A"},
        "Âmbar noturno": {"background": "#14110B", "surface": "#201B10", "text": "#F5EFDE", "muted": "#C7B98F", "accent": "#E5B94B", "button": "#8F660F", "border": "#49402A"},
        "Oceano": {"background": "#07151A", "surface": "#10242C", "text": "#E3F5FA", "muted": "#A6C4CE", "accent": "#48D7E8", "button": "#14738A", "border": "#24424B"},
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

# Cores das etiquetas e filtros da linha do tempo do chamado (mesmo par de cores nos dois temas).
TIMELINE_COLORS = {
    "Escuro": {
        "client": {"fg": "#BFE9F8", "sel_fg": "#EAF8FD", "bd": "#55C2E8", "bg": "rgba(85,194,232,0.14)", "sel": "rgba(85,194,232,0.34)", "dashed": False},
        "recv": {"fg": "#DCD2FF", "sel_fg": "#F1EDFF", "bd": "#9C8CF5", "bg": "rgba(156,140,245,0.16)", "sel": "rgba(156,140,245,0.36)", "dashed": False},
        "internal": {"fg": "var(--syn-text)", "sel_fg": "var(--syn-text)", "bd": "#8A94A6", "bg": "rgba(138,148,166,0.14)", "sel": "rgba(138,148,166,0.34)", "dashed": False},
        "system": {"fg": "var(--syn-muted)", "sel_fg": "var(--syn-text)", "bd": "var(--syn-muted)", "bg": "transparent", "sel": "rgba(200,208,220,0.16)", "dashed": True},
    },
    "Claro": {
        "client": {"fg": "#0B5E80", "sel_fg": "#0A4F6C", "bd": "#1E8FC0", "bg": "rgba(30,143,192,0.10)", "sel": "rgba(30,143,192,0.22)", "dashed": False},
        "recv": {"fg": "#4E3AA6", "sel_fg": "#3E2D88", "bd": "#7B66D9", "bg": "rgba(123,102,217,0.10)", "sel": "rgba(123,102,217,0.22)", "dashed": False},
        "internal": {"fg": "var(--syn-text)", "sel_fg": "var(--syn-text)", "bd": "#7C8797", "bg": "rgba(124,135,151,0.10)", "sel": "rgba(124,135,151,0.22)", "dashed": False},
        "system": {"fg": "var(--syn-muted)", "sel_fg": "var(--syn-text)", "bd": "var(--syn-muted)", "bg": "transparent", "sel": "rgba(60,75,95,0.12)", "dashed": True},
    },
}


def timeline_color_vars(mode) -> str:
    palette = TIMELINE_COLORS.get(mode, TIMELINE_COLORS["Escuro"])
    return " ".join(f"--tl-{kind}-{prop.replace('_', '-')}:{value};" for kind, colors in palette.items() for prop, value in colors.items() if prop != "dashed")


st.set_page_config(page_title="Synapse Admin", page_icon="🧠", layout="wide")


def _pem_certificate(pem: bytes) -> x509.Certificate:
    match = re.search(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.DOTALL)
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
    start = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=UTC)
    end = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=UTC)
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
    now_utc = datetime.now(UTC)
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
            raise ValueError("Nome DNS inválido.") from None
        san_name = x509.DNSName(hostname.encode("idna").decode("ascii"))
    now_utc = datetime.now(UTC)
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
        drawing.add(String(label_width - 8, y + 3, shown_label, fontName=pdf_fonts()[0], fontSize=7, fillColor=colors.HexColor("#293b49"), textAnchor="end"))
        bar_width = max(2, plot_width * count / maximum)
        drawing.add(Rect(label_width, y, bar_width, 11, strokeColor=None, fillColor=colors.HexColor("#2878a9")))
        drawing.add(String(label_width + bar_width + 4, y + 2, str(count), fontName=pdf_fonts()[1], fontSize=8, fillColor=colors.HexColor("#17212b")))
    return drawing


class PagedTable(Flowable):
    """Tabela longa de PDF montada página a página, com o cabeçalho repetido.

    O ``Table.split`` do reportlab deixa de dividir a tabela depois de um split feito com
    pouco espaço no fim da página (LayoutError "too large on page N" em relatórios com
    milhares de linhas) e remede a tabela inteira a cada página. Aqui a altura de cada
    linha é medida uma vez e cada página leva só as linhas que cabem nela.
    """

    def __init__(self, header, rows, col_widths, style, heights=None, header_height=None, offset=0, full_height=0.0):
        super().__init__()
        self.full_height = float(full_height)
        self.header = list(header)
        self.rows = list(rows)
        self.col_widths = list(col_widths)
        self.style = style
        self._heights = heights
        self._header_height = header_height
        self._offset = int(offset)
        self._used = 0
        self._table = None
        self._prepared = False
        self._prefix = None

    def _make(self, rows):
        table = Table([self.header] + list(rows), colWidths=self.col_widths, repeatRows=1 if self.header else 0, hAlign="LEFT")
        table.setStyle(self.style)
        return table

    def _measure_once(self, avail_width):
        if self._heights is not None:
            return
        self._header_height = self._make([]).wrap(avail_width, 1e6)[1] if self.header else 0.0
        self._heights = [self._make([row]).wrap(avail_width, 1e6)[1] for row in self.rows]

    def _sums(self):
        if self._prefix is None:
            prefix = [0.0]
            for height in self._heights:
                prefix.append(prefix[-1] + height)
            self._prefix = prefix
        return self._prefix

    def _is_last(self):
        return self._offset + self._used >= len(self.rows)

    def _fit(self, avail_width, avail_height):
        prefix = self._sums()
        header = self._header_height or 0.0
        base = prefix[self._offset]
        limit = avail_height - 2
        count = 0
        while self._offset + count < len(self.rows) and header + prefix[self._offset + count + 1] - base <= limit:
            count += 1
        count = max(1, count)
        while True:  # a tabela real pode ficar alguns pontos acima da soma das linhas
            table = self._make(self.rows[self._offset: self._offset + count])
            width, height = table.wrap(avail_width, avail_height)
            if height <= limit or count <= 1:
                break
            count -= 1
        self._used = count
        self._table = table
        self._width, self._page_height = width, height

    def _total(self):
        prefix = self._sums()
        return (self._header_height or 0.0) + prefix[-1] - prefix[self._offset]

    def wrap(self, avail_width, avail_height):
        self._measure_once(avail_width)
        if self._prepared:  # página já montada no split: o frame desenha só ela
            self._prepared = False
            self._height = self._page_height
            return self._width, self._height
        self._fit(avail_width, avail_height)
        self._height = self._page_height if self._is_last() else self._total()
        return self._width, self._height

    def split(self, avail_width, avail_height):
        if self._table is None or self._page_height > avail_height - 1:
            self._fit(avail_width, avail_height)
        if self._used <= 1 and self._page_height > avail_height - 1:
            return []  # nem a primeira linha cabe: o template muda de página
        if self._is_last():
            return [self]
        if (not self._is_last() and avail_height < self.full_height * 0.35
                and self._page_height < self.full_height * 0.45 and self._next_row_fits_page()):
            return []  # sobra só um cantinho da página: começa na próxima
        self._prepared = True
        return [self, PagedTable(self.header, self.rows, self.col_widths, self.style, self._heights, self._header_height, self._offset + self._used, self.full_height)]

    def _next_row_fits_page(self):
        nxt = self._offset + self._used
        if nxt >= len(self.rows):
            return False
        return (self._header_height or 0.0) + self._heights[nxt] <= self.full_height

    def draw(self):
        self._table.drawOn(self.canv, 0, 0)

    def getSpaceBefore(self):
        return 0

    def getSpaceAfter(self):
        return 0


class CachedParagraph(Paragraph):
    """Paragraph que reaproveita a quebra de linhas quando medido de novo com a mesma largura.

    Em relatórios de milhares de linhas o reportlab mede a tabela restante em cada página;
    sem cache isso leva minutos. O cache é descartado se o parágrafo for dividido.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._wrap_key = None
        self._wrap_size = (0, 0)

    def wrap(self, availWidth, availHeight):
        if self._wrap_key == availWidth:
            return self._wrap_size
        size = super().wrap(availWidth, availHeight)
        self._wrap_key, self._wrap_size = availWidth, size
        return size

    def split(self, *args, **kwargs):
        self._wrap_key = None
        return super().split(*args, **kwargs)


def pdf_cell_limits(widths, page_height, font_size=7, leading=9, vertical_margin=26, reserve=60):
    """Caracteres por célula que cabem na página: nenhuma linha pode ficar maior que o espaço útil."""
    usable_lines = max(3, int((page_height - vertical_margin * mm - reserve) * 0.9 / leading))
    return [max(40, int(max(1.0, width) / (font_size * 0.55)) * usable_lines) for width in widths]


def _pdf_clip(value, limit):
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return _report_escape(text)
    return _report_escape(text[:limit]) + f" … (+{len(text) - limit} caracteres)"


def build_report_artifacts(title: str, summary: list[str], sections: list[dict], company_name: str = "", logo_bytes: bytes | None = None):
    """Return PDF bytes generated from report sections, optional charts and branding."""
    output = BytesIO()
    page_size = landscape(A4)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ReportTitle", parent=styles["Title"], fontName=pdf_fonts()[1], fontSize=18, leading=22, alignment=TA_CENTER, spaceAfter=8)
    summary_style = ParagraphStyle("ReportSummary", parent=styles["BodyText"], fontName=pdf_fonts()[0], fontSize=9, leading=13, spaceAfter=2)
    section_style = ParagraphStyle("ReportSection", parent=styles["Heading2"], fontName=pdf_fonts()[1], fontSize=12, leading=15, spaceBefore=10, spaceAfter=5)
    cell_style = ParagraphStyle("ReportCell", parent=styles["BodyText"], fontName=pdf_fonts()[0], fontSize=7, leading=9, wordWrap="CJK")
    header_style = ParagraphStyle("ReportHeader", parent=cell_style, fontName=pdf_fonts()[1], textColor=colors.white)
    story = []
    if logo_bytes:
        logo_image = ReportImage(BytesIO(logo_bytes), width=42 * mm, height=22 * mm, kind="proportional")
        logo_image.hAlign = "CENTER"
        story.extend([logo_image, Spacer(1, 2 * mm)])
    if company_name.strip():
        story.append(Paragraph(_report_escape(company_name.strip()), ParagraphStyle("ReportCompany", parent=summary_style, fontName=pdf_fonts()[1], fontSize=11, alignment=TA_CENTER, spaceAfter=4)))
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
            col_widths = report_column_widths(headers, rows, page_size[0] - 24 * mm)
            cell_limits = pdf_cell_limits(col_widths, page_size[1])
            data = [[CachedParagraph(_report_escape(head), header_style) for head in headers]]
            shown_rows = rows or [["Nenhum registro."] + [""] * (len(headers) - 1)]
            for row in shown_rows:
                normalized = list(row) + [""] * max(0, len(headers) - len(row))
                data.append([CachedParagraph(_pdf_clip(value, cell_limits[index]), cell_style) for index, value in enumerate(normalized[:len(headers)])])
            table_style = TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#245579")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa7b2")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f6f8")]),
            ])
            table = PagedTable(data[0], data[1:], col_widths, table_style, full_height=page_size[1] - 26 * mm - 12)
            story.extend([table, Spacer(1, 3 * mm)])
        elif not section.get("description"):
            story.append(Paragraph("Nenhum dado cadastrado.", summary_style))

    def footer(canvas, doc):
        from report_layout import pdf_page_footer
        pdf_page_footer(canvas, doc, page_size[0], margin=12 * mm)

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
    conn = database_connect(DATABASE_URL, schema="app")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def load_interface_preferences(user_id):
    with db() as conn:
        conn.execute(
            "INSERT INTO user_interface_preferences(user_id,theme_mode,palette) "
            "VALUES(%s,'Escuro','Azul ártico') ON CONFLICT(user_id) DO NOTHING",
            (user_id,),
        )
        row = conn.execute("SELECT theme_mode,palette FROM user_interface_preferences WHERE user_id=%s", (user_id,)).fetchone()
    mode = row["theme_mode"] if row and row["theme_mode"] in INTERFACE_PALETTES else "Escuro"
    palette = row["palette"] if row and row["palette"] in INTERFACE_PALETTES[mode] else next(iter(INTERFACE_PALETTES[mode]))
    return mode, palette


def save_interface_preferences(user_id, mode, palette):
    if mode not in INTERFACE_PALETTES or palette not in INTERFACE_PALETTES[mode]:
        return
    with db() as conn:
        conn.execute("""INSERT INTO user_interface_preferences(user_id,theme_mode,palette) VALUES(%s,%s,%s)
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
    # Botões primários: fundo próprio (texto branco com contraste >= 4,5:1 no modo escuro).
    primary_fill = palette.get("button", palette["accent"])
    primary_text = "#FFFFFF"
    css = f"""
    <style>
    :root {{ {timeline_color_vars(mode)} color-scheme:{'dark' if mode == 'Escuro' else 'light'}; --syn-bg:{palette['background']}; --syn-surface:{palette['surface']}; --syn-text:{palette['text']}; --syn-muted:{palette['muted']}; --syn-accent:{palette['accent']}; --syn-primary:{primary_fill}; --syn-primary-text:{primary_text}; --syn-border:{palette['border']}; --background-color:{palette['background']}; --secondary-background-color:{palette['surface']}; --text-color:{palette['text']}; --primary-color:{palette['accent']}; }}
    html {{ font-size:110% !important; }}
    html, body, .stApp, [data-testid="stAppViewContainer"], section.main {{ background:var(--syn-bg) !important; color:var(--syn-text) !important; color-scheme:{'dark' if mode == 'Escuro' else 'light'}; }}
    [data-testid="stHeader"] {{ background:var(--syn-bg); }}
    [data-testid="stSidebar"] {{ background:var(--syn-surface); border-right:1px solid var(--syn-border); color:var(--syn-text); }}
    [data-testid="stSidebar"] :is(p,span,label,div,h1,h2,h3,h4,li) {{ color:var(--syn-text); }}
    .stApp :is(h1,h2,h3,h4,h5,p,li,label,legend,summary,strong,em) {{ color:var(--syn-text); }}
    [data-testid="stMarkdownContainer"], [data-testid="stMarkdownContainer"] :is(p,li,strong,em,blockquote) {{ color:var(--syn-text); }}
    [data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] *, [data-testid="stCaptionContainer"] p {{ color:var(--syn-muted) !important; opacity:1 !important; }}
    [data-testid="stMetric"] {{ background:var(--syn-surface); border:1px solid var(--syn-border); border-radius:12px; padding:14px; }}
    [data-testid="stMetricLabel"], [data-testid="stMetricLabel"] *, [data-testid="stMetricValue"], [data-testid="stMetricDelta"] {{ color:var(--syn-text) !important; }}
    [data-testid="stTextInput"] input, [data-testid="stNumberInput"] input, [data-testid="stTextArea"] textarea, [data-testid="stSelectbox"] [data-baseweb="select"], [data-testid="stSelectbox"] [data-baseweb="select"] *, [data-testid="stMultiSelect"] [data-baseweb="select"], [data-testid="stMultiSelect"] [data-baseweb="select"] *, [data-testid="stDateInput"] input, [data-testid="stTimeInput"] input {{ background-color:var(--syn-surface) !important; color:var(--syn-text) !important; border-color:var(--syn-border) !important; }}
    [data-testid="stNumberInput"] button {{ background:var(--syn-surface) !important; color:var(--syn-text) !important; border-color:var(--syn-border) !important; }}
    [data-testid="stNumberInput"] button :is(span,svg) {{ color:var(--syn-text) !important; fill:currentColor !important; }}
    [data-testid="stSelectbox"] :is(.react-aria-ComboBox, [data-rac][role="group"]), [data-testid="stSelectbox"] [role="combobox"], [data-testid="stMultiSelect"] [role="combobox"] {{ background-color:var(--syn-surface) !important; color:var(--syn-text) !important; border-color:var(--syn-border) !important; }}
    [data-testid="stSelectbox"] input::placeholder, [data-testid="stMultiSelect"] input::placeholder {{ color:var(--syn-muted) !important; opacity:1 !important; }}
    [data-testid="stSelectbox"] :is(svg, button[aria-label="Open"]) {{ color:var(--syn-muted) !important; fill:currentColor !important; background:transparent !important; }}
    [data-testid="stSelectbox"] :is(svg, button[aria-label="Open"]):hover {{ color:var(--syn-accent) !important; }}
    .react-aria-Popover, [role="listbox"], [role="listbox"] [role="option"] {{ background-color:var(--syn-surface) !important; color:var(--syn-text) !important; }}
    [data-testid="stMultiSelect"] [data-baseweb="tag"] {{ background:var(--syn-bg) !important; color:var(--syn-text) !important; border:1px solid var(--syn-border) !important; }}
    [data-testid="stMultiSelect"] input {{ color:var(--syn-text) !important; }}
    input::placeholder, textarea::placeholder {{ color:var(--syn-muted) !important; opacity:1; }}
    [data-baseweb="popover"], [data-baseweb="menu"], [role="listbox"], [role="option"], [data-testid="stPopover"] {{ background:var(--syn-surface) !important; color:var(--syn-text) !important; }}
    [data-testid="stPopoverBody"], [data-testid="stPopoverBody"] :is(p,span,label,div) {{ background:var(--syn-surface) !important; color:var(--syn-text) !important; }}
    [data-testid="stPopoverBody"] [data-testid="stWidgetLabel"] p, [data-testid="stPopoverBody"] small {{ color:var(--syn-muted) !important; }}
    [role="option"] *, [data-baseweb="menu"] * {{ color:var(--syn-text) !important; }}
    [data-testid="stCheckbox"] label, [data-testid="stRadio"] label, [data-testid="stMultiSelect"] label {{ color:var(--syn-text) !important; }}
    [data-testid="stDataFrame"], [data-testid="stTable"], [data-testid="stDataEditor"] {{ background:var(--syn-surface); color:var(--syn-text); border:1px solid var(--syn-border); border-radius:8px; color-scheme:{'dark' if mode == 'Escuro' else 'light'}; }}
    [data-testid="stExpander"], [data-testid="stForm"], [data-testid="stDialog"] {{ border-color:var(--syn-border); }}
    /* Diálogos (st.dialog) são montados fora da raiz do app: aplica a paleta de novo. */
    [data-testid="stDialog"] section[role="dialog"], [data-testid="stDialog"] [role="dialog"] {{ background:var(--syn-surface) !important; color:var(--syn-text) !important; border:1px solid var(--syn-border) !important; }}
    [data-testid="stDialog"] :is(h1,h2,h3,h4,p,span,label,li) {{ color:var(--syn-text) !important; }}
    [data-testid="stDialog"] [data-testid="stWidgetLabel"] :is(p,label) {{ color:var(--syn-muted) !important; }}
    [data-testid="stDialog"] [data-testid="stCaptionContainer"], [data-testid="stDialog"] [data-testid="stCaptionContainer"] * {{ color:var(--syn-muted) !important; }}
    [data-testid="stDialog"] button[aria-label="Close"], [data-testid="stDialog"] button[aria-label="Close"] * {{ color:var(--syn-muted) !important; fill:currentColor !important; }}
    [data-testid="stExpander"] details, [data-testid="stExpander"] details > summary, [data-testid="stExpander"] details > summary *, [data-testid="stExpander"] details > summary::before {{ background:var(--syn-surface) !important; background-image:none !important; color:var(--syn-text) !important; opacity:1 !important; box-shadow:none !important; }}
    [data-testid="stExpander"] summary svg {{ fill:currentColor !important; }}
    [data-testid="stExpander"] summary [data-testid="stIconMaterial"] {{ font-size:0 !important; line-height:0 !important; width:1rem; height:1rem; display:inline-block; position:relative; flex:0 0 1rem; }}
    [data-testid="stExpander"] summary [data-testid="stIconMaterial"]::after {{ content:""; position:absolute; width:0.42rem; height:0.42rem; left:0.25rem; top:0.12rem; border-right:2px solid currentColor; border-bottom:2px solid currentColor; transform:rotate(45deg); transition:transform 120ms ease; }}
    [data-testid="stExpander"] details[open] > summary [data-testid="stIconMaterial"]::after {{ transform:rotate(225deg); top:0.3rem; }}
    [data-testid="stTabs"] button {{ color:var(--syn-text); }}
    [data-testid="stButton"] button, [data-testid="stDownloadButton"] button, [data-testid="stFormSubmitButton"] button {{ background:var(--syn-surface); border:1px solid var(--syn-border); color:var(--syn-text); }}
    [data-testid="stLinkButton"] a {{ background:var(--syn-surface) !important; border:1px solid var(--syn-border) !important; color:var(--syn-text) !important; }}
    [data-testid="stButton"] button:hover, [data-testid="stDownloadButton"] button:hover {{ border-color:var(--syn-accent); color:var(--syn-accent); }}
    [data-testid="stPopover"] button {{ background:var(--syn-surface) !important; border:1px solid var(--syn-border) !important; color:var(--syn-text) !important; }}
    [data-testid="stPopover"] button :is(span,svg) {{ color:var(--syn-text) !important; fill:currentColor !important; }}
    #synapse-dashboard-fullscreen-recovery {{ background:var(--syn-surface) !important; border-color:var(--syn-accent) !important; color:var(--syn-text) !important; }}
    button[kind^="primary"], [data-testid^="stBaseButton-primary"], [data-testid="stLinkButton"] a[kind="primary"] {{ background:var(--syn-primary) !important; border-color:var(--syn-primary) !important; color:var(--syn-primary-text) !important; font-weight:650; }}
    button[kind^="primary"] :is(p,span,div,svg), [data-testid^="stBaseButton-primary"] :is(p,span,div,svg), [data-testid="stLinkButton"] a[kind="primary"] :is(p,span,svg) {{ color:var(--syn-primary-text) !important; fill:currentColor !important; }}
    button[kind^="primary"]:hover, [data-testid^="stBaseButton-primary"]:hover, [data-testid="stLinkButton"] a[kind="primary"]:hover {{ background:color-mix(in srgb, var(--syn-primary) 85%, #000) !important; border-color:color-mix(in srgb, var(--syn-primary) 85%, #000) !important; color:var(--syn-primary-text) !important; }}
    [data-testid="stAlert"], [data-testid="stAlert"] > div, [data-testid="stAlert"] [role="alert"] {{ background:var(--syn-surface) !important; background-image:none !important; border-color:var(--syn-border) !important; color:var(--syn-text) !important; }}
    [data-testid="stAlert"] *, [data-testid="stAlert"] :is(p,span,div,svg) {{ color:var(--syn-text) !important; fill:currentColor !important; opacity:1 !important; }}
    /* These tiny activity/fullscreen iframes are script-only and are not UI.
       Use ":has(> ...)" (direct child) only: the plain ":has(iframe)" also
       matched every ancestor wrapper and hid the whole page. */
    [data-testid="stElementContainer"]:has(> iframe[title="Acompanhamento seguro de atividade da sessão"]),
    [data-testid="stElementContainer"]:has(> iframe[title="Controle de tela cheia"]) {{
        display:none !important; flex:none !important; width:0 !important; height:0 !important;
        min-height:0 !important; max-height:0 !important; margin:0 !important; padding:0 !important;
        overflow:hidden !important;
    }}
    hr {{ border-color:var(--syn-border); }}
    a {{ color:var(--syn-accent) !important; }}
    /* Chamados 1.6.21 · etiquetas da linha do tempo e abas de interação */
    .syn-badge {{ display:inline-block; padding:0.05rem 0.55rem; border-radius:999px; font-size:0.78rem; font-weight:600; line-height:1.45; border:1px solid var(--syn-border); white-space:nowrap; }}
    .syn-badge-client {{ color:var(--tl-client-fg); border-color:var(--tl-client-bd); background:var(--tl-client-bg); }}
    .syn-badge-recv {{ color:var(--tl-recv-fg); border-color:var(--tl-recv-bd); background:var(--tl-recv-bg); }}
    .syn-badge-internal {{ color:var(--tl-internal-fg); border-color:var(--tl-internal-bd); background:var(--tl-internal-bg); }}
    .syn-badge-system {{ color:var(--tl-system-fg); background:transparent; border-color:var(--tl-system-bd); border-style:dashed; }}
    .syn-tl-client {{ border-left:3px solid var(--tl-client-bd); }}
    .syn-tl-recv {{ border-left:3px solid var(--tl-recv-bd); }}
    .syn-tl-internal {{ border-left:3px solid var(--syn-muted); }}
    .syn-tl-system {{ border-left:3px solid var(--syn-border); }}
    .syn-ticket-meta {{ color:var(--syn-muted); margin-top:-0.4rem; margin-bottom:0.6rem; }}
    .syn-ticket-meta b {{ color:var(--syn-text); font-weight:600; }}
    [class*="st-key-ticket_tab_reply_"] button {{ box-shadow: inset 0 0 0 1px #55C2E8, inset 4px 0 0 0 #55C2E8; }}
    [class*="st-key-ticket_tab_note_"] button {{ box-shadow: inset 0 0 0 1px #E3B341, inset 4px 0 0 0 #E3B341; }}
    [class*="st-key-ticket_tab_activity_"] button {{ box-shadow: inset 0 0 0 1px #3FB950, inset 4px 0 0 0 #3FB950; }}
    /* File uploader do Streamlit em português (a estrutura do widget fica intacta) */
    [data-testid="stFileUploaderDropzone"] button, [data-testid="stFileUploaderDropzone"] button * {{ font-size:0 !important; line-height:0 !important; }}
    [data-testid="stFileUploaderDropzone"] {{ background:var(--syn-surface); border:1px dashed var(--syn-border); }}
    [data-testid="stFileUploaderDropzone"] button {{ background:#1C6EA4 !important; border-color:#1C6EA4 !important; }}
    [data-testid="stFileUploaderDropzone"] button::after {{ content:"Escolher arquivos"; font-size:0.875rem; line-height:1.4; color:#FFFFFF; }}
    [data-testid="stFileUploaderDropzone"] button svg {{ display:none; }}
    [data-testid="stFileUploaderDropzoneInstructions"] > div > span, [data-testid="stFileUploaderDropzoneInstructions"] small {{ font-size:0 !important; line-height:0 !important; }}
    [data-testid="stFileUploaderDropzoneInstructions"] > div::after {{ content:"Arraste o arquivo aqui ou use o botão ao lado"; font-size:0.85rem; color:var(--syn-muted); }}
    [data-testid="stFileUploaderDropzoneInstructions"] small::after {{ content:"máx. 20 MB por arquivo"; font-size:0.75rem; color:var(--syn-muted); }}
    [data-testid="stFileUploaderDropzone"] section {{ color:var(--syn-muted); }}
    /* Filtro da linha do tempo (pills): seleção em azul da paleta, não em vermelho */
    [data-testid="stButtonGroup"] button[aria-pressed="true"], [data-testid="stBaseButton-pillsActive"] {{ background:var(--syn-primary) !important; border-color:var(--syn-primary) !important; color:var(--syn-primary-text) !important; }}
    [data-testid="stButtonGroup"] button[aria-pressed="true"] * {{ color:var(--syn-primary-text) !important; fill:currentColor !important; }}
    [data-testid="stButtonGroup"] button {{ color:var(--syn-text); }}
    /* Rótulos das abas do chamado: cor herdada e caixa alta removida */
    [class*="st-key-ticket_tab_"] button p {{ text-transform:none; letter-spacing:0; }}
    /* 1.6.43 · Tema nativo do Streamlit (⋮ > Theme: System/Light/Dark) pode divergir
       do tema do perfil. Menu ⋮, tooltips, toasts, spinner e barra de ferramentas de
       elemento usam cores claras fixas no Streamlit, mas o texto herda a paleta do perfil
       (branco sobre branco no modo Escuro). Variáveis nativas e chrome seguem o perfil. */
    :root, html:root, body, .stApp {{ --background-color:var(--syn-bg) !important; --secondary-background-color:var(--syn-surface) !important; --text-color:var(--syn-text) !important; --primary-color:var(--syn-accent) !important; }}
    [data-testid="stMainMenuPopover"], [data-testid="stElementToolbarButtonContainer"], [data-testid="stTooltipContent"], [role="tooltip"], [data-testid="stToast"], [data-testid="stNotificationContent"], [data-testid="stStatusWidget"], [data-testid="stSpinner"], [data-testid="stSpinnerContainer"] {{ background-color:var(--syn-surface) !important; background-image:none !important; border-color:var(--syn-border) !important; color:var(--syn-text) !important; }}
    [data-testid="stMainMenuPopover"] :is(p,span,div,li,button,label,svg), [data-testid="stMainMenuPopover"] [role="menuitem"] *, [data-testid="stTooltipContent"] :is(p,span,div,li,code,strong,em), [role="tooltip"] :is(p,span,div,li,code), [data-testid="stToast"] :is(p,span,div,li,svg), [data-testid="stStatusWidget"] :is(p,span,div), [data-testid="stSpinner"] :is(p,span,div) {{ color:var(--syn-text) !important; fill:currentColor !important; opacity:1 !important; }}
    [data-testid="stMainMenuPopover"] [role="menuitem"] {{ color:var(--syn-text) !important; }}
    [data-testid="stMainMenuPopover"] [role="menuitem"]:hover, [data-testid="stMainMenuPopover"] [role="menuitem"]:focus, [data-testid="stMainMenuPopover"] [role="menuitem"][aria-checked="true"] {{ background-color:var(--syn-bg) !important; }}
    [data-testid="stMainMenuPopover"] hr {{ border-color:var(--syn-border) !important; }}
    [data-testid="stTooltipContent"] {{ border:1px solid var(--syn-border) !important; border-radius:6px; box-shadow:0 6px 18px rgba(0,0,0,.35) !important; }}
    [data-testid="stToast"] {{ border:1px solid var(--syn-border) !important; box-shadow:0 6px 18px rgba(0,0,0,.35) !important; }}
    [data-testid="stElementToolbarButtonContainer"] {{ border:1px solid var(--syn-border) !important; }}
    [data-testid="stElementToolbarButton"] :is(svg,span), [data-testid="stElementToolbarButtonIcon"], [data-testid="stBaseButton-elementToolbar"] :is(svg,span) {{ color:var(--syn-muted) !important; fill:currentColor !important; }}
    [data-testid="stElementToolbarButton"]:hover :is(svg,span), [data-testid="stBaseButton-elementToolbar"]:hover :is(svg,span) {{ color:var(--syn-text) !important; }}
    [data-testid="stTooltipIcon"] svg {{ fill:var(--syn-muted) !important; color:var(--syn-muted) !important; }}
    [data-testid="stTooltipHoverTarget"]:hover [data-testid="stTooltipIcon"] svg {{ fill:var(--syn-text) !important; }}
    [data-testid="stCode"], [data-testid="stCodeBlock"], [data-testid="stCode"] pre, [data-testid="stCode"] code, [data-testid="stCode"] :is(span,div,p) {{ background-color:var(--syn-surface) !important; color:var(--syn-text) !important; border-color:var(--syn-border) !important; }}
    [data-testid="stCode"] {{ border:1px solid var(--syn-border) !important; }}
    </style>
    """
    st.markdown(css, unsafe_allow_html=True)


# Filtros da linha do tempo: as mesmas variáveis --tl-<tipo>-* usadas nas etiquetas (syn-badge-*).
TIMELINE_LEGEND_HTML = (
    "<div class='syn-tl-legend'>"
    "<span class='syn-badge syn-badge-client'>Enviado ao cliente</span> = e-mail/aviso que saiu · "
    "<span class='syn-badge syn-badge-recv'>Recebido</span> = e-mail do solicitante · "
    "<span class='syn-badge syn-badge-internal'>🔒 Interno</span> = nota e atividade sem envio · "
    "<span class='syn-badge syn-badge-system'>Sistema</span> = mudanças de status, prioridade, responsável e classificação."
    "</div>"
)


def timeline_filter_styles(ticket_id, kinds) -> str:
    """CSS que pinta cada filtro (pill) com a cor do rótulo correspondente na linha do tempo."""
    key_class = f"st-key-ticket_timeline_kinds_{int(ticket_id)}"
    rules = [".syn-tl-legend { color:var(--syn-muted); font-size:0.86rem; line-height:2.1; }",
             ".syn-tl-legend .syn-badge { vertical-align:middle; }"]
    for index, kind in enumerate(kinds, start=1):
        colors = TIMELINE_COLORS["Escuro"].get(kind)
        if not colors:
            continue
        style = "dashed" if colors["dashed"] else "solid"
        var = f"--tl-{kind}"
        base = f'.{key_class} [data-testid="stButtonGroup"] button:nth-of-type({index})'
        rules.append(f"{base} {{ color:var({var}-fg) !important; background:var({var}-bg) !important; border:1px {style} var({var}-bd) !important; }}")
        rules.append(f"{base} * {{ color:var({var}-fg) !important; }}")
        rules.append(f"{base}:hover {{ background:var({var}-sel) !important; }}")
        rules.append(f"{base}[aria-pressed=\"true\"] {{ color:var({var}-sel-fg) !important; background:var({var}-sel) !important; border:1px solid var({var}-bd) !important; font-weight:650; }}")
        rules.append(f"{base}[aria-pressed=\"true\"] * {{ color:var({var}-sel-fg) !important; }}")
    return "<style>" + "\n".join(rules) + "</style>"


def merge_tickets(conn, source_ticket_id: int, target_ticket_id: int, actor_user_id: int, actor_name: str, reason: str = "") -> None:
    """Merge duplicate ticket into its canonical target without deleting its audit trail."""
    source_ticket_id, target_ticket_id = int(source_ticket_id), int(target_ticket_id)
    if source_ticket_id == target_ticket_id:
        raise ValueError("Selecione dois chamados diferentes.")
    actor = conn.execute("SELECT role,active FROM users WHERE id=%s", (int(actor_user_id),)).fetchone()
    if not actor or not actor["active"] or actor["role"] != "admin":
        raise PermissionError("Somente um administrador ativo pode mesclar chamados.")
    source = conn.execute("SELECT id,merged_into_ticket_id,is_archived,status FROM tickets WHERE id=%s", (source_ticket_id,)).fetchone()
    target = conn.execute("SELECT id,merged_into_ticket_id,is_archived,status FROM tickets WHERE id=%s", (target_ticket_id,)).fetchone()
    if not source or not target:
        raise ValueError("Chamado de origem ou destino não existe.")
    if ticket_is_read_only(source["status"]) or ticket_is_read_only(target["status"]):
        raise ValueError("Chamados resolvidos/fechados são somente leitura; reabra-os antes de mesclar.")
    if source["merged_into_ticket_id"] is not None:
        raise ValueError("Este chamado já foi mesclado; não é possível mesclá-lo novamente.")
    if target["merged_into_ticket_id"] is not None:
        raise ValueError("O destino já é um chamado mesclado. Selecione o chamado principal.")
    if target["is_archived"]:
        raise ValueError("O chamado principal não pode estar arquivado.")
    if conn.execute("SELECT 1 FROM tickets WHERE merged_into_ticket_id=%s LIMIT 1", (source_ticket_id,)).fetchone():
        raise ValueError("Este chamado já possui duplicatas mescladas; escolha-o como destino para preservar a cadeia.")
    stamp = now()
    note = (reason or "").strip()[:500]
    conn.execute("UPDATE ticket_activities SET ticket_id=%s WHERE ticket_id=%s", (target_ticket_id, source_ticket_id))
    conn.execute("UPDATE ticket_email_messages SET ticket_id=%s WHERE ticket_id=%s", (target_ticket_id, source_ticket_id))
    conn.execute("UPDATE tickets SET merged_into_ticket_id=%s,is_archived=1,archived_at=%s,archived_by=%s,updated_at=%s WHERE id=%s", (target_ticket_id, stamp, actor_name, stamp, source_ticket_id))
    detail = json.dumps({"source_ticket_id": source_ticket_id, "target_ticket_id": target_ticket_id, "reason": note}, ensure_ascii=False, separators=(",", ":"))
    conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Chamado mesclado',%s ,%s,%s,%s,'system')", (source_ticket_id, str(source_ticket_id), f"Mesclado ao chamado #{target_ticket_id}. {note}".strip(), actor_name, stamp))
    conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Duplicata incorporada','',%s,%s,%s,'system')", (target_ticket_id, f"Chamado #{source_ticket_id} mesclado. {note}".strip(), actor_name, stamp))
    audit_event("MERGE_TICKETS", "ticket", source_ticket_id, json.loads(detail), connection=conn)
    audit_event("MERGE_TICKETS_TARGET", "ticket", target_ticket_id, {"source_ticket_id": source_ticket_id, "reason": note}, connection=conn)


def _execute_ddl_script(conn, script):
    for statement in script.split(";"):
        if statement.strip():
            conn.execute(statement)

def machine_number_label(value, prefix="ID"):
    """Formata o número da máquina por cliente; tolera registros sem número (dados legados)."""
    try:
        return f"{prefix}{int(value):04d}"
    except (TypeError, ValueError):
        return "sem ID"


def _initialize_db_schema():
    with db() as conn:
        # Serialize first-run DDL across concurrent Streamlit sessions.
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('synapse_init_db'))")
        _execute_ddl_script(conn, """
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
                logo_png BYTEA,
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
                window_started DOUBLE PRECISION NOT NULL,
                failure_count INTEGER NOT NULL DEFAULT 0,
                blocked_until DOUBLE PRECISION NOT NULL DEFAULT 0,
                updated_at DOUBLE PRECISION NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id BIGSERIAL PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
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
                mfa_secret_encrypted BYTEA,
                mfa_recovery_hashes TEXT NOT NULL DEFAULT '[]',
                mfa_last_counter INTEGER NOT NULL DEFAULT -1,
                can_access_tickets INTEGER NOT NULL DEFAULT 0 CHECK(can_access_tickets IN (0,1)),
                can_log_ticket_activity INTEGER NOT NULL DEFAULT 0 CHECK(can_log_ticket_activity IN (0,1)),
                can_delete_tickets INTEGER NOT NULL DEFAULT 0 CHECK(can_delete_tickets IN (0,1)),
                module_permissions TEXT NOT NULL DEFAULT '{}',
                dashboard_viewer INTEGER NOT NULL DEFAULT 0 CHECK(dashboard_viewer IN (0,1)),
                dashboard_viewer_no_idle_expiration INTEGER NOT NULL DEFAULT 1 CHECK(dashboard_viewer_no_idle_expiration IN (0,1)),
                restrict_clients SMALLINT NOT NULL DEFAULT 0 CHECK(restrict_clients IN (0,1)),
                created_at TEXT NOT NULL,
                created_by TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS auth_sessions (
                session_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                last_activity DOUBLE PRECISION NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_session_tabs (
                session_hash TEXT NOT NULL REFERENCES auth_sessions(session_hash) ON DELETE CASCADE,
                tab_hash TEXT NOT NULL,
                lease_until DOUBLE PRECISION NOT NULL,
                PRIMARY KEY(session_hash,tab_hash)
            );
            CREATE TABLE IF NOT EXISTS user_interface_preferences (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                theme_mode TEXT NOT NULL DEFAULT 'Escuro',
                palette TEXT NOT NULL DEFAULT 'Azul ártico'
            );
            CREATE TABLE IF NOT EXISTS ticket_user_preferences (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                client_filter TEXT NOT NULL DEFAULT '',
                updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id BIGSERIAL PRIMARY KEY,
                user_id INTEGER,
                username TEXT NOT NULL DEFAULT 'system',
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL DEFAULT '',
                entity_id TEXT DEFAULT '',
                details TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS clients (
                id BIGSERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                company TEXT DEFAULT '',
                email TEXT DEFAULT '',
                phone TEXT DEFAULT '',
                document_type TEXT DEFAULT '',
                document_number TEXT DEFAULT '',
                contract_type TEXT DEFAULT '',
                contract_expiration TEXT DEFAULT '',
                sla TEXT DEFAULT '',
                service_type TEXT NOT NULL DEFAULT 'NORMAL',
                is_contract_client INTEGER NOT NULL DEFAULT 0 CHECK(is_contract_client IN (0,1)),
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
                ticket_notify_channels TEXT NOT NULL DEFAULT '[]',
                ticket_telegram_chat_id TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS client_emails (
                id BIGSERIAL PRIMARY KEY,
                client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                description TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS machines (
                id BIGSERIAL PRIMARY KEY,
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
                monitoring_mode TEXT NOT NULL DEFAULT 'none',
                snmp_collector_machine_id INTEGER,
                snmp_config_encrypted BYTEA,
                monitoring_panels_visible INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS monitoring_host_tags (
                machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
                tag TEXT NOT NULL CHECK(length(tag) BETWEEN 3 AND 100),
                PRIMARY KEY(machine_id, tag)
            );
            CREATE INDEX IF NOT EXISTS idx_monitoring_host_tags_tag_machine
                ON monitoring_host_tags(tag, machine_id);
            CREATE TABLE IF NOT EXISTS accesses (
                id BIGSERIAL PRIMARY KEY,
                machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
                service_name TEXT NOT NULL,
                username TEXT DEFAULT '',
                password_encrypted BYTEA NOT NULL,
                url TEXT DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS machine_activities (
                id BIGSERIAL PRIMARY KEY,
                machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
                activity_date TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT NOT NULL,
                description TEXT NOT NULL CHECK(length(description) <= 5000),
                service_mode TEXT NOT NULL DEFAULT '',
                cause TEXT NOT NULL DEFAULT '',
                result TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tickets (
                id BIGSERIAL PRIMARY KEY,
                client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
                machine_id INTEGER REFERENCES machines(id) ON DELETE SET NULL,
                requester_name TEXT NOT NULL DEFAULT '',
                requester_email TEXT NOT NULL DEFAULT '',
                subject TEXT NOT NULL CHECK(length(subject) BETWEEN 1 AND 200),
                description TEXT NOT NULL DEFAULT '' CHECK(length(description) <= 8000),
                status TEXT NOT NULL DEFAULT 'Novo' CHECK(status IN ('Novo','Em triagem','Em andamento','Aguardando cliente','Resolvido','Fechado','Cancelado')),
                priority TEXT NOT NULL DEFAULT 'Normal' CHECK(priority IN ('Baixa','Normal','Alta','Urgente')),
                source TEXT NOT NULL DEFAULT 'Manual' CHECK(source IN ('Manual','E-mail')),
                categorization TEXT NOT NULL DEFAULT 'Sem categorização',
                categorization_note TEXT NOT NULL DEFAULT '',
                merged_into_ticket_id INTEGER REFERENCES tickets(id) ON DELETE SET NULL,
                is_archived INTEGER NOT NULL DEFAULT 0 CHECK(is_archived IN (0,1)),
                archived_at TEXT NOT NULL DEFAULT '',
                archived_by TEXT NOT NULL DEFAULT '',
                sla_overdue INTEGER NOT NULL DEFAULT 0 CHECK(sla_overdue IN (0,1)),
                sla_overdue_cleared_at TEXT NOT NULL DEFAULT '',
                assigned_to INTEGER REFERENCES users(id) ON DELETE SET NULL,
                activity_id INTEGER REFERENCES machine_activities(id) ON DELETE SET NULL,
                created_by TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                resolved_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS ticket_email_messages (
                id BIGSERIAL PRIMARY KEY,
                mailbox_key TEXT NOT NULL,
                message_id TEXT NOT NULL,
                ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                received_at TEXT NOT NULL,
                UNIQUE(mailbox_key,message_id)
            );
            CREATE TABLE IF NOT EXISTS ticket_history (
                id BIGSERIAL PRIMARY KEY,
                ticket_id BIGINT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                event_type TEXT NOT NULL,
                old_value TEXT NOT NULL DEFAULT '',
                new_value TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                entry_kind TEXT NOT NULL DEFAULT 'system'
            );
            CREATE TABLE IF NOT EXISTS monitoring_ticket_links (
                id BIGSERIAL PRIMARY KEY,
                client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
                target_kind TEXT NOT NULL,
                target_key TEXT NOT NULL,
                target_name TEXT NOT NULL,
                ticket_id BIGINT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                last_status TEXT NOT NULL,
                notification_rule_id TEXT NOT NULL DEFAULT 'default',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                closed_at TEXT NOT NULL DEFAULT ''
            );
            CREATE UNIQUE INDEX IF NOT EXISTS uq_monitoring_ticket_active_target
                ON monitoring_ticket_links(client_id,machine_id,target_kind,target_key)
                WHERE closed_at='';
            CREATE INDEX IF NOT EXISTS idx_monitoring_ticket_links_ticket
                ON monitoring_ticket_links(ticket_id,created_at DESC);
            CREATE TABLE IF NOT EXISTS monitoring_ticket_events (
                id BIGSERIAL PRIMARY KEY,
                link_id BIGINT NOT NULL REFERENCES monitoring_ticket_links(id) ON DELETE CASCADE,
                transition_key TEXT NOT NULL UNIQUE,
                previous_status TEXT NOT NULL DEFAULT '',
                new_status TEXT NOT NULL,
                notification_rule_id TEXT NOT NULL DEFAULT 'default',
                details TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_monitoring_ticket_events_link_time
                ON monitoring_ticket_events(link_id,created_at DESC,id DESC);
            CREATE TABLE IF NOT EXISTS ticket_activities (
                id BIGSERIAL PRIMARY KEY,
                ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                activity_date TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT NOT NULL,
                description TEXT NOT NULL CHECK(length(description) BETWEEN 1 AND 5000),
                created_by TEXT NOT NULL DEFAULT '',
                service_mode TEXT NOT NULL DEFAULT '',
                cause TEXT NOT NULL DEFAULT '',
                result TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ticket_custom_fields (
                id BIGSERIAL PRIMARY KEY,
                name TEXT NOT NULL CHECK(length(btrim(name)) BETWEEN 1 AND 100),
                field_type TEXT NOT NULL DEFAULT 'select' CHECK(field_type IN ('select')),
                parent_field_id BIGINT REFERENCES ticket_custom_fields(id) ON DELETE RESTRICT,
                sort_order INTEGER NOT NULL DEFAULT 0,
                required BOOLEAN NOT NULL DEFAULT FALSE,
                enabled BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                CHECK(parent_field_id IS NULL OR parent_field_id <> id)
            );
            CREATE INDEX IF NOT EXISTS idx_ticket_custom_fields_parent_order ON ticket_custom_fields(parent_field_id,sort_order,id);
            CREATE TABLE IF NOT EXISTS ticket_custom_field_options (
                id BIGSERIAL PRIMARY KEY,
                field_id BIGINT NOT NULL REFERENCES ticket_custom_fields(id) ON DELETE CASCADE,
                label TEXT NOT NULL CHECK(length(btrim(label)) BETWEEN 1 AND 200),
                value TEXT NOT NULL DEFAULT '',
                parent_option_id BIGINT REFERENCES ticket_custom_field_options(id) ON DELETE CASCADE,
                sort_order INTEGER NOT NULL DEFAULT 0,
                enabled BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                CONSTRAINT uq_ticket_custom_options_field_label_parent UNIQUE(field_id,label,parent_option_id)
            );
            CREATE INDEX IF NOT EXISTS idx_ticket_custom_options_field_parent ON ticket_custom_field_options(field_id,parent_option_id,sort_order,id);
            CREATE TABLE IF NOT EXISTS ticket_custom_field_values (
                ticket_id BIGINT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                field_id BIGINT NOT NULL REFERENCES ticket_custom_fields(id) ON DELETE RESTRICT,
                option_id BIGINT REFERENCES ticket_custom_field_options(id) ON DELETE SET NULL,
                field_name_snapshot TEXT NOT NULL,
                option_label_snapshot TEXT NOT NULL,
                option_value_snapshot TEXT NOT NULL DEFAULT '',
                recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                recorded_by TEXT NOT NULL DEFAULT '',
                PRIMARY KEY(ticket_id,field_id)
            );
            CREATE INDEX IF NOT EXISTS idx_ticket_custom_values_field ON ticket_custom_field_values(field_id,option_id);
            CREATE TABLE IF NOT EXISTS ticket_reply_templates (
                id BIGSERIAL PRIMARY KEY,
                name TEXT NOT NULL UNIQUE CHECK(length(btrim(name)) BETWEEN 1 AND 120),
                body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 10000),
                enabled BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS ticket_reply_template_favorites (
                user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                template_id BIGINT NOT NULL REFERENCES ticket_reply_templates(id) ON DELETE CASCADE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(user_id,template_id)
            );
            CREATE INDEX IF NOT EXISTS idx_ticket_reply_favorites_template ON ticket_reply_template_favorites(template_id);
            CREATE TABLE IF NOT EXISTS ticket_reply_suggestion_rules (
                id BIGSERIAL PRIMARY KEY,
                template_id BIGINT NOT NULL REFERENCES ticket_reply_templates(id) ON DELETE CASCADE,
                status TEXT NOT NULL DEFAULT '' CHECK(status IN ('','Novo','Em triagem','Em andamento','Aguardando cliente','Resolvido','Fechado','Cancelado')),
                service_mode TEXT NOT NULL DEFAULT '' CHECK(service_mode IN ('','Remoto','Presencial','Telefone','E-mail')),
                cause TEXT NOT NULL DEFAULT '' CHECK(cause IN ('','Incidente','Solicitação','Manutenção preventiva','Configuração','Orientação','Outro')),
                enabled BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_by TEXT NOT NULL DEFAULT '',
                UNIQUE(template_id,status,service_mode,cause)
            );
            CREATE INDEX IF NOT EXISTS idx_ticket_reply_rules_match ON ticket_reply_suggestion_rules(enabled,status,service_mode,cause,template_id);
            CREATE TABLE IF NOT EXISTS ticket_attachment_objects (
                id BIGSERIAL PRIMARY KEY,
                sha256 CHAR(64) NOT NULL UNIQUE CHECK(sha256 ~ '^[a-f0-9]{64}$'),
                storage_key TEXT NOT NULL UNIQUE CHECK(storage_key ~ '^[a-f0-9]{64}\\.blob$'),
                byte_size BIGINT NOT NULL CHECK(byte_size BETWEEN 1 AND 20971520),
                mime_type TEXT NOT NULL,
                is_image BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_ticket_attachment_objects_created ON ticket_attachment_objects(created_at);
            CREATE TABLE IF NOT EXISTS ticket_attachments (
                id BIGSERIAL PRIMARY KEY,
                ticket_id BIGINT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
                object_id BIGINT NOT NULL REFERENCES ticket_attachment_objects(id) ON DELETE RESTRICT,
                original_filename TEXT NOT NULL CHECK(length(original_filename) BETWEEN 1 AND 180),
                uploaded_by TEXT NOT NULL DEFAULT '',
                scope TEXT NOT NULL DEFAULT 'internal' CHECK(scope IN ('client','internal','received')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(ticket_id,object_id)
            );
            CREATE INDEX IF NOT EXISTS idx_ticket_attachments_ticket ON ticket_attachments(ticket_id,created_at,id);
            CREATE INDEX IF NOT EXISTS idx_ticket_attachments_object ON ticket_attachments(object_id);
            CREATE TABLE IF NOT EXISTS financial_invoices (
                id BIGSERIAL PRIMARY KEY,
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
                id BIGSERIAL PRIMARY KEY,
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
                id BIGSERIAL PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS financial_reconciliations (
                id BIGSERIAL PRIMARY KEY,
                bank_entry_id INTEGER NOT NULL UNIQUE REFERENCES financial_entries(id) ON DELETE CASCADE,
                invoice_id INTEGER REFERENCES financial_invoices(id) ON DELETE CASCADE,
                target_entry_id INTEGER REFERENCES financial_entries(id) ON DELETE CASCADE,
                amount_cents INTEGER NOT NULL CHECK(amount_cents > 0),
                reconciled_at TEXT NOT NULL,
                reconciled_by TEXT NOT NULL DEFAULT '',
                CHECK((invoice_id IS NULL) != (target_entry_id IS NULL))
            );
            CREATE TABLE IF NOT EXISTS user_notifications (
                id BIGSERIAL PRIMARY KEY,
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
                id BIGSERIAL PRIMARY KEY,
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
                id BIGSERIAL PRIMARY KEY,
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
                id BIGSERIAL PRIMARY KEY,
                client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
                current_revision_id INTEGER,
                status TEXT NOT NULL DEFAULT 'Draft' CHECK(status IN ('Draft','Sent','Accepted','Archived')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS proposal_revisions (
                id BIGSERIAL PRIMARY KEY,
                proposal_id INTEGER NOT NULL REFERENCES proposals(id) ON DELETE CASCADE,
                revision_number INTEGER NOT NULL CHECK(revision_number > 0),
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256)=64),
                logo_png BYTEA,
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT '',
                UNIQUE(proposal_id,revision_number)
            );
            CREATE TABLE IF NOT EXISTS proposal_templates (
                proposal_id INTEGER PRIMARY KEY REFERENCES proposals(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                created_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS proposal_acceptance_tokens (
                id BIGSERIAL PRIMARY KEY,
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
                value_encrypted BYTEA NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS sca_overrides (
                scope_type TEXT NOT NULL CHECK(scope_type IN ('client','machine')),
                scope_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1)),
                on_fail TEXT NOT NULL DEFAULT '' CHECK(on_fail IN ('','CRIT','WARN')),
                updated_by TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                PRIMARY KEY(scope_type, scope_id, rule_id)
            );
            CREATE TABLE IF NOT EXISTS sca_exceptions (
                id BIGSERIAL PRIMARY KEY,
                machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
                rule_id TEXT NOT NULL,
                value_key TEXT NOT NULL DEFAULT '',
                label TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'manual' CHECK(source IN ('manual','learned')),
                status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled','obsolete')),
                reason TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL DEFAULT '',
                expires_at TEXT NOT NULL DEFAULT '',
                obsolete_at TEXT NOT NULL DEFAULT '',
                UNIQUE(machine_id, rule_id, value_key, source)
            );
            CREATE INDEX IF NOT EXISTS idx_sca_exceptions_machine ON sca_exceptions(machine_id, status);
            CREATE TABLE IF NOT EXISTS sca_host_settings (
                machine_id INTEGER PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
                exclude_overall INTEGER NOT NULL DEFAULT 0 CHECK(exclude_overall IN (0,1)),
                updated_by TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS sca_catalog_profiles (
                profile TEXT NOT NULL,
                version INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active','superseded','pending','rejected','retired')),
                os TEXT NOT NULL,
                categories TEXT NOT NULL DEFAULT '[]',
                family TEXT NOT NULL DEFAULT 'custom',
                benchmark TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                upstream_version TEXT NOT NULL DEFAULT '',
                source_json TEXT NOT NULL DEFAULT '{}',
                rules_json TEXT NOT NULL,
                rules_count INTEGER NOT NULL DEFAULT 0,
                checksum TEXT NOT NULL DEFAULT '',
                origin TEXT NOT NULL DEFAULT 'builtin' CHECK(origin IN ('builtin','import','feed')),
                origin_ref TEXT NOT NULL DEFAULT '',
                changelog_json TEXT NOT NULL DEFAULT '{}',
                created_by TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                approved_by TEXT NOT NULL DEFAULT '',
                approved_at TEXT NOT NULL DEFAULT '',
                PRIMARY KEY(profile, version)
            );
            CREATE INDEX IF NOT EXISTS idx_sca_catalog_status ON sca_catalog_profiles(status, profile);
            CREATE TABLE IF NOT EXISTS sca_catalog_events (
                id BIGSERIAL PRIMARY KEY,
                profile TEXT NOT NULL DEFAULT '',
                version INTEGER NOT NULL DEFAULT 0,
                action TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT '',
                detail_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vuln_osv_cache (
                qkey TEXT PRIMARY KEY,
                ecosystem TEXT NOT NULL,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                findings_json TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS vuln_osv_details (
                vuln_id TEXT PRIMARY KEY,
                checked_at TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'unknown',
                cvss REAL NOT NULL DEFAULT 0,
                summary TEXT NOT NULL DEFAULT '',
                fixed_version TEXT NOT NULL DEFAULT '',
                aliases_json TEXT NOT NULL DEFAULT '[]'
            );
        """)
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_machines_client_number ON machines(client_id,client_machine_number)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_machines_client ON machines(client_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_clients_contract_expiration ON clients(contract_expiration)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_accesses_machine ON accesses(machine_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_machine_activities_machine_date ON machine_activities(machine_id,activity_date)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_machine_activities_date_machine ON machine_activities(activity_date,machine_id,start_time,id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ticket_activities_date_ticket ON ticket_activities(activity_date,ticket_id,start_time,id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tickets_activity_id ON tickets(activity_id) WHERE activity_id IS NOT NULL")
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
        conn.execute("INSERT INTO report_settings(id,report_title,company_name,logo_png,updated_at) VALUES(1,'','',NULL,%s) ON CONFLICT(id) DO NOTHING", (now(),))
        conn.execute("INSERT INTO proposal_settings(id,default_heading,default_validity_days,default_orientation,default_intro,updated_at,updated_by) VALUES(1,'Proposta Comercial',30,'portrait','',%s,'system') ON CONFLICT(id) DO NOTHING", (now(),))
        for method in ("Boleto", "Transferência", "PIX", "Cartão", "Débito automático", "Outro"):
            conn.execute("INSERT INTO financial_payment_methods(name,active,created_at,created_by) VALUES(%s,1,%s,'system') ON CONFLICT(name) DO NOTHING", (method, now()))
        conn.execute("INSERT INTO system_control(id,maintenance_enabled,updated_at,updated_by) VALUES(1,0,%s,'system') ON CONFLICT(id) DO NOTHING", (now(),))
        # Bancos anteriores à 1.6.42: scope aceita 'received' (anexos vindos do cliente por e-mail).
        # Savepoint: se a migração falhar, o esquema antigo continua válido e o app inicia.
        try:
            with conn.transaction():
                ensure_attachment_scope_values(conn)
        except Exception as scope_exc:  # noqa: BLE001
            logging.getLogger("synapse").warning("Migração do escopo de anexos não aplicada (%s); anexos seguem como internos.", type(scope_exc).__name__)
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        bootstrap_password = os.getenv("ADMIN_PASSWORD", "")
        if user_count == 0 and len(bootstrap_password) >= 12:
            bootstrap_username = os.getenv("BOOTSTRAP_ADMIN_USERNAME", "admin").strip() or "admin"
            user_row = conn.execute("INSERT INTO users(username,full_name,role,password_hash,active,can_delete_clients,can_delete_machines,can_access_reports,can_view_access_passwords,created_at,created_by) VALUES(%s,%s,'admin',%s,1,1,1,1,1,%s,'system') RETURNING id", (bootstrap_username, os.getenv("BOOTSTRAP_ADMIN_NAME", "Administrador").strip() or "Administrador", hash_password(bootstrap_password), now())).fetchone()
            bootstrap_user_id = user_row["id"]
            conn.execute("INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(%s,%s,'BOOTSTRAP_ADMIN_CREATED','user',%s,'{}',%s)", (bootstrap_user_id, bootstrap_username, str(bootstrap_user_id), now()))
    # Initialize telemetry in the companion PostgreSQL schema.
    with open_telemetry_db(DB_PATH):
        pass


@st.cache_resource(show_spinner=False)
def _initialize_db_schema_once(target: str):
    """Initialize the complete schema once across Streamlit script reruns."""
    if target != DATABASE_URL:
        raise RuntimeError("O alvo do banco mudou durante a inicialização do aplicativo.")
    _initialize_db_schema()
    # The app schema transaction has committed before its cache is marked.
    with db() as conn:
        mark_monitoring_schema_ready(conn)
    return True


def init_db(force: bool = False):
    """Initialize the complete schema once per process; explicit setup can force it."""
    if force:
        clear_monitoring_schema_cache()
        _initialize_db_schema_once.clear()
    return _initialize_db_schema_once(DATABASE_URL)


def recreate_database(backup_password):
    """Save an encrypted pre-reset copy, then clear business data while preserving accounts and audit history."""
    backup_path = BASE_DIR / f"synapse.pre-reset-{datetime.now().strftime('%Y%m%d-%H%M%S')}.enc"
    create_encrypted_backup_to_path(backup_password, backup_path)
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
    init_db(force=True)
    audit_event("DATABASE_RECREATED", "database", details={"encrypted_backup": backup_path.name})
    return backup_path if backup_path.exists() else None


def now():
    return server_now_iso()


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


def money_from_cents(value) -> float:
    return int(value or 0) / 100.0


def format_brl(value) -> str:
    """Valor monetário no formato do idioma da empresa (padrão pt-BR: R$ 1.234,56)."""
    return _format_brl_locale(value)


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
        conn.execute("""INSERT INTO integration_settings(setting_key,value_encrypted,updated_at,updated_by) VALUES(%s,%s,%s,%s)
            ON CONFLICT(setting_key) DO UPDATE SET value_encrypted=excluded.value_encrypted,updated_at=excluded.updated_at,updated_by=excluded.updated_by""",
            (setting_key, encrypted, now(), current_user()["username"] if current_user() else "system"))


def delete_integration_setting(setting_key: str) -> bool:
    """Delete only supported mail/Telegram integrations, and only as an administrator."""
    if not is_admin():
        raise PermissionError("Somente administradores podem remover configurações de integração.")
    setting_key = str(setting_key or "")
    if setting_key not in {"smtp", "ticket_imap", "ticket_telegram"} and not setting_key.startswith("ticket_telegram:"):
        raise ValueError("Tipo de configuração não permitido para remoção.")
    with db() as conn:
        existing = conn.execute("SELECT 1 FROM integration_settings WHERE setting_key=%s", (setting_key,)).fetchone()
        if not existing:
            return False
        conn.execute("DELETE FROM integration_settings WHERE setting_key=%s", (setting_key,))
    return True


def load_integration_setting(setting_key: str) -> dict:
    with db() as conn:
        row = conn.execute("SELECT value_encrypted FROM integration_settings WHERE setting_key=%s", (setting_key,)).fetchone()
    if not row:
        return {}
    try:
        value = json.loads(get_fernet().decrypt(bytes(row["value_encrypted"])).decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("As configurações protegidas não podem ser lidas. Verifique a chave APP_ENCRYPTION_KEY.") from exc
    return value if isinstance(value, dict) else {}


def load_smtp_accounts() -> list[dict]:
    """Read named SMTP accounts; the legacy singleton is mapped only when none were saved."""
    return normalize_accounts_payload(load_integration_setting("smtp_accounts"), load_integration_setting("smtp"))


def system_smtp_config(account_id=None) -> dict:
    """Active named account used by system e-mails (notifications, proposals, activities).

    Prefers an account assigned to the current user, then an account for "Todos".
    """
    username = str((current_user() or {}).get("username") or "")
    accounts = load_smtp_accounts()
    if account_id:
        return next((item for item in accounts if item.get("enabled") and str(item.get("id")) == str(account_id)), {})
    return pick_active_smtp_account(accounts, username)


def save_smtp_accounts(accounts: list[dict]) -> None:
    """Persist named accounts in encrypted integration_settings storage."""
    if not is_admin():
        raise PermissionError("Somente administradores podem alterar contas SMTP.")
    if not isinstance(accounts, list) or len(accounts) > 100:
        raise ValueError("Lista de contas SMTP inválida.")
    normalized = []
    ids = set()
    for raw in accounts:
        item = dict(raw)
        account_id = str(item.get("id") or "").strip()[:80]
        name = str(item.get("name") or item.get("configuration_name") or "").strip()[:100]
        if not account_id or not name or account_id in ids:
            raise ValueError("Cada conta precisa de identificador e nome únicos.")
        ids.add(account_id)
        item["id"], item["name"] = account_id, name
        assigned = item.get("assigned_users", [])
        item["assigned_users"] = sorted({str(value)[:120] for value in assigned if str(value).strip()}) if isinstance(assigned, list) else []
        normalized.append(item)
    save_integration_setting("smtp_accounts", {"accounts": normalized})


def load_email_signatures() -> list[dict]:
    payload = load_integration_setting("email_signatures")
    signatures = payload.get("signatures", []) if isinstance(payload, dict) else []
    return [dict(value) for value in signatures if isinstance(value, dict)] if isinstance(signatures, list) else []


def save_email_signatures(signatures: list[dict]) -> None:
    if not is_admin():
        raise PermissionError("Somente administradores podem alterar assinaturas.")
    if not isinstance(signatures, list) or len(signatures) > 100:
        raise ValueError("Lista de assinaturas inválida.")
    for signature in signatures:
        image = signature.get("image_data")
        if image:
            import base64
            raw = base64.b64decode(image, validate=True) if isinstance(image, str) else bytes(image)
            mime, _ = validate_signature_image(raw, signature.get("image_mime", ""))
            signature["image_data"] = base64.b64encode(raw).decode("ascii")
            signature["image_mime"] = mime
        for key in ("name", "title", "organization", "phone", "email", "text"):
            signature[key] = str(signature.get(key) or "")[:2000]
    save_integration_setting("email_signatures", {"signatures": signatures})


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
        user = conn.execute("SELECT id,username,email,role,can_receive_payment_alerts,active FROM users WHERE id=%s", (user_id,)).fetchone()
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
                    invoice_exists = conn.execute("SELECT 1 FROM financial_invoices WHERE client_id=%s AND due_date=%s AND status<>'Cancelada' LIMIT 1", (client["id"], due.isoformat())).fetchone()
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
            WHERE i.status NOT IN ('Paga','Cancelada') AND i.due_date>=%s AND i.due_date<=%s{inv_and} ORDER BY i.due_date,i.id""",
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
                    VALUES(%s,%s,%s,%s, 'Financeiro',%s,%s, '', '')
                    ON CONFLICT(user_id,dedupe_key) DO UPDATE SET title=excluded.title,body=excluded.body,created_at=excluded.created_at,last_reminded_on=excluded.last_reminded_on,read_at='',email_sent_on=''
                    WHERE user_notifications.last_reminded_on<>excluded.last_reminded_on""",
                    (user_id, dedupe_key, title, body, now(), today.isoformat()))
            else:
                conn.execute("INSERT INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) VALUES(%s,%s,%s,%s, 'Financeiro',%s,%s)",
                    (user_id, dedupe_key, title, body, now(), today.isoformat()))
        new_alert_count = conn.execute("SELECT COUNT(*) FROM user_notifications WHERE user_id=%s AND last_reminded_on=%s", (user_id, today.isoformat())).fetchone()[0]
        email_address = (user["email"] or "").strip()
        email_jobs = []
    smtp_config = system_smtp_config()
    if smtp_config.get("enabled") and email_address:
        with db() as conn:
            email_jobs = [dict(row) for row in conn.execute("SELECT id,title,body FROM user_notifications WHERE user_id=%s AND last_reminded_on=%s AND email_sent_on='' AND email_attempted_on<>%s", (user_id, today.isoformat(), today.isoformat())).fetchall()]
            if email_jobs:
                ids = [item["id"] for item in email_jobs]
                placeholders = ",".join("%s" for _ in ids)
                conn.execute(f"UPDATE user_notifications SET email_attempted_on=%s WHERE id IN ({placeholders}) AND email_sent_on='' AND email_attempted_on<>%s", [today.isoformat(), *ids, today.isoformat()])
    for item in email_jobs:
        try:
            send_configured_email(smtp_config, email_address, item["title"], item["body"])
            with db() as conn:
                conn.execute("UPDATE user_notifications SET email_sent_on=%s WHERE id=%s AND email_sent_on=''", (today.isoformat(), item["id"]))
        except Exception as exc:
            audit_event("PAYMENT_ALERT_EMAIL_FAILED", "notification", item["id"], {"error_type": type(exc).__name__})
    return int(new_alert_count)


_PAYMENT_ALERT_REFRESH_TTL = 600.0
_payment_alert_refresh_cache: dict[int, float] = {}


def refresh_payment_notifications_throttled(user_id: int, ttl: float = _PAYMENT_ALERT_REFRESH_TTL) -> bool:
    """Run the per-user payment-alert refresh at most once per TTL inside the rerun path.

    The refresh queries every client allowed to the user (N+1 per rerun); throttling keeps the
    notification popover responsive. Failures are logged and retried on the next rerun.
    """
    started = time.monotonic()
    last = _payment_alert_refresh_cache.get(int(user_id))
    if last is not None and started - last < ttl:
        return False
    _payment_alert_refresh_cache[int(user_id)] = started
    try:
        refresh_payment_notifications(user_id)
    except Exception as exc:
        _payment_alert_refresh_cache.pop(int(user_id), None)
        audit_event("PAYMENT_ALERT_REFRESH_FAILED", "user", user_id, {"error_type": type(exc).__name__})
        return False
    return True


def get_user_notifications(user_id: int, unread_only=False, limit=50):
    with db() as conn:
        query = "SELECT * FROM user_notifications WHERE user_id=%s"
        params = [user_id]
        if unread_only:
            query += " AND read_at=''"
        query += " ORDER BY created_at DESC,id DESC LIMIT %s"
        params.append(max(1, min(int(limit), 200)))
        return [dict(row) for row in conn.execute(query, params).fetchall()]


def mark_user_notifications_read(user_id: int):
    with db() as conn:
        conn.execute("UPDATE user_notifications SET read_at=%s WHERE user_id=%s AND read_at=''", (now(), user_id))


def create_permission_alert(module: str, dedupe_key: str, title: str, body: str, target_page: str, client_id: int | None = None):
    """Create one deduplicated in-app alert for active accounts allowed to view a module."""
    if module not in APP_MODULES:
        raise ValueError("Módulo de alerta inválido.")
    target_page = nav_code(target_page, target_page)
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
                conn.execute("INSERT INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) VALUES(%s,%s,%s,%s,%s,%s,%s)",
                    (account["id"], dedupe_key, title[:200], body[:1000], target_page, stamp, stamp[:10]))


def create_admin_alert(dedupe_key: str, title: str, body: str, target_page: str = NAV_AUDIT):
    target_page = nav_code(target_page, target_page)
    stamp = now()
    with db() as conn:
        conn.execute("INSERT INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) SELECT id,%s,%s,%s,%s,%s,%s FROM users WHERE active=1 AND role='admin'",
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
        if is_postgresql():
            schema = str(conn.execute("SELECT current_schema()").fetchone()[0] or "app")
            # PostgreSQL performs physical page checks through pg_checksums/maintenance
            # tooling; this application-level read-only audit checks catalog validity.
            unvalidated = conn.execute("SELECT COUNT(*) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname=%s AND NOT c.convalidated", (schema,)).fetchone()[0]
            add_check("Restrições PostgreSQL não validadas", unvalidated, [], "Valide as constraints após backup e investigação; não altere dados automaticamente.", "Erro")
            add_check("Catálogo PostgreSQL", 0, [], f"Consultas de catálogo concluídas no schema {schema}; verificação física requer ferramentas administrativas PostgreSQL.", "Erro")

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
        for row in conn.execute("SELECT id,COALESCE(NULLIF(TRIM(company),''),TRIM(name)) AS client_label,monthly_fee FROM clients"):
            try:
                amount = float(row[2] or 0)
            except (ValueError, TypeError):
                amount = -1
            if not math.isfinite(amount) or amount < 0:
                bad_money_count += 1
                if len(bad_money) < 10:
                    bad_money.append(str(row[1] or "Cliente sem nome"))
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
        duplicate_machine_samples = [f"{row[0]} · ID{int(row[1]):04d}" for row in conn.execute("SELECT COALESCE(NULLIF(TRIM(c.company),''),TRIM(c.name)) AS client_label,m.client_machine_number FROM machines m JOIN clients c ON c.id=m.client_id WHERE m.client_machine_number IS NOT NULL GROUP BY c.company,c.name,m.client_machine_number HAVING COUNT(*)>1 LIMIT 10")]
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
        return conn.execute(f"SELECT * FROM clients{where_sql} ORDER BY name", params).fetchall()


def get_client_emails(client_id):
    with db() as conn:
        return [dict(row) for row in conn.execute("SELECT description,email FROM client_emails WHERE client_id=%s ORDER BY id", (client_id,)).fetchall()]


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
        smtp_config = system_smtp_config()
        with db() as conn:
            ticket = conn.execute("SELECT t.id,t.subject,t.status,t.assigned_to,u.email AS assignee_email,u.telegram_chat_id AS assignee_telegram_chat_id FROM tickets t LEFT JOIN users u ON u.id=t.assigned_to AND u.active=1 WHERE t.id=%s", (ticket_id,)).fetchone()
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


IMAGE_PREVIEW_MIMES = frozenset({"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp"})


ATTACHMENT_SCOPE_DISPLAY = {"client": "Vai ao cliente", "received": "📥 Recebido do cliente", "internal": "🔒 Interno"}
ATTACHMENT_TIMELINE_EVENTS = {"client": "Anexo enviado com resposta", "received": "Anexo recebido do cliente", "internal": "Anexo interno adicionado"}


def attachment_scope_display(scope) -> str:
    return ATTACHMENT_SCOPE_DISPLAY[normalize_attachment_scope(scope)]


def attachment_timeline_event_type(scope) -> str:
    return ATTACHMENT_TIMELINE_EVENTS[normalize_attachment_scope(scope)]


def attachment_is_previewable_image(mime_type, filename, content=None) -> bool:
    """Allow preview only for raster images verified by magic bytes (never SVG: scripts inside SVG)."""
    mime = str(mime_type or "").lower().strip()
    if mime not in IMAGE_PREVIEW_MIMES:
        return False
    if content is None:
        return True
    if mime == "image/png":
        return content.startswith(b"\x89PNG\r\n\x1a\n")
    if mime == "image/jpeg":
        return content.startswith(b"\xff\xd8\xff")
    if mime == "image/gif":
        return content.startswith((b"GIF87a", b"GIF89a"))
    if mime == "image/webp":
        return content[:4] == b"RIFF" and content[8:12] == b"WEBP"
    if mime == "image/bmp":
        return content.startswith(b"BM")
    return False


def notify_client_ticket_activity(ticket_id, *, email_address="", telegram_chat_id="", details=""):
    """Send an explicitly selected customer notice after confirmed machine work."""
    with db() as conn:
        ticket = conn.execute("SELECT t.id,t.subject,t.status,t.client_id,t.requester_email,c.ticket_telegram_chat_id FROM tickets t LEFT JOIN clients c ON c.id=t.client_id WHERE t.id=%s", (ticket_id,)).fetchone()
    if not ticket:
        return {"email_sent": False, "telegram_sent": False, "failed": 0, "error": "chamado não encontrado"}
    summary = str(details or "Atividade executada e registrada no chamado").strip()[:500]
    message = format_ticket_notification(ticket["id"], ticket["subject"], ticket["status"], "activity", summary)
    outcome = {"email_sent": False, "telegram_sent": False, "failed": 0, "error": ""}
    if email_address:
        try:
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", str(email_address).strip()):
                raise ValueError("E-mail do cliente inválido.")
            with db() as conn:
                allowed_addresses = {str(row[0] or "").strip().casefold() for row in conn.execute("SELECT email FROM clients WHERE id=%s UNION ALL SELECT email FROM client_emails WHERE client_id=%s", (ticket["client_id"], ticket["client_id"]))}
            allowed_addresses.add(str(ticket["requester_email"] or "").strip().casefold())
            if str(email_address).strip().casefold() not in allowed_addresses:
                raise ValueError("O e-mail selecionado não está cadastrado para este cliente.")
            smtp_config = system_smtp_config()
            if not smtp_config:
                raise RuntimeError("nenhuma conta SMTP ativa para este usuário (ative uma conta ou atribua-a ao usuário ou a “Todos” em Email do sistema)")
            if not smtp_config.get("enabled"):
                raise RuntimeError("SMTP desabilitado")
            send_configured_email(smtp_config, email_address, f"Atualização do chamado #{ticket['id']}", message)
            outcome["email_sent"] = True
        except Exception as exc:
            outcome["failed"] += 1
            outcome["error"] = smtp_failure_detail(exc)
    if telegram_chat_id:
        try:
            telegram_config = next((config for config in load_ticket_telegram_configs() if config.get("enabled")), {})
            if not telegram_config.get("enabled") or telegram_chat_id != str(ticket["ticket_telegram_chat_id"] or ""):
                raise RuntimeError("Telegram desabilitado")
            send_telegram_message(telegram_config.get("bot_token", ""), telegram_chat_id, message)
            outcome["telegram_sent"] = True
        except Exception as exc:
            outcome["failed"] += 1
            outcome["error"] = (outcome["error"] + "; " if outcome["error"] else "") + "Telegram: " + smtp_failure_detail(exc)
    audit_event("CLIENT_TICKET_ACTIVITY_NOTIFICATION", "ticket", ticket_id, {"email_selected": bool(email_address), "email_sent": outcome["email_sent"], "telegram_selected": bool(telegram_chat_id), "telegram_sent": outcome["telegram_sent"], "failed_count": outcome["failed"], "error": outcome.get("error", "")[:220]})
    return outcome


def ticket_reply_smtp_config(account_id=None):
    """Return SMTP settings only when enabled and the sender matches ticket IMAP identity."""
    return _ticket_reply_smtp_lookup(account_id)[0]


def _ticket_reply_smtp_lookup(account_id=None):
    """(config or None, motivo curto) para a resposta ao cliente por e-mail."""
    mailbox = load_integration_setting("ticket_imap")
    user_id = str(current_user().get("username", ""))
    accounts = load_smtp_accounts()
    available = [item for item in accounts if item.get("enabled") and (is_admin() or not item.get("assigned_users") or user_id in {str(x) for x in item.get("assigned_users", [])})]
    smtp_config = next((item for item in available if str(item.get("id")) == str(account_id)), None) if account_id else (available[0] if len(available) == 1 else None)
    if smtp_config is None and not accounts:
        smtp_config = system_smtp_config()
    if not smtp_config:
        return None, "nenhuma conta SMTP ativa disponível para este usuário (ative uma conta em Email do sistema)"
    imap_identity = str(mailbox.get("username") or "").strip().casefold()
    smtp_sender = str(smtp_config.get("from_email") or smtp_config.get("smtp_username") or "").strip().casefold()
    if not smtp_config.get("enabled"):
        return None, "a conta SMTP escolhida está desativada"
    if not imap_identity:
        return None, "configure o recebimento de chamados por e-mail (Chamados por E-mail) com uma conta de e-mail"
    if not mailbox.get("enabled"):
        return None, f"o recebimento de chamados por e-mail está desativado; a resposta exige a mesma conta IMAP ({imap_identity})"
    if smtp_sender != imap_identity:
        return None, f"a conta SMTP {smtp_sender or '(sem remetente)'} é diferente da conta de recebimento de chamados ({imap_identity}); use a mesma conta ou permita outra na tela de resposta"
    return smtp_config, ""


def send_ticket_customer_reply(ticket, body, account_id=None, signature=None, attachments=None):
    """Send an explicitly requested reply to the ticket requester; never log message content.

    attachments: list of (filename, mime_type, bytes) marked as "Vai ao cliente".
    """
    recipient = str(ticket["requester_email"] or "").strip()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", recipient):
        raise ValueError("O chamado não possui um e-mail válido do solicitante.")
    smtp_config, reason = _ticket_reply_smtp_lookup(account_id)
    if smtp_config is None:
        raise RuntimeError("A resposta por e-mail não pôde ser enviada: " + reason + ".")
    reply_subject = format_ticket_reply_subject(ticket["id"], ticket["subject"])
    send_configured_email(smtp_config, recipient, reply_subject, body, signature=signature, attachments=attachments or None)
    audit_event("TICKET_CUSTOMER_REPLY_SENT", "ticket", ticket["id"], {"recipient_domain": recipient.rsplit("@", 1)[-1].casefold(), "subject": reply_subject, "attachments": len(attachments or [])})


def store_incoming_ticket_messages(messages, mailbox_key):
    """Create deduplicated tickets from already parsed messages in one DB transaction."""
    if not is_admin():
        raise PermissionError("Somente um administrador pode sincronizar a caixa de chamados.")
    actor = current_user()
    classification_rules = load_integration_setting("ticket_email_classification_rules").get("rules", [])
    with db() as conn:
        catalog = client_domain_catalog(conn)
        timestamp = now()
        def audit_import(ticket_id, client_id, categorization, message_id_hash):
            audit_event("CREATE_TICKET_FROM_EMAIL", "ticket", ticket_id, {"client_id": client_id, "categorization": categorization, "message_id_hash": message_id_hash}, actor=actor, connection=conn)
        def audit_movement(ticket_id, message_id_hash, body_length):
            audit_event("ADD_TICKET_EMAIL_MOVEMENT", "ticket", ticket_id, {"message_id_sha256": message_id_hash, "body_length": int(body_length)}, actor=actor, connection=conn)
        result = persist_incoming_tickets(conn, messages, mailbox_key, catalog, timestamp, actor["username"], audit_import, audit_movement, classification_rules=classification_rules)
    for item in result.get("tickets", []):
        create_permission_alert("tickets", f"ticket-open:{item['ticket_id']}", "Novo chamado aberto", f"Chamado #{item['ticket_id']} foi criado por e-mail.", "Chamados")
        send_ticket_telegram_notification(item["ticket_id"], "opening", "Criado por e-mail")
    for index, item in enumerate(result.get("movements", []), start=1):
        create_permission_alert("tickets", f"ticket-email-reply:{item['ticket_id']}:{timestamp}:{index}", "Nova movimentação em chamado", f"Chamado #{item['ticket_id']} recebeu uma resposta por e-mail.", "Chamados")
        send_ticket_telegram_notification(item["ticket_id"], "movement", "Nova resposta recebida por e-mail")
    return {"created": result["created"], "duplicates": result["duplicates"], "moved": int(result.get("moved", 0)), "empty_replies": int(result.get("empty_replies", 0)), "attachments": int(result.get("attachments", 0))}


CLASSIFICATION_RECENT_DAYS = 15
CLASSIFICATION_SIMILAR_STATUSES = tuple(TICKET_STATUS_READ_ONLY)


def load_ticket_classification(conn, ticket_id=None):
    """Return (fields, options, saved selections) for the cascade classification editor."""
    fields = classification_fields(conn.execute(
        "SELECT id,name,parent_field_id,sort_order,enabled FROM ticket_custom_fields WHERE enabled=TRUE ORDER BY sort_order,id"
    ).fetchall())
    options = classification_options(conn.execute(
        "SELECT id,field_id,label,value,parent_option_id,sort_order,enabled FROM ticket_custom_field_options ORDER BY sort_order,id"
    ).fetchall())
    saved: dict[int, int] = {}
    if ticket_id is not None:
        rows = conn.execute("SELECT field_id,option_id FROM ticket_custom_field_values WHERE ticket_id=%s AND option_id IS NOT NULL", (int(ticket_id),)).fetchall()
        saved = {int(row["field_id"]): int(row["option_id"]) for row in rows}
    return fields, options, saved


def ticket_classification_summary(conn, ticket_id) -> str:
    """Human readable chain (A › B › C) for a ticket, used in replies and reports."""
    try:
        fields, options, saved = load_ticket_classification(conn, ticket_id)
    except Exception:
        return ""
    return classification_label(selected_path(fields, options, saved))


def _classification_widget_key(ticket_id, field_id):
    return f"ticket_class_{int(ticket_id)}_{int(field_id)}"


def _classification_parent_changed(ticket_id, field_id, fields):
    """Changing a level clears every dependent level below it (cascade reset)."""
    for child_id in descendant_ids(fields, field_id):
        st.session_state.pop(_classification_widget_key(ticket_id, child_id), None)


def _classification_clear_widgets(ticket_id, field_ids):
    """Button callback: widget keys can only be reset before the widgets are created again."""
    for field_id in field_ids:
        st.session_state[_classification_widget_key(ticket_id, field_id)] = None


def save_ticket_classification(ticket_id, fields, options, selected):
    if not can_manage_tickets():
        raise PermissionError("Você não tem permissão para classificar chamados.")
    chain = validate_classification(fields, options, selected)
    with db() as conn:
        fresh = conn.execute("SELECT client_id,status,is_archived FROM tickets WHERE id=%s", (int(ticket_id),)).fetchone()
        if not fresh or fresh["is_archived"] or not is_client_allowed(conn, current_user(), fresh["client_id"]):
            raise PermissionError("O chamado não está disponível para esta conta.")
        if ticket_is_read_only(fresh["status"]):
            raise PermissionError("Chamados resolvidos/fechados são somente leitura; reabra antes de alterar a classificação.")
        before_rows = conn.execute("SELECT field_id,option_id FROM ticket_custom_field_values WHERE ticket_id=%s AND option_id IS NOT NULL", (int(ticket_id),)).fetchall()
        before = classification_label(selected_path(fields, options, {int(row["field_id"]): int(row["option_id"]) for row in before_rows}))
        stamp = now()
        actor_name = str(current_user()["username"])
        names = {int(field["id"]): field["name"] for field in fields}
        keep_ids = {item["field_id"] for item in chain}
        if keep_ids:
            conn.execute("DELETE FROM ticket_custom_field_values WHERE ticket_id=%s AND NOT (field_id = ANY(%s))", (int(ticket_id), sorted(keep_ids)))
        else:
            conn.execute("DELETE FROM ticket_custom_field_values WHERE ticket_id=%s", (int(ticket_id),))
        executemany(
            conn,
            """INSERT INTO ticket_custom_field_values(ticket_id,field_id,option_id,field_name_snapshot,option_label_snapshot,option_value_snapshot,recorded_at,recorded_by)
               VALUES(%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT(ticket_id,field_id) DO UPDATE SET option_id=EXCLUDED.option_id,field_name_snapshot=EXCLUDED.field_name_snapshot,
                   option_label_snapshot=EXCLUDED.option_label_snapshot,option_value_snapshot=EXCLUDED.option_value_snapshot,
                   recorded_at=EXCLUDED.recorded_at,recorded_by=EXCLUDED.recorded_by""",
            [(int(ticket_id), item["field_id"], item["option_id"], names.get(item["field_id"], item["field_name"]), item["label"], item["value"], stamp, actor_name)
             for item in chain],
        )
        after = classification_label(chain) or "Sem classificação"
        if after != (before or "Sem classificação"):
            conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Classificação',%s,%s,%s,%s,'system')",
                         (int(ticket_id), before or "Sem classificação", after, actor_name, stamp))
            conn.execute("UPDATE tickets SET updated_at=%s WHERE id=%s", (stamp, int(ticket_id)))
            audit_event("CLASSIFY_TICKET", "ticket", int(ticket_id), {"levels": len(chain)}, connection=conn)
    return chain


def _classification_field_select(ticket_id, entry, depth, fields):
    """One classification select; derived fields keep the "↳" hint (no stair indent)."""
    field_id = entry["id"]
    option_ids = [None] + [int(opt["id"]) for opt in entry["options"]]
    labels = {None: "— Selecione —"}
    labels.update({int(opt["id"]): str(opt["label"]) for opt in entry["options"]})
    key = _classification_widget_key(ticket_id, field_id)
    default = st.session_state.get(key)
    if default not in option_ids:
        default = None
        st.session_state[key] = None
    label = entry["name"] if depth == 0 else f"↳ {entry['name']}"
    return st.selectbox(
        label, option_ids, index=option_ids.index(default),
        format_func=lambda value, labels=labels: labels.get(value, ""), placeholder="Selecione",
        key=key, on_change=_classification_parent_changed, args=(ticket_id, field_id, fields),
    )


def _classification_similar_tickets(ticket_id, path):
    """How many resolved/closed tickets share the same final classification (recent days)."""
    if not path:
        return 0
    leaf = path[-1]
    try:
        with db() as conn:
            return int(conn.execute(
                f"""SELECT COUNT(*) FROM ticket_custom_field_values v JOIN tickets t ON t.id=v.ticket_id
                    WHERE v.field_id=%s AND v.option_id=%s AND t.id<>%s AND t.status = ANY(%s)
                    AND t.updated_at >= (CURRENT_TIMESTAMP - INTERVAL '{int(CLASSIFICATION_RECENT_DAYS)} days')""",
                (leaf["field_id"], leaf["option_id"], int(ticket_id), list(CLASSIFICATION_SIMILAR_STATUSES)),
            ).fetchone()[0])
    except Exception:
        return 0


def _classification_pending_hints(fields, options, selections):
    messages = []
    for hint in pending_child_fields(fields, options, selections):
        if hint["depends_on"]:
            detail = "As opções cadastradas de " + hint["child"] + " estão ligadas a: " + ", ".join(hint["depends_on"]) + ". "
        else:
            detail = "As opções cadastradas de " + hint["child"] + " não têm opção superior definida. "
        fix = ("Para liberar o campo derivado, em Configurações → Campos encadeados e modelos de resposta, "
               "ligue cada opção de " + hint["child"] + " à escolha “" + hint["parent_label"] + "” (ou cadastre novas opções ligadas a ela).")
        messages.append(f"O campo derivado **{hint['child']}** ainda não aparece para “{hint['parent_label']}” ({hint['parent']}). " + detail + fix)
    return messages


@st.dialog("Alterar classificação do chamado", width="large")
def _ticket_classification_dialog(ticket_id, fields, options, current, saved):
    """Two-column dialog (1.6.21): derived fields appear right below their parent."""
    selections: dict[int, int | None] = {}
    grid_columns, complementary = classification_grid(fields, options, current)
    if grid_columns:
        columns = st.columns(2)
        for column_index, column in enumerate(grid_columns):
            with columns[column_index % 2]:
                for item in column:
                    entry = item["entry"]
                    selections[entry["id"]] = _classification_field_select(ticket_id, entry, item["depth"], fields)
    if complementary:
        st.markdown(f"**Campos sem dependência** ({len(complementary)})")
        complement_columns = st.columns(2)
        for index, entry in enumerate(complementary):
            with complement_columns[index % 2]:
                selections[entry["id"]] = _classification_field_select(ticket_id, entry, 0, fields)
    for message in _classification_pending_hints(fields, options, selections):
        st.info(message)
    path = selected_path(fields, options, selections)
    similar = _classification_similar_tickets(ticket_id, path)
    if similar:
        st.info(f"Existem {similar} chamados com a mesma classificação final ({path[-1]['label']}) resolvidos ou fechados nos últimos {CLASSIFICATION_RECENT_DAYS} dias. Verifique as soluções anteriores antes de tratar este chamado.")
    changed = {int(k): v for k, v in selections.items() if v is not None} != dict(saved)
    save_col, clear_col, cancel_col = st.columns(3, vertical_alignment="bottom")
    save_clicked = save_col.button("Salvar classificação", type="primary", key=f"ticket_class_save_{ticket_id}", disabled=not changed, width="stretch")
    field_ids = [field["id"] for field in fields]
    clear_clicked = clear_col.button("Limpar classificação", key=f"ticket_class_clear_{ticket_id}", disabled=not saved, width="stretch",
                                     on_click=_classification_clear_widgets, args=(ticket_id, field_ids))
    cancel_clicked = cancel_col.button("Cancelar", key=f"ticket_class_cancel_{ticket_id}", width="stretch", on_click=_classification_cancel_widgets, args=(ticket_id, field_ids, saved))
    if cancel_clicked:
        # Diálogos não se fecham sozinhos após uma interação: encerra o fragmento do diálogo.
        st.rerun()
    if save_clicked:
        try:
            save_ticket_classification(ticket_id, fields, options, selections)
        except (ValueError, PermissionError) as exc:
            st.error(str(exc))
        else:
            st.session_state[f"ticket_class_saved_notice_{int(ticket_id)}"] = "Classificação salva e registrada no histórico."
            st.rerun()
    if clear_clicked:
        try:
            save_ticket_classification(ticket_id, fields, options, {})
        except (ValueError, PermissionError) as exc:
            st.error(str(exc))
        else:
            st.session_state[f"ticket_class_saved_notice_{int(ticket_id)}"] = "Classificação removida."
            st.rerun()


def _classification_cancel_widgets(ticket_id, field_ids, saved):
    """Restore the last saved values before the dialog widgets are created again."""
    for field_id in field_ids:
        st.session_state[_classification_widget_key(ticket_id, field_id)] = saved.get(int(field_id))
    st.session_state[f"ticket_class_cancel_pending_{int(ticket_id)}"] = True


def _plain_ticket_text(text) -> str:
    """Render e-mail bodies legibly: HTML tags become line breaks and literal "\\n" becomes a newline."""
    text = str(text or "")
    if re.search(r"(?i)</?(p|div|br|tr|li|h[1-6]|table|blockquote)\b", text):
        text = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", text)
        text = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</li>|</h[1-6]>", "\n", text)
        text = re.sub(r"(?s)<[^>]*>", " ", text)
        text = html_lib.unescape(text)
        text = re.sub(r"[ \t]*\n[ \t]*", "\n", text)
        text = re.sub(r"[ \t]{2,}", " ", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
    text = text.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "\t")
    return text.strip()


def render_ticket_classification(ticket, can_edit):
    """Classification in one line + "Alterar" dialog (two-column grid)."""
    ticket_id = int(ticket["id"])
    try:
        with db() as conn:
            fields, options, saved = load_ticket_classification(conn, ticket_id)
    except Exception:
        return
    if not fields:
        return
    saved_label = classification_label(selected_path(fields, options, saved))
    with st.container(border=True):
        label_col, action_col = st.columns([4.2, 1], vertical_alignment="center")
        label_col.caption("Classificação")
        label_col.markdown(f"**{saved_label or 'Sem classificação'}**")
        similar = _classification_similar_tickets(ticket_id, selected_path(fields, options, saved))
        if similar:
            label_col.caption(f"{similar} chamado(s) semelhantes nos últimos {CLASSIFICATION_RECENT_DAYS} dias")
        if not can_edit:
            if not saved_label:
                label_col.caption("Sem classificação")
            return
        if action_col.button("Alterar" if saved_label else "Classificar", key=f"ticket_class_open_{ticket_id}", width="stretch"):
            # Values from a previous dialog session take precedence over the saved ones.
            current: dict[int, int | None] = {}
            for field in fields:
                key = _classification_widget_key(ticket_id, field["id"])
                value = st.session_state[key] if key in st.session_state else saved.get(field["id"])
                st.session_state[key] = value
                current[field["id"]] = value
            _ticket_classification_dialog(ticket_id, fields, options, current, saved)
        notice = st.session_state.pop(f"ticket_class_saved_notice_{ticket_id}", None)
        if notice:
            st.success(notice)
        if st.session_state.pop(f"ticket_class_cancel_pending_{ticket_id}", False):
            st.caption("Alteração da classificação descartada.")



@st.fragment(run_every=1)
def _ticket_stopwatch_fragment(ticket_id: int):
    """Cronômetro da atividade (1.6.21): estado por sessão; grava início e fim ao parar."""
    state_key = f"ticket_stopwatch_{int(ticket_id)}"
    state = st.session_state.get(state_key)
    if not isinstance(state, dict):
        state = {"start": None, "stopped": None}
        st.session_state[state_key] = state
    started_at = state.get("start")
    if started_at is not None:
        elapsed = max(0.0, time.time() - float(started_at))
    elif state.get("stopped"):
        elapsed = float(state["stopped"].get("seconds") or 0)
    else:
        elapsed = 0.0
    timer_cols = st.columns([1.15, 0.9, 1.25, 0.8, 1.9], vertical_alignment="center")
    timer_cols[0].markdown(f"<div style='font-size:1.3rem;font-weight:650;font-variant-numeric:tabular-nums;'>⏱ {format_elapsed(elapsed)}</div>", unsafe_allow_html=True)
    if started_at is not None:
        timer_cols[4].caption("Contando desde " + datetime.fromtimestamp(float(started_at)).strftime("%H:%M:%S"))
    elif state.get("stopped"):
        timer_cols[4].caption(f"Tempo registrado: {state['stopped'].get('start')}–{state['stopped'].get('end')}")
    if timer_cols[1].button("Iniciar", key=f"ticket_stopwatch_start_{ticket_id}", width="stretch", disabled=started_at is not None):
        state["start"], state["stopped"] = time.time(), None
        st.rerun(scope="fragment")
    if timer_cols[2].button("Pausar e usar", key=f"ticket_stopwatch_stop_{ticket_id}", width="stretch", disabled=started_at is None):
        stop_ts = time.time()
        seconds = max(0.0, stop_ts - float(started_at))
        state["start"] = None
        state["stopped"] = {
            "seconds": seconds,
            "start": datetime.fromtimestamp(stop_ts - seconds).strftime("%H:%M"),
            "end": datetime.fromtimestamp(stop_ts).strftime("%H:%M"),
        }
        st.rerun(scope="fragment")
    if timer_cols[3].button("Zerar", key=f"ticket_stopwatch_reset_{ticket_id}", width="stretch", disabled=started_at is None and not state.get("stopped")):
        state["start"], state["stopped"] = None, None
        st.rerun(scope="fragment")


def create_manual_ticket(client_id, machine_id, requester_name, requester_email, subject, description, priority, assigned_to, custom_field_values=None):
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
        if client_id is not None and not conn.execute("SELECT 1 FROM clients WHERE id=%s", (client_id,)).fetchone():
            raise ValueError("O cliente selecionado não existe.")
        if not is_client_allowed(conn, actor, client_id):
            raise PermissionError("Seu perfil não tem acesso ao cliente selecionado.")
        if machine_id is not None:
            machine = conn.execute("SELECT client_id FROM machines WHERE id=%s", (machine_id,)).fetchone()
            if not machine or machine["client_id"] != client_id:
                raise ValueError("A máquina deve pertencer ao cliente selecionado.")
        if assigned_to is not None and not conn.execute("SELECT 1 FROM users WHERE id=%s AND active=1", (assigned_to,)).fetchone():
            raise ValueError("O responsável selecionado não está ativo.")
        stamp = now()
        categorization = "Manual" if client_id is not None else "Sem categorização"
        ticket_row = conn.execute("""INSERT INTO tickets(client_id,machine_id,requester_name,requester_email,subject,description,status,priority,source,categorization,assigned_to,created_by,created_at,updated_at)
            VALUES(%s,%s,%s,%s,%s,%s,'Novo',%s,'Manual',%s,%s,%s,%s,%s) RETURNING id""", (client_id, machine_id, requester_name, requester_email, subject, description, priority, categorization, assigned_to, actor["username"], stamp, stamp)).fetchone()
        ticket_id = ticket_row["id"]
        if custom_field_values:
            for field_id, selected in custom_field_values.items():
                conn.execute(
                    "INSERT INTO ticket_custom_field_values(ticket_id,field_id,option_id,field_name_snapshot,option_label_snapshot,option_value_snapshot,recorded_at,recorded_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)",
                    (ticket_id, int(field_id), int(selected["option_id"]), selected["field_name"], selected["label"], selected["value"], stamp, actor["username"]),
                )
        conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Criação','',%s,%s,%s,'system')", (ticket_id, "Chamado criado manualmente", actor["username"], stamp))
        audit_event("CREATE_TICKET", "ticket", ticket_id, {"client_id": client_id, "machine_id": machine_id, "priority": priority}, actor=actor, connection=conn)
    send_ticket_telegram_notification(ticket_id, "opening", "Criado manualmente")
    create_permission_alert("tickets", f"ticket-open:{ticket_id}", "Novo chamado aberto", f"Chamado #{ticket_id} foi criado manualmente.", "Chamados", client_id=client_id)
    if assigned_to is not None:
        send_ticket_telegram_notification(ticket_id, "assignment", "Responsável definido na criação")
    return ticket_id


def save_client_emails(conn, client_id, rows):
    conn.execute("DELETE FROM client_emails WHERE client_id=%s", (client_id,))
    for row in rows:
        description = str(row.get("Descrição", "") or "").strip()
        email_value = str(row.get("E-mail", "") or "").strip()
        if email_value:
            conn.execute("INSERT INTO client_emails(client_id,description,email,created_at) VALUES(%s,%s,%s,%s)", (client_id, description or "Geral", email_value, now()))


def get_machine_count(company=None, client_id=None):
    with db() as conn:
        query = "SELECT COUNT(*) FROM machines m"
        params, conditions = [], []
        if company and not is_company_all(company):
            query += " JOIN clients c ON c.id=m.client_id"
            conditions.append("COALESCE(NULLIF(c.company,''),c.name)=%s")
            params.append(company)
        if client_id is not None:
            conditions.append("m.client_id=%s")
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


def get_machines(company=None, limit=None, offset=0, client_id=None, machine_id=None):
    with db() as conn:
        query = "SELECT m.*, c.name AS client_name, c.company AS client_company, vh.name AS virtualization_host_name, vh.client_machine_number AS virtualization_host_number FROM machines m JOIN clients c ON c.id=m.client_id LEFT JOIN machines vh ON vh.id=m.virtualization_host_id"
        params, conditions = [], []
        if company and not is_company_all(company):
            conditions.append("COALESCE(NULLIF(c.company,''),c.name)=%s")
            params.append(company)
        if client_id is not None:
            conditions.append("m.client_id=%s")
            params.append(int(client_id))
        if machine_id is not None:
            conditions.append("m.id=%s")
            params.append(int(machine_id))
        scope_clause, scope_params = sql_client_filter("m.client_id", current_user_allowed_client_ids(conn))
        if scope_clause:
            conditions.append(scope_clause)
            params.extend(scope_params)
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY COALESCE(NULLIF(c.company,''),c.name),m.name,m.id"
        if limit is not None:
            query += " LIMIT %s OFFSET %s"
            params.extend((max(1, int(limit)), max(0, int(offset))))
        rows = conn.execute(query, params).fetchall()
        machines = [dict(row) for row in rows]
        hosted_vms = {machine["id"]: [] for machine in machines if machine["virtualization_role"] == "Virtualizador"}
        host_ids = list(hosted_vms)
        for start in range(0, len(host_ids), 800):
            chunk = host_ids[start:start + 800]
            placeholders = ",".join("%s" for _ in chunk)
            for vm in conn.execute(f"SELECT id,client_id,virtualization_host_id,client_machine_number,name FROM machines WHERE virtualization_role='VM' AND virtualization_host_id IN ({placeholders}) ORDER BY name,id", chunk):
                if vm["virtualization_host_id"] in hosted_vms:
                    hosted_vms[vm["virtualization_host_id"]].append(dict(vm))
        for machine in machines:
            machine["hosted_vms"] = hosted_vms.get(machine["id"], [])
        return machines


def get_virtualization_candidates(client_id, role, exclude_id=None):
    query = "SELECT id,client_machine_number,name,virtualization_host_id FROM machines WHERE client_id=%s AND virtualization_role=%s"
    params = [client_id, role]
    if exclude_id is not None:
        query += " AND id<>%s"
        params.append(exclude_id)
    query += " ORDER BY name,id"
    with db() as conn:
        return conn.execute(query, params).fetchall()


def get_hosted_vms(client_id, host_id):
    with db() as conn:
        return conn.execute("SELECT id,client_machine_number,name FROM machines WHERE client_id=%s AND virtualization_role='VM' AND virtualization_host_id=%s ORDER BY name,id", (client_id, host_id)).fetchall()


def machine_virtualization_summary(machine):
    if machine["virtualization_role"] == "Virtualizador":
        vms = machine.get("hosted_vms") if isinstance(machine, dict) else None
        if vms is None:
            vms = get_hosted_vms(machine["client_id"], machine["id"])
        names = ", ".join(f"{vm['name']} ({machine_number_label(vm['client_machine_number'])})" for vm in vms) or "nenhuma VM vinculada"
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
        detail_rows.append([f"{machine_number_label(machine['client_machine_number'])}", machine["name"], os_name, ", ".join(service_list) or "Nenhum serviço informado"])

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
    query = "SELECT * FROM machine_activities WHERE machine_id=%s"
    params = [machine_id]
    if date_from:
        query += " AND activity_date>=%s"
        params.append(date_from)
    if date_to:
        query += " AND activity_date<=%s"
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
            placeholders = ",".join("%s" for _ in chunk)
            query = f"SELECT * FROM machine_activities WHERE machine_id IN ({placeholders})"
            params = list(chunk)
            if date_from:
                query += " AND activity_date>=%s"
                params.append(date_from)
            if date_to:
                query += " AND activity_date<=%s"
                params.append(date_to)
            query += " ORDER BY machine_id,activity_date DESC,start_time DESC,id DESC"
            for row in conn.execute(query, params):
                activities[row["machine_id"]].append(dict(row))
    return activities


def update_machine_activity(activity_id, machine_id, activity_date, start_time, end_time, description):
    if not is_admin():
        raise PermissionError("Somente administradores podem editar atividades de máquinas.")
    activity_date_text = activity_date.isoformat() if isinstance(activity_date, date) else str(activity_date)
    start_text = start_time.strftime("%H:%M") if hasattr(start_time, "strftime") else str(start_time or "")
    end_text = end_time.strftime("%H:%M") if hasattr(end_time, "strftime") else str(end_time or "")
    description_text = str(description).strip()
    if not description_text:
        raise ValueError("Informe a descrição da atividade.")
    if len(description_text) > MAX_ACTIVITY_DESCRIPTION:
        raise ValueError(f"A descrição pode ter até {MAX_ACTIVITY_DESCRIPTION} caracteres.")
    try:
        date.fromisoformat(activity_date_text)
        if start_text or end_text:
            datetime.strptime(start_text, "%H:%M")
            datetime.strptime(end_text, "%H:%M")
    except ValueError as exc:
        raise ValueError("Informe uma data e horários válidos.") from exc
    if bool(start_text) != bool(end_text):
        raise ValueError("Informe as duas horas ou deixe as duas em branco.")
    if end_text and end_text <= start_text:
        raise ValueError("A hora de fim deve ser posterior à hora de início no mesmo dia.")

    with db() as conn:
        existing = conn.execute(
            "SELECT a.id,a.machine_id,a.activity_date,a.start_time,a.end_time,a.description,m.name AS machine_name,m.client_machine_number,c.name AS client_name,c.company AS client_company "
            "FROM machine_activities a JOIN machines m ON m.id=a.machine_id JOIN clients c ON c.id=m.client_id WHERE a.id=%s AND a.machine_id=%s",
            (activity_id, machine_id),
        ).fetchone()
        if not existing:
            raise ValueError("A atividade não existe ou não pertence a esta máquina.")
        before = {key: existing[key] for key in ("activity_date", "start_time", "end_time", "description")}
        conn.execute(
            "UPDATE machine_activities SET activity_date=%s,start_time=%s,end_time=%s,description=%s WHERE id=%s AND machine_id=%s",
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
            placeholders = ",".join("%s" for _ in chunk)
            rows = conn.execute(
                f"SELECT machine_id,service_name,username,url,notes FROM accesses WHERE machine_id IN ({placeholders}) ORDER BY machine_id,service_name,id",
                chunk,
            ).fetchall()
            for row in rows:
                access_map[row["machine_id"]].append(row)
    report_rows = []
    for machine in machines:
        machine_id = machine["id"]
        machine_label = f"{machine_number_label(machine['client_machine_number'])}"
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
    used = {row[0] for row in conn.execute("SELECT client_machine_number FROM machines WHERE client_id=%s AND client_machine_number IS NOT NULL", (client_id,))}
    for number in range(1, 10000):
        if number not in used:
            return number
    raise ValueError("Este cliente já atingiu o limite de 9.999 máquinas cadastradas.")


def get_companies():
    with db() as conn:
        clause, params = sql_client_filter("id", current_user_allowed_client_ids(conn))
        where_sql = f" WHERE {clause}" if clause else ""
        return [r[0] for r in conn.execute(f"SELECT DISTINCT COALESCE(NULLIF(TRIM(company),''),TRIM(name)) AS label FROM clients{where_sql} ORDER BY label", params)]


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


def is_dashboard_viewer(user=None):
    user = current_user() if user is None else user
    return bool(user and user.get("dashboard_viewer", 0) and user.get("role") != "admin")


def module_access_level(module: str, user=None) -> str:
    if user is None:
        user = current_user()
        if user:
            with db() as conn:
                fresh = conn.execute("SELECT role,active,module_permissions,dashboard_viewer FROM users WHERE id=%s", (user.get("id"),)).fetchone()
            user = dict(fresh) if fresh else None
    if not user or module not in APP_MODULES:
        return "none"
    if user.get("active", 1) != 1:
        return "none"
    if user.get("role") == "admin":
        return "edit"
    if user.get("dashboard_viewer", 0):
        return "view" if module == "monitoring" else "none"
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
        fresh = conn.execute(f"SELECT role,active,{permission} AS allowed FROM users WHERE id=%s", (user["id"],)).fetchone()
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
        row = conn.execute("SELECT role,module_permissions,active FROM users WHERE id=%s", (user["id"],)).fetchone()
    return bool(row and can_access_module("tickets", dict(row)))


def can_manage_tickets():
    user = current_user()
    if not user:
        return False
    with db() as conn:
        row = conn.execute("SELECT role,module_permissions,active FROM users WHERE id=%s", (user["id"],)).fetchone()
    return bool(row and can_edit_module("tickets", dict(row)))


def can_log_ticket_activity():
    user = current_user()
    if not user:
        return False
    with db() as conn:
        row = conn.execute("SELECT role,module_permissions,can_log_ticket_activity,active FROM users WHERE id=%s", (user["id"],)).fetchone()
    return bool(row and row["active"] and can_edit_module("tickets", dict(row)) and (row["role"] == "admin" or (row["role"] == "operator" and row["can_log_ticket_activity"])))


def finance_access_level(user_id=None):
    user = current_user()
    if not user:
        return "none"
    user_id = user_id or user.get("id")
    with db() as conn:
        row = conn.execute("SELECT role,module_permissions,finance_access_level,can_access_finance,active FROM users WHERE id=%s", (user_id,)).fetchone()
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
        query = "SELECT name FROM financial_payment_methods" + ("" if include_inactive else " WHERE active=1") + " ORDER BY name"
        return [row["name"] for row in conn.execute(query).fetchall()]


def can_receive_payment_alerts():
    user = current_user()
    if not user or finance_access_level() == "none":
        return False
    with db() as conn:
        row = conn.execute("SELECT can_receive_payment_alerts,active FROM users WHERE id=%s", (user["id"],)).fetchone()
    return bool(row and row["active"] and row["can_receive_payment_alerts"])


def can_view_access_passwords():
    user = current_user()
    if not user or not can_access_module("accesses"):
        return False
    with db() as conn:
        row = conn.execute("SELECT role,active,can_view_access_passwords FROM users WHERE id=%s", (user["id"],)).fetchone()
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


def get_login_client_ip():
    """IP de origem (texto) apenas para o log de bloqueio do fail2ban."""
    try:
        return _security_normalize_ip(st.context.ip_address)
    except Exception:
        return None


def get_login_account_key(username):
    normalized = str(username or "").strip().casefold()
    if not normalized:
        return None
    secret = os.getenv("APP_ENCRYPTION_KEY", "").encode("utf-8")
    return "account:" + hmac.new(secret, normalized.encode("utf-8"), hashlib.sha256).hexdigest()


DEFAULT_LOGIN_LOCKOUT_ATTEMPTS = 4
DEFAULT_LOGIN_LOCKOUT_HOURS = 4


def get_login_lockout_policy():
    try:
        saved = load_integration_setting("login_lockout")
    except RuntimeError:
        saved = {}
    try:
        attempts = int(saved.get("max_attempts", DEFAULT_LOGIN_LOCKOUT_ATTEMPTS))
        hours = int(saved.get("duration_hours", DEFAULT_LOGIN_LOCKOUT_HOURS))
    except (TypeError, ValueError):
        attempts, hours = DEFAULT_LOGIN_LOCKOUT_ATTEMPTS, DEFAULT_LOGIN_LOCKOUT_HOURS
    return {
        "max_attempts": min(20, max(1, attempts)),
        "duration_hours": min(720, max(1, hours)),
    }


def save_login_lockout_policy(max_attempts, duration_hours):
    if not is_admin():
        raise PermissionError("Somente administradores podem alterar o bloqueio de login.")
    attempts, hours = int(max_attempts), int(duration_hours)
    if not 1 <= attempts <= 20 or not 1 <= hours <= 720:
        raise ValueError("Configure de 1 a 20 tentativas e de 1 a 720 horas de bloqueio.")
    policy = {"max_attempts": attempts, "duration_hours": hours}
    save_integration_setting("login_lockout", policy)
    return policy


def login_rate_limit_remaining(*keys):
    keys = [key for key in keys if key]
    if not keys:
        return 0
    timestamp = time.time()
    with db() as conn:
        placeholders = ",".join("%s" for _ in keys)
        rows = conn.execute(f"SELECT blocked_until FROM login_rate_limits WHERE client_key IN ({placeholders})", keys).fetchall()
    return max((max(0, int(row["blocked_until"] - timestamp + 0.999)) for row in rows), default=0)


def record_login_failure(*keys):
    keys = list(dict.fromkeys(key for key in keys if key))
    if not keys:
        return 0, 0
    timestamp = time.time()
    window_seconds = 15 * 60
    lockout_policy = get_login_lockout_policy()
    max_failures, max_block_seconds = 0, 0
    with db() as conn:
        conn.execute("DELETE FROM login_rate_limits WHERE (client_key NOT LIKE 'account:%%' AND updated_at<%s) OR (client_key LIKE 'account:%%' AND updated_at<%s AND blocked_until<=%s)", (timestamp - 24 * 3600, timestamp - 30 * 24 * 3600, timestamp))
        for key in keys:
            if key.startswith("account:"):
                threshold = lockout_policy["max_attempts"]
                lock_seconds = lockout_policy["duration_hours"] * 3600
                initial_deadline = timestamp + lock_seconds if threshold <= 1 else 0
                account_row = conn.execute(
                    """INSERT INTO login_rate_limits(client_key,window_started,failure_count,blocked_until,updated_at)
                       VALUES(%s,%s,1,%s,%s)
                       ON CONFLICT(client_key) DO UPDATE SET
                         failure_count=CASE
                           WHEN login_rate_limits.blocked_until>0 AND login_rate_limits.blocked_until<=excluded.updated_at THEN 1
                           WHEN login_rate_limits.blocked_until>excluded.updated_at THEN login_rate_limits.failure_count
                           ELSE login_rate_limits.failure_count+1 END,
                         window_started=CASE
                           WHEN login_rate_limits.blocked_until>0 AND login_rate_limits.blocked_until<=excluded.updated_at THEN excluded.window_started
                           WHEN login_rate_limits.blocked_until>excluded.updated_at THEN login_rate_limits.window_started
                           ELSE login_rate_limits.window_started END,
                         blocked_until=CASE
                           WHEN login_rate_limits.blocked_until>excluded.updated_at THEN login_rate_limits.blocked_until
                           WHEN (CASE WHEN login_rate_limits.blocked_until>0 AND login_rate_limits.blocked_until<=excluded.updated_at THEN 1 ELSE login_rate_limits.failure_count+1 END)>=%s
                           THEN GREATEST(CASE WHEN login_rate_limits.blocked_until>0 AND login_rate_limits.blocked_until<=excluded.updated_at THEN 0 ELSE login_rate_limits.blocked_until END,excluded.updated_at+%s)
                           WHEN login_rate_limits.blocked_until>0 AND login_rate_limits.blocked_until<=excluded.updated_at THEN 0
                           ELSE login_rate_limits.blocked_until END,
                         updated_at=excluded.updated_at
                       RETURNING failure_count,blocked_until""",
                    (key, timestamp, initial_deadline, timestamp, threshold, lock_seconds),
                ).fetchone()
                failures = int(account_row["failure_count"])
                blocked_until = float(account_row["blocked_until"] or 0)
                block_seconds = max(0, int(blocked_until - timestamp + 0.999))
                max_failures = max(max_failures, failures)
                max_block_seconds = max(max_block_seconds, block_seconds)
                continue
            row = conn.execute("SELECT window_started,failure_count,blocked_until FROM login_rate_limits WHERE client_key=%s", (key,)).fetchone()
            if not row or timestamp - row["window_started"] >= window_seconds:
                window_started, failures, blocked_until = timestamp, 1, 0
            else:
                window_started, failures, blocked_until = row["window_started"], row["failure_count"] + 1, row["blocked_until"]
            block_seconds = min(15 * 60, 60 * (2 ** min(failures - 10, 4))) if failures >= 10 else 0
            if block_seconds:
                blocked_until = max(blocked_until, timestamp + block_seconds)
            conn.execute("INSERT INTO login_rate_limits(client_key,window_started,failure_count,blocked_until,updated_at) VALUES(%s,%s,%s,%s,%s) ON CONFLICT(client_key) DO UPDATE SET window_started=excluded.window_started,failure_count=excluded.failure_count,blocked_until=excluded.blocked_until,updated_at=excluded.updated_at", (key, window_started, failures, blocked_until, timestamp))
            max_failures = max(max_failures, failures)
            max_block_seconds = max(max_block_seconds, block_seconds)
        if conn.execute("SELECT COUNT(*) FROM login_rate_limits").fetchone()[0] > 10000:
            conn.execute("DELETE FROM login_rate_limits WHERE client_key IN (SELECT client_key FROM login_rate_limits WHERE blocked_until<=%s ORDER BY updated_at ASC LIMIT 1000)", (timestamp,))
    return max_failures, max_block_seconds


def clear_login_failures(*keys):
    keys = [key for key in keys if key]
    if keys:
        with db() as conn:
            placeholders = ",".join("%s" for _ in keys)
            conn.execute(f"DELETE FROM login_rate_limits WHERE client_key IN ({placeholders})", keys)


def audit_event(action: str, entity_type: str = "", entity_id="", details=None, actor=None, connection=None):
    actor = actor if actor is not None else current_user()
    if isinstance(actor, str):  # chamador passou só o nome de usuário
        actor = {"id": None, "username": actor or "system"}
    user_id = actor.get("id") if actor else None
    username = actor.get("username") if actor else "system"
    details_json = json.dumps(details or {}, ensure_ascii=False, sort_keys=True, default=str)
    if connection is not None:
        connection.execute("INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s)", (user_id, username, action, entity_type, str(entity_id or ""), details_json, now()))
    else:
        with db() as conn:
            conn.execute("INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s)", (user_id, username, action, entity_type, str(entity_id or ""), details_json, now()))


def create_encrypted_backup_to_path(password: str, destination: str | Path) -> Path:
    return create_encrypted_postgres_backup(destination, password, DATABASE_URL)

def create_encrypted_backup(password: str) -> bytes:
    """Compatibility helper. UI and scheduled backups use the file-backed API."""
    with tempfile.TemporaryDirectory(prefix="synapse-manual-backup-") as directory:
        path = create_encrypted_backup_to_path(password, Path(directory) / "backup.enc")
        return path.read_bytes()


def _manual_backup_destination() -> Path:
    root = Path(tempfile.gettempdir()) / "synapse-manual-backups"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Diretório temporário de backup inválido.")
    if os.name == "posix":
        os.chmod(root, 0o700)
    old = st.session_state.pop("encrypted_backup_path", None)
    if old:
        try:
            old_path = Path(old)
            backup_root = root.resolve()
            old_path.resolve().relative_to(backup_root)
            old_path.unlink(missing_ok=True)
            old_path.parent.rmdir()
        except (OSError, ValueError):
            pass
    private_dir = Path(tempfile.mkdtemp(prefix="session-", dir=root))
    if os.name == "posix":
        os.chmod(private_dir, 0o700)
    return private_dir / "backup.enc"


def decrypt_backup_databases(payload: bytes, password: str):
    raise ValueError("Only encrypted PostgreSQL custom-format backups are supported.")

def decrypt_backup(payload: bytes, password: str) -> bytes:
    raise ValueError("Only encrypted PostgreSQL custom-format backups are supported.")

def restore_encrypted_backup(payload: bytes | str | Path, password: str):
    if not is_admin():
        raise PermissionError("Somente um administrador pode restaurar o banco.")
    if not get_system_control()["maintenance_enabled"]:
        raise RuntimeError("Ative o modo de manutenção antes de restaurar o banco.")
    temp = None
    source = Path(payload) if isinstance(payload, (str, Path)) else None
    if source is None and isinstance(payload, bytes):
        temp = tempfile.TemporaryDirectory(prefix="synapse-pg-upload-")
        source = Path(temp.name) / "backup.enc"
        source.write_bytes(payload)
        if os.name == "posix": os.chmod(source, 0o600)
    if source is None or not source.is_file():
        raise ValueError("Arquivo de backup PostgreSQL inválido.")
    with db() as conn:
        previous_audit = [tuple(row) for row in conn.execute("SELECT user_id,username,action,entity_type,entity_id,details,created_at FROM audit_logs")]
    def finalize():
        init_db()
        with db() as conn:
            conn.execute("UPDATE system_control SET maintenance_enabled=1,updated_at=%s,updated_by='restore' WHERE id=1", (now(),))
            conn.execute("DELETE FROM auth_sessions")
            ensure_lock_schema(conn)
            conn.execute("DELETE FROM record_edit_locks")
            for _, username, action, entity_type, entity_id, details, created_at in previous_audit:
                conn.execute("INSERT INTO audit_logs(user_id,username,action,entity_type,entity_id,details,created_at) SELECT NULL,%s,%s,%s,%s,%s,%s WHERE NOT EXISTS(SELECT 1 FROM audit_logs WHERE username=%s AND action=%s AND entity_type=%s AND entity_id=%s AND details=%s AND created_at=%s)", (username,action,entity_type,entity_id,details,created_at,username,action,entity_type,entity_id,details,created_at))
    try:
        restore_encrypted_postgres_backup(source, password, DATABASE_URL, finalize)
    finally:
        if temp is not None: temp.cleanup()
    audit_event("RESTORE_BACKUP", "database", details={"audit_entries_merged": len(previous_audit), "backend": "postgresql"})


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
            "UPDATE system_control SET edit_lock_timeout_minutes=%s,updated_at=%s,updated_by=%s WHERE id=1",
            (validated, now(), user.get("username", "")),
        )
    audit_event(
        "UPDATE_EDIT_LOCK_TIMEOUT",
        "system_control",
        1,
        {"previous_minutes": previous, "new_minutes": validated},
    )
    return validated


_TICKET_ACTIVITY_FORM_KEYS = (
    "ticket_activity_kind_", "ticket_unified_date_", "ticket_time_mode_", "ticket_unified_start_", "ticket_unified_end_",
    "ticket_unified_desc_", "ticket_work_mode_", "ticket_work_cause_", "ticket_work_result_", "ticket_unified_confirm_",
    "ticket_activity_notify_client_", "ticket_activity_client_channels_", "ticket_activity_client_email_",
)


def reset_ticket_activity_form(tid) -> None:
    """Clear the activity form of a ticket (type, date, time, description, categories and notice)."""
    for prefix in _TICKET_ACTIVITY_FORM_KEYS:
        st.session_state.pop(f"{prefix}{tid}", None)
    st.session_state.pop(f"ticket_stopwatch_{tid}", None)
    st.session_state.pop(f"ticket_activity_reset_{tid}", None)
    # Nova geração de chaves: o navegador reenvia o valor antigo dos campos no rerun do fragmento.
    st.session_state[f"ticket_activity_gen_{tid}"] = int(st.session_state.get(f"ticket_activity_gen_{tid}", 0) or 0) + 1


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
    if not result.get("acquired") and str(result.get("owner_user_id") or "") == str(user.get("id")):
        # Mesma conta em outra sessão (recarga da página, outra aba que foi fechada):
        # o bloqueio antigo é do próprio usuário, então a sessão atual o assume.
        previous = get_record_lock(str(DB_PATH), entity_type, record_id) or {}
        previous_hash = str(previous.get("owner_session_hash") or "")
        if previous_hash and previous_hash != session_hash:
            release_record_lock(str(DB_PATH), entity_type, record_id, previous_hash)
            result = acquire_record_lock(
                str(DB_PATH),
                entity_type,
                record_id,
                session_hash,
                user_id=user.get("id"),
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
            owner = conn.execute("SELECT full_name FROM users WHERE id=%s AND active=1", (int(result.get("owner_user_id") or 0),)).fetchone()
        if owner:
            owner_name = owner["full_name"]
    except (Error, TypeError, ValueError):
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
    """Libera automaticamente o estado de edição e o lock quando a operação é abandonada."""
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
        conn.execute("UPDATE system_control SET maintenance_enabled=%s,updated_at=%s,updated_by=%s WHERE id=1", (int(bool(enabled)), now(), user.get("username", "")))
        revoked_sessions = 0
        if enabled:
            ensure_lock_schema(conn)
            if own_session_hash:
                revoked_sessions = conn.execute("DELETE FROM auth_sessions WHERE session_hash<>%s", (own_session_hash,)).rowcount
                conn.execute("DELETE FROM record_edit_locks WHERE owner_session_hash<>%s", (own_session_hash,))
            else:
                revoked_sessions = conn.execute("DELETE FROM auth_sessions").rowcount
                conn.execute("DELETE FROM record_edit_locks")
    action = "ENABLE_MAINTENANCE" if enabled else "DISABLE_MAINTENANCE"
    audit_event(action, "system", "maintenance", {"enabled": bool(enabled), "revoked_sessions": revoked_sessions})
    return revoked_sessions


def run_security_self_audit(full_integrity=False):
    """Read-only PostgreSQL and TLS checks; never returns secret values."""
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
            add(label, AUDIT_RESULT_WARN, "Não foi possível consultar as permissões do arquivo.")
            return
        permissions = format(mode, "04o")
        if mode & 0o077:
            add(label, AUDIT_RESULT_WARN, f"Permissão {permissions}; grupo/outros têm acesso. Recomendada: 0600.")
        else:
            add(label, AUDIT_RESULT_OK, f"Permissão {permissions}; sem acesso para grupo/outros.")

    def check_not_group_writable(path, label):
        if os.name != "posix" or not path.exists():
            return
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
            if mode & 0o022:
                add(label, AUDIT_RESULT_WARN, f"Permissão {format(mode, '04o')} permite modificação por grupo/outros.")
            else:
                add(label, AUDIT_RESULT_OK, f"Permissão {format(mode, '04o')} não permite modificação por grupo/outros.")
        except OSError:
            add(label, AUDIT_RESULT_WARN, "Não foi possível consultar as permissões.")

    def check_private_directory(path, label):
        if os.name != "posix":
            add(label, "Informativo", "Verificação POSIX de permissões não se aplica nesta plataforma.")
            return
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except FileNotFoundError:
            add(label, "Informativo", "Diretório ainda não existe; nenhuma alteração foi feita pela auditoria.")
            return
        except OSError:
            add(label, AUDIT_RESULT_WARN, "Não foi possível consultar as permissões do diretório.")
            return
        if mode & 0o077:
            add(label, AUDIT_RESULT_WARN, f"Permissão {format(mode, '04o')}; grupo/outros têm acesso. Recomendada: 0700.")
        else:
            add(label, AUDIT_RESULT_OK, f"Permissão {format(mode, '04o')}; sem acesso para grupo/outros.")

    encryption_key = os.getenv("APP_ENCRYPTION_KEY", "").strip()
    try:
        if not encryption_key:
            raise ValueError
        Fernet(encryption_key.encode("utf-8"))
        add("Chave de criptografia", AUDIT_RESULT_OK, "Chave Fernet configurada e com formato válido; valor ocultado.")
    except Exception:
        add("Chave de criptografia", AUDIT_RESULT_ERROR, "Chave Fernet ausente ou inválida; nenhum conteúdo da chave foi exibido.")

    env_path = BASE_DIR / ".env"
    if env_path.exists():
        check_private_file(env_path, "Arquivo .env")
    else:
        add("Arquivo .env", "Informativo", "Arquivo local .env não encontrado; variáveis podem vir do ambiente do serviço.")
    check_not_group_writable(BASE_DIR / "app.py", "Código do aplicativo")
    check_not_group_writable(BASE_DIR / "run_https.sh", "Launcher HTTPS")
    attachment_dir = Path(os.getenv("TICKET_ATTACHMENT_DIR", str(BASE_DIR / "data" / "ticket_attachments"))).expanduser()
    check_private_directory(attachment_dir, "Diretório de anexos de chamados")
    session_log = log_paths.log_path("session_control.log", os.getenv("SESSION_CONTROL_LOG"))
    check_private_file(session_log, "Log de controle de sessão")
    check_not_group_writable(session_log.parent, "Diretório do log de sessão")
    try:
        disk = shutil.disk_usage(BASE_DIR)
        free_ratio = disk.free / max(1, disk.total)
        free_gib = disk.free / (1024 ** 3)
        disk_status = AUDIT_RESULT_WARN if free_ratio < 0.05 or free_gib < 1 else "OK"
        add("Espaço no volume do aplicativo", disk_status, f"Espaço livre local: {free_gib:.1f} GiB ({free_ratio:.1%}); não representa necessariamente o volume de dados do PostgreSQL.")
    except OSError:
        add("Espaço no volume do aplicativo", "Informativo", "Não foi possível consultar o espaço livre do volume local.")
    try:
        with db() as conn:
            # Read-only catalog checks: PostgreSQL manages storage files; do not
            # inspect DB_PATH or expose row contents here.
            catalog = conn.execute("SELECT current_database() AS database_name, current_schema() AS schema_name").fetchone()
            schema = str(catalog["schema_name"] or "app")
            tables = {row[0] for row in conn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema=%s AND table_type='BASE TABLE'", (schema,))}
            required_tables = {"users", "auth_sessions", "audit_logs", "clients", "machines", "accesses", "machine_activities", "system_control", "login_rate_limits"}
            missing_tables = sorted(required_tables - tables)
            add("Estrutura PostgreSQL", AUDIT_RESULT_ERROR if missing_tables else "OK", "Tabelas essenciais ausentes: " + ", ".join(missing_tables) if missing_tables else "Tabelas essenciais presentes no schema configurado.")
            required_columns = {"users": {"id", "username", "role", "password_hash", "active"}, "machines": {"id", "client_id", "client_machine_number"}, "accesses": {"id", "machine_id", "password_encrypted"}, "audit_logs": {"id", "username", "action", "created_at"}, "system_control": {"id", "maintenance_enabled"}}
            missing_columns = []
            for table, columns in required_columns.items():
                if table in tables:
                    present = {row[0] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=%s AND table_name=%s", (schema, table))}
                    missing_columns.extend(f"{table}.{column}" for column in sorted(columns - present))
            add("Colunas essenciais PostgreSQL", AUDIT_RESULT_ERROR if missing_columns else "OK", "Colunas ausentes: " + ", ".join(missing_columns) if missing_columns else "Colunas críticas presentes.")
            indexes = {row[0] for row in conn.execute("SELECT indexname FROM pg_indexes WHERE schemaname=%s", (schema,))}
            required_indexes = {"idx_machines_client_number", "idx_machines_client", "idx_accesses_machine", "idx_machine_activities_machine_date", "idx_audit_created", "idx_audit_user", "idx_auth_sessions_user"}
            missing_indexes = sorted(required_indexes - indexes)
            add("Índices PostgreSQL", AUDIT_RESULT_WARN if missing_indexes else "OK", "Índices recomendados ausentes: " + ", ".join(missing_indexes) if missing_indexes else "Índices essenciais presentes.")
            unvalidated = conn.execute("SELECT COUNT(*) FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname=%s AND c.contype='f' AND NOT c.convalidated", (schema,)).fetchone()[0]
            add("Restrições de chave estrangeira PostgreSQL", AUDIT_RESULT_ERROR if unvalidated else "OK", f"Restrições FK não validadas: {int(unvalidated)}.")
            admins = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0] if "users" in tables else 0
            add("Administradores ativos", AUDIT_RESULT_OK if admins else AUDIT_RESULT_ERROR, f"Quantidade de contas admin ativas: {admins}.")
            user_columns = {row[0] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=%s AND table_name=%s", (schema, "users"))} if "users" in tables else set()
            if "mfa_enabled" in user_columns:
                mfa_admins = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND mfa_enabled=1").fetchone()[0]
                add("MFA de administradores", AUDIT_RESULT_WARN if admins and mfa_admins < admins else "OK", f"Administradores ativos com MFA habilitado: {int(mfa_admins)} de {int(admins)}.")
            else:
                add("MFA de administradores", "Informativo", "A coluna de estado MFA não existe no schema; nenhuma alteração foi feita.")
            login_columns = {row[0] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=%s AND table_name=%s", (schema, "login_rate_limits"))} if "login_rate_limits" in tables else set()
            if "blocked_until" in login_columns:
                locked_accounts = conn.execute("SELECT COUNT(*) FROM login_rate_limits WHERE blocked_until > EXTRACT(EPOCH FROM clock_timestamp())").fetchone()[0]
                add("Bloqueios por falha de login", "Informativo", f"Contas/identificadores atualmente bloqueados: {int(locked_accounts)}; a auditoria não exibe nomes nem chaves.")
            else:
                add("Bloqueios por falha de login", "Informativo", "A tabela ou coluna de bloqueio temporário não existe no schema.")
            try:
                db_stats = conn.execute("SELECT deadlocks, blks_hit, blks_read FROM pg_stat_database WHERE datname=current_database()").fetchone()
                if db_stats:
                    deadlocks = int(db_stats[0] or 0)
                    hits, reads = int(db_stats[1] or 0), int(db_stats[2] or 0)
                    add("Deadlocks PostgreSQL", AUDIT_RESULT_WARN if deadlocks else "OK", f"Deadlocks acumulados desde o último reset das estatísticas: {deadlocks}.")
                    total_blocks = hits + reads
                    if total_blocks < 1000:
                        add("Cache de leitura PostgreSQL", "Informativo", "Amostra ainda pequena para avaliar a taxa de cache (menos de 1.000 blocos).")
                    else:
                        cache_ratio = hits / total_blocks
                        add("Cache de leitura PostgreSQL", AUDIT_RESULT_WARN if cache_ratio < 0.90 else "OK", f"Taxa de acerto estimada do cache: {cache_ratio:.1%}; métrica global desde o último reset.")
            except Exception:
                add("Métricas PostgreSQL", "Informativo", "Estatísticas de desempenho não estão disponíveis para o usuário do banco.")
            try:
                idle_transactions = int(conn.execute("SELECT COUNT(*) FROM pg_stat_activity WHERE datname=current_database() AND state='idle in transaction' AND clock_timestamp()-state_change > interval '5 minutes'").fetchone()[0] or 0)
                add("Transações ociosas PostgreSQL", AUDIT_RESULT_WARN if idle_transactions else "OK", f"Conexões em transação ociosa por mais de 5 minutos: {idle_transactions}; nenhum SQL ou usuário foi exibido.")
            except Exception:
                add("Transações PostgreSQL", "Informativo", "Não foi possível consultar a atividade; a permissão de observabilidade pode estar restrita.")
    except Exception as exc:
        add("Banco PostgreSQL", AUDIT_RESULT_ERROR, f"Não foi possível concluir as verificações somente leitura ({type(exc).__name__}).")
    check_private_file(TLS_KEY_PATH, "Chave privada TLS")
    check_private_file(TLS_CERT_PATH, "Certificado TLS")
    check_not_group_writable(TLS_KEY_PATH.parent, "Diretório de certificados")
    try:
        cert = current_tls_certificate()
        if cert is None:
            add("Certificado HTTPS", AUDIT_RESULT_WARN, "Certificado/chave não configurados; confirme que o serviço permanece restrito a localhost ou atrás de TLS confiável.")
        else:
            _, valid_until = certificate_dates(cert)
            remaining = (valid_until - datetime.now(UTC)).days
            if remaining < 0:
                add("Certificado HTTPS", AUDIT_RESULT_ERROR, "Par certificado/chave corresponde, mas o certificado está expirado.")
            elif remaining <= 30:
                add("Certificado HTTPS", AUDIT_RESULT_WARN, f"Par certificado/chave válido; expira em {remaining} dia(s).")
            else:
                add("Certificado HTTPS", AUDIT_RESULT_OK, f"Par certificado/chave corresponde e está válido por mais {remaining} dia(s).")
    except Exception as exc:
        add("Certificado HTTPS", AUDIT_RESULT_ERROR, f"Certificado/chave ausentes parcialmente, inválidos ou incompatíveis ({type(exc).__name__}).")
    add("Transporte HTTPS", AUDIT_RESULT_WARN, "A autoauditoria local não consegue confirmar TLS efetivo, proxy confiável, firewall ou exposição da porta; valide a implantação.")
    try:
        origin_detected = bool(st.context.ip_address)
    except Exception:
        origin_detected = False
    if origin_detected:
        add("Rate limiting", AUDIT_RESULT_OK, "IP de origem disponível pelo contexto Streamlit; o endereço bruto não é persistido.")
    else:
        add("Rate limiting", AUDIT_RESULT_WARN, "IP de origem não disponível; permanece o limite pela conta digitada, mas o limite por origem não será aplicado.")
    return results


def auth_cookie_is_secure() -> bool:
    configured = os.getenv("SESSION_COOKIE_SECURE", "").strip().lower()
    if configured in {"1", "true", "yes", "on"}:
        return True
    if configured in {"0", "false", "no", "off"}:
        return False
    return TLS_CERT_PATH.is_file() and TLS_KEY_PATH.is_file()


def _queue_http_only_cookie_request(method: str, token: str | None = None, *, reload_on_success: bool = False):
    """Ask the same-site cookie gateway to issue/delete the HttpOnly session cookie."""
    if not SESSION_COOKIE_GATEWAY_URL:
        st.error("Gateway de sessão segura não configurado. Reinicie pelo run_https.sh e configure SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN.")
        return False
    payload = json.dumps({"token": token}, ensure_ascii=True).replace("</", "<\\/") if token is not None else "null"
    gateway_base = json.dumps(SESSION_COOKIE_GATEWAY_URL.rstrip("/")).replace("</", "<\\/")
    method_json = json.dumps(method)
    script = f"""<script>
(async()=>{{
  const body={payload};
  // Cookies are host-scoped (not port-scoped). Use the hostname and scheme
  // the user actually opened; a configured 127.0.0.1 URL otherwise points to
  // the visitor's own computer when Synapse is accessed remotely on :8501.
  const gatewayBase=new URL({gateway_base});
  let appLocation=window.location;
  try {{ appLocation=window.parent.location; }} catch (_) {{}}
  gatewayBase.hostname=appLocation.hostname;
  gatewayBase.protocol=appLocation.protocol;
  const endpoint=new URL('/session',gatewayBase).href;
  // This script is rendered in the app document (not a sandboxed iframe).
  // The gateway shares the app hostname and site; credentialed CORS lets the
  // browser accept its HttpOnly Set-Cookie without a blocked top-frame form.
  const delays=[0,250,750,1750,3750];
  for (let attempt=0; attempt<delays.length; attempt++) {{
    if (delays[attempt]) await new Promise(resolve=>setTimeout(resolve,delays[attempt]));
    try {{
      const response=await fetch(endpoint,{{method:{method_json},credentials:'include',cache:'no-store',
        ...(body!==null?{{headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}}:{{}})}});
      if(response.ok) {{
        if ({str(bool(reload_on_success)).lower()}) {{
          // Open a fresh Streamlit request carrying the newly issued HttpOnly
          // cookie; the active websocket cannot reliably observe Set-Cookie.
          window.location.reload();
        }}
        return;
      }}
      // A 4xx is a configuration/session error, not a transient gateway failure.
      if(response.status>=400 && response.status<500) break;
    }} catch (_) {{ /* Retry brief network failures without logging session data. */ }}
  }}
  console.error('Synapse secure session cookie operation failed; verify gateway URL, origin and availability');
}})();
</script>"""
    st.html(script, unsafe_allow_javascript=True)
    return True


class HttpOnlyAuthCookieController:
    """Read HttpOnly cookies on the server and issue/delete them through the gateway."""
    def __init__(self, key: str):
        self.key = key
        self._legacy = None

    def _request_cookies(self):
        try:
            cookies = dict(st.context.cookies)
        except Exception:
            cookies = {}
        # On direct-to-8501 deployments, some Streamlit/proxy combinations
        # omit HttpOnly cookies from context.cookies while forwarding the
        # browser's Cookie header. Parse it in memory; never log/store it.
        try:
            headers = st.context.headers
            raw_cookie = headers.get("Cookie") or headers.get("cookie")
            if raw_cookie:
                parsed = SimpleCookie()
                parsed.load(str(raw_cookie))
                for key, morsel in parsed.items():
                    cookies.setdefault(key, morsel.value)
        except Exception:
            pass
        return cookies

    def getAll(self):
        return self._request_cookies()

    def get(self, name: str):
        # This marker describes the current HTTP request only. Streamlit
        # session_state survives reruns, so retaining it when a later request
        # omits the cookie can falsely suppress a needed cookie handoff.
        if name == AUTH_COOKIE_NAME:
            st.session_state.pop("_auth_cookie_read_from_request", None)
        value = self._request_cookies().get(name)
        if value:
            st.session_state["_auth_cookie_read_from_request"] = value
            if name == AUTH_COOKIE_NAME:
                st.session_state["_auth_cookie_gateway_issued"] = value
                st.session_state.pop("_auth_cookie_pending", None)
                st.session_state.pop("_auth_cookie_last_attempt_at", None)
                st.session_state.pop("_auth_login_completion_this_run", None)
            return value
        if name == AUTH_COOKIE_NAME:
            if self._legacy is None:
                self._legacy = CookieController(key=AUTH_COOKIE_CONTROLLER_KEY + "_legacy")
                if self._legacy.getAll() is None:
                    st.session_state[AUTH_COOKIE_CONTROLLER_KEY + "_legacy"] = {}
                    self._legacy = CookieController(key=AUTH_COOKIE_CONTROLLER_KEY + "_legacy")
            try:
                legacy = self._legacy.get(LEGACY_AUTH_COOKIE_NAME)
            except (TypeError, AttributeError):
                legacy = None
            if legacy:
                st.session_state["_auth_cookie_needs_upgrade"] = legacy
                return legacy
        return None

    def set(self, name: str, value: str, **kwargs):
        if name != AUTH_COOKIE_NAME:
            raise ValueError("unexpected auth cookie name")
        # A cookie already present in the request is HttpOnly and needs no JS handoff.
        if st.session_state.get("_auth_cookie_read_from_request") == value:
            st.session_state["_auth_cookie_gateway_issued"] = value
            st.session_state.pop("_auth_cookie_pending", None)
            st.session_state.pop("_auth_login_completion_this_run", None)
            user = st.session_state.get("user") or {}
            permanent_viewer = bool(user.get("dashboard_viewer") and user.get("dashboard_viewer_no_idle_expiration"))
            last_refresh = float(st.session_state.get("_auth_cookie_last_refresh", 0) or 0)
            if not permanent_viewer and time.time() - last_refresh >= 300:
                if _queue_http_only_cookie_request("POST", value):
                    st.session_state["_auth_cookie_last_refresh"] = time.time()
            return
        # Login handlers call st.rerun immediately. Defer the handoff so its
        # component is delivered in the next normal render rather than discarded.
        if (st.session_state.get("_auth_login_completion_this_run")
                and not st.session_state.get("_auth_cookie_deferred_once")):
            st.session_state["_auth_cookie_deferred_once"] = True
            st.session_state["_auth_cookie_pending"] = value
            return
        # Rendering the gateway iframe is not proof that the browser accepted
        # Set-Cookie. Retry at a bounded interval until a new request carries it.
        last_attempt = float(st.session_state.get("_auth_cookie_last_attempt_at", 0) or 0)
        if time.time() - last_attempt < 5:
            return
        reload_on_success = st.session_state.get("_auth_cookie_read_from_request") != value
        if _queue_http_only_cookie_request("POST", value, reload_on_success=reload_on_success):
            st.session_state["_auth_cookie_last_attempt_at"] = time.time()
            st.session_state.pop("_auth_cookie_pending", None)
            if self._legacy is not None:
                try:
                    self._legacy.remove(LEGACY_AUTH_COOKIE_NAME, secure=auth_cookie_is_secure(), same_site="strict")
                except Exception:
                    pass

    def remove(self, name: str, **kwargs):
        if name != AUTH_COOKIE_NAME:
            return
        _queue_http_only_cookie_request("DELETE")
        for key in ("_auth_cookie_gateway_issued", "_auth_cookie_pending", "_auth_cookie_read_from_request", "_auth_cookie_last_attempt_at", "_auth_login_completion_this_run"):
            st.session_state.pop(key, None)
        if self._legacy is not None:
            try:
                self._legacy.remove(LEGACY_AUTH_COOKIE_NAME, secure=auth_cookie_is_secure(), same_site="strict")
            except Exception:
                pass


def persist_auth_cookie(cookie_controller, token: str, idle_timeout_minutes: int, no_idle_expiration: bool = False):
    if no_idle_expiration:
        cookie_lifetime = 365 * 24 * 60 * 60
        cookie_controller.set(
            AUTH_COOKIE_NAME,
            token,
            expires=datetime.now() + timedelta(seconds=cookie_lifetime),
            max_age=cookie_lifetime,
            secure=auth_cookie_is_secure(),
            same_site="strict",
        )
        return
    cookie_controller.set(
        AUTH_COOKIE_NAME,
        token,
        max_age=max(60, int(idle_timeout_minutes) * 60),
        secure=auth_cookie_is_secure(),
        same_site="strict",
    )


def install_session_activity_monitor(*, enable_activity: bool = True):
    """Refresh the server-side idle timer only after real browser interaction."""
    gateway_enabled = json.dumps(bool(SESSION_COOKIE_GATEWAY_URL) and enable_activity)
    gateway_base = json.dumps(SESSION_COOKIE_GATEWAY_URL.rstrip("/")).replace("</", "<\\/")
    script = f"""<script>
  (()=>{{
    try {{
      const w=window.parent,d=w.document;
      const iconGlyphs={{"keyboard_double_arrow_left":"≪","keyboard_double_arrow_right":"≫","keyboard_double_arrow_up":"⌃","keyboard_double_arrow_down":"⌄","keyboard_arrow_left":"‹","keyboard_arrow_right":"›","keyboard_arrow_up":"⌃","keyboard_arrow_down":"⌄","arrow_back_ios_new":"‹","arrow_forward_ios":"›","chevron_left":"‹","chevron_right":"›","expand_less":"⌃","expand_more":"⌄","arrow_drop_down":"▾","arrow_drop_up":"▴","menu":"☰","more_vert":"⋮","more_horiz":"⋯","close":"×","cancel":"×","check":"✓","check_circle":"✓","done":"✓","done_all":"✓","add":"+","remove":"−","delete":"×","delete_outline":"×","edit":"✎","edit_note":"✎","search":"⌕","refresh":"↻","replay":"↻","download":"↓","file_download":"↓","upload":"↑","save":"▣","settings":"⚙","info":"ⓘ","info_outline":"ⓘ","warning":"⚠","error":"!","help":"?","notifications":"🔔","notifications_active":"🔔","notification_important":"!","arrow_back":"←","arrow_forward":"→","arrow_upward":"↑","arrow_downward":"↓","open_in_new":"↗","launch":"↗","fullscreen":"⛶","fullscreen_exit":"⛶","visibility":"◉","visibility_off":"⊘","expand_circle_down":"⌄","expand_circle_up":"⌃","logout":"⇥","dashboard":"▦","home":"⌂","account_circle":"●","person":"●","folder":"▰","first_page":"⇤","last_page":"⇥"}};
      const normalizeIconText=()=>{{
      for(const el of d.querySelectorAll('[data-testid="stIconMaterial"]')){{
        const name=el.textContent.trim();
        if(!/^[a-z][a-z0-9_]*$/.test(name)) continue;
        el.textContent=iconGlyphs[name]||'•';
        el.style.fontFamily='Arial,sans-serif';
        el.style.fontVariantLigatures='none';
        el.style.fontWeight='600';
        el.style.lineHeight='1';
        el.setAttribute('aria-hidden','true');
      }}
    }};
    if(!w.__synapseIconFallbackObserver){{
      normalizeIconText();
      new w.MutationObserver(normalizeIconText).observe(d.documentElement,{{childList:true,subtree:true,characterData:true}});
      w.__synapseIconFallbackObserver=true;
    }} else normalizeIconText();
    if(w.__synapseIdleActivityMonitor) return;
    if(!{gateway_enabled}) return;
    w.__synapseIdleActivityMonitor=true;
    const gatewayBase=new URL({gateway_base});
    const appLocation=w.location;
    gatewayBase.hostname=appLocation.hostname;
    gatewayBase.protocol=appLocation.protocol;
    const endpoint=new URL('/activity',gatewayBase).href;
    const tabEndpoint=new URL('/tab',gatewayBase).href;
    let tabId='';
    try {{
      const tabKey='synapse_session_tab_v1';
      tabId=w.sessionStorage.getItem(tabKey)||'';
      if(!/^[A-Za-z0-9_-]{{20,128}}$/.test(tabId)) {{
        tabId=(w.crypto&&w.crypto.randomUUID)?w.crypto.randomUUID().replaceAll('-',''):
          Array.from(w.crypto.getRandomValues(new Uint8Array(24)),b=>b.toString(16).padStart(2,'0')).join('');
        w.sessionStorage.setItem(tabKey,tabId);
      }}
    }} catch (_) {{}}
    const renewTabLease=()=>{{
      if(!tabId) return;
      fetch(tabEndpoint,{{method:'POST',credentials:'include',cache:'no-store',
        headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{tab_id:tabId}})}}).catch(()=>{{}});
    }};
    renewTabLease();
    w.setInterval(renewTabLease,30000);
    d.addEventListener('visibilitychange',()=>{{if(d.visibilityState==='visible') renewTabLease();}});
    let last=0;
    const ping=()=>{{
      if(d.visibilityState==='hidden'||Date.now()-last<45000) return;
      last=Date.now();
      fetch(endpoint,{{method:'POST',credentials:'include',cache:'no-store'}}).catch(()=>{{}});
    }};
    ['pointerdown','keydown','wheel','touchstart','pointermove'].forEach((name)=>
      d.addEventListener(name,ping,{{capture:true,passive:true}}));
    // A fresh page load/reload is real user activity; ordinary Streamlit reruns are not.
    ping();
  }} catch (_) {{}}
}})();
</script>"""
    try:
        st.iframe(script, height=1, width=1, alt="Acompanhamento seguro de atividade da sessão")
    except Exception:
        # The regular Streamlit request path continues to refresh activity.
        pass


def remove_auth_cookie(cookie_controller):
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
        conn.execute("INSERT INTO auth_sessions(session_hash,user_id,created_at,last_activity) VALUES(%s,%s,%s,%s)", (auth_session_hash(token), row["id"], now(), time.time()))
    st.session_state.user = session_user
    st.session_state.auth_session_token = token
    st.session_state["_auth_login_completion_this_run"] = True
    st.session_state.pop("_auth_cookie_deferred_once", None)
    st.session_state.pop("_auth_cookie_gateway_issued", None)
    st.session_state.pop("_auth_cookie_last_refresh", None)
    st.session_state.pop("_auth_cookie_last_attempt_at", None)
    st.session_state.open_menu = None
    if recovery_codes:
        st.session_state.mfa_recovery_codes_once = recovery_codes
    persist_auth_cookie(
        cookie_controller,
        token,
        int(row["idle_timeout_minutes"] or 15),
        no_idle_expiration=bool(row["dashboard_viewer"] and row["dashboard_viewer_no_idle_expiration"]),
    )
    audit_event("LOGIN_SUCCESS", "user", row["id"], {"mfa": bool(mfa_required_for_user(row))}, actor=logged_in_user)


def set_login(cookie_controller):
    # The icon fallback is safe before authentication; disable session activity
    # polling here so the login page cannot refresh an unauthenticated session.
    install_session_activity_monitor(enable_activity=False)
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
    # On a full reload the browser request is the durable source of truth. In
    # particular, a second tab may carry a newer cookie than this websocket's
    # cached Streamlit state; never let that stale token overwrite a valid one.
    token = cookie_controller.get(AUTH_COOKIE_NAME) or st.session_state.get("auth_session_token")
    if isinstance(token, str) and 32 <= len(token) <= 256:
        token_hash = auth_session_hash(token)
        try:
            with db() as conn:
                session_row = conn.execute(
                    "SELECT s.last_activity,u.* FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.session_hash=%s",
                    (token_hash,),
                ).fetchone()
        except Exception as exc:
            log_session_event("session_restore", "error", reason="session_db_error", error_type=type(exc).__name__, throttle_seconds=60)
            raise
        if session_row and session_row["active"]:
            idle_timeout = int(session_row["idle_timeout_minutes"] or 15)
            idle_seconds = max(0, time.time() - float(session_row["last_activity"]))
            no_idle_expiration = bool(session_row["dashboard_viewer"] and session_row["dashboard_viewer_no_idle_expiration"])
            if no_idle_expiration or idle_seconds < idle_timeout * 60:
                log_session_event("session_restore", "ok", reason="session_restored", throttle_seconds=30)
                current = dict(session_row)
                current.pop("password_hash", None)
                current.pop("last_activity", None)
                st.session_state.user = current
                st.session_state.auth_session_token = token
                persist_auth_cookie(cookie_controller, token, idle_timeout, no_idle_expiration=no_idle_expiration)
                # Do not start /activity or /tab polling from in-memory state
                # alone. The cookie bridge may still be issuing the HttpOnly
                # cookie; those early requests otherwise race it and return 401.
                if st.session_state.get("_auth_cookie_read_from_request") == token:
                    install_session_activity_monitor()
                return
            audit_event("SESSION_IDLE_TIMEOUT", "user", session_row["id"], {"idle_timeout_minutes": idle_timeout}, actor=dict(session_row))
            log_session_event("session_restore", "denied", reason="session_idle_timeout", throttle_seconds=30)
            st.session_state["flash_message"] = "Sua sessão foi encerrada após atingir o limite de inatividade. Entre novamente."
        elif session_row:
            log_session_event("session_restore", "denied", reason="session_inactive", throttle_seconds=30)
            audit_event("SESSION_INVALIDATED", "user", session_row["id"], actor=dict(session_row))
            st.session_state["flash_message"] = "A sessão foi invalidada porque a conta está desativada."
        elif session_user:
            log_session_event("session_restore", "denied", reason="session_not_found", throttle_seconds=30)
            st.session_state["flash_message"] = "A sessão foi invalidada. Entre novamente."
        else:
            log_session_event("session_restore", "denied", reason="session_not_found", throttle_seconds=30)
        with db() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE session_hash=%s", (token_hash,))
        remove_auth_cookie(cookie_controller)
        st.session_state.pop("user", None)
        st.session_state.pop("auth_session_token", None)
    elif session_user:
        log_session_event("session_restore", "denied", reason="session_token_missing", throttle_seconds=30)
        st.session_state.pop("user", None)
        st.session_state.pop("auth_session_token", None)
    else:
        log_session_event("session_restore", "denied", reason="session_token_missing", throttle_seconds=30)

    pending_user_id = st.session_state.get("pending_mfa_user_id")
    if pending_user_id:
        with db() as conn:
            pending_user = conn.execute("SELECT * FROM users WHERE id=%s AND active=1", (pending_user_id,)).fetchone()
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
                proof = st.text_input(
                    code_label, max_chars=32, key=f"{form_name}_proof", autocomplete="one-time-code"
                )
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
                    log_security_event("mfa_failure", get_login_client_ip(), account=get_login_account_key(pending_user["username"]) or "-", detail="mfa")
                    audit_event("MFA_FAILED", "user", pending_user["id"], {"failure_count": failures, "cooldown_seconds": cooldown}, actor=dict(pending_user))
                    st.error("Código inválido ou expirado. Tente novamente.")
                else:
                    with db() as conn:
                        if is_enrollment:
                            encrypted = get_fernet().encrypt(secret.encode("ascii"))
                            conn.execute("UPDATE users SET mfa_enabled=1,mfa_secret_encrypted=%s,mfa_recovery_hashes=%s,mfa_last_counter=%s WHERE id=%s AND active=1", (encrypted, new_recovery_hashes, matched_counter, pending_user["id"]))
                            audit_event("MFA_ENROLLED", "user", pending_user["id"], {"method": "TOTP", "recovery_codes_issued": len(recovery_codes)}, actor=dict(pending_user), connection=conn)
                        elif matched_counter is not None:
                            updated = conn.execute("UPDATE users SET mfa_last_counter=%s WHERE id=%s AND mfa_enabled=1 AND mfa_last_counter<%s", (matched_counter, pending_user["id"], matched_counter)).rowcount
                            if not updated:
                                valid_proof = False
                        else:
                            conn.execute("UPDATE users SET mfa_recovery_hashes=%s WHERE id=%s AND mfa_enabled=1", (new_recovery_hashes, pending_user["id"]))
                            audit_event("MFA_RECOVERY_CODE_USED", "user", pending_user["id"], {}, actor=dict(pending_user), connection=conn)
                    if valid_proof:
                        for key in ("pending_mfa_user_id", "pending_mfa_secret", "pending_mfa_client_key", "pending_mfa_account_key"):
                            st.session_state.pop(key, None)
                        complete_login(cookie_controller, pending_user, client_key, account_key, recovery_codes)
                        st.rerun()
                    else:
                        st.error("Este código MFA já foi utilizado. Informe um código novo.")
            st.stop()

    st.markdown(
        """<style>
        [data-testid="stMainBlockContainer"]:has(#synapse-login-layout-marker) {
            min-height:100dvh; box-sizing:border-box; display:flex !important;
            align-items:center !important; justify-content:center !important;
            padding:1.25rem !important;
        }
        [data-testid="stMainBlockContainer"]:has(#synapse-login-layout-marker) > [data-testid="stVerticalBlock"] {
            width:min(36rem, calc(100vw - 2rem)) !important; max-width:36rem !important;
            flex:0 1 36rem; margin:0 auto !important;
        }
        [data-testid="stMainBlockContainer"]:has(#synapse-login-layout-marker) [data-testid="stMarkdownContainer"]:has(h1),
        [data-testid="stMainBlockContainer"]:has(#synapse-login-layout-marker) [data-testid="stCaptionContainer"] {
            text-align:center !important;
        }
        [data-testid="stMainBlockContainer"]:has(#synapse-login-layout-marker) [data-testid="stForm"] {
            width:100% !important;
        }
        @media (max-width:40rem) {
            [data-testid="stMainBlockContainer"]:has(#synapse-login-layout-marker) {
                min-height:calc(100dvh - 2rem); padding:1rem !important;
            }
        }
        </style><div id="synapse-login-layout-marker" aria-hidden="true"></div>""",
        unsafe_allow_html=True,
    )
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
        username = st.text_input("Usuário", autocomplete="username")
        entered = st.text_input("Senha", type="password", autocomplete="current-password")
        submit = st.form_submit_button("Entrar", type="primary")
    if submit:
        client_key = get_login_client_key()
        account_key = get_login_account_key(username)
        with db() as conn:
            row = conn.execute("SELECT * FROM users WHERE username=%s", (username.strip(),)).fetchone()
        checked_keys = [client_key]
        if row and row["active"]:
            checked_keys.append(account_key)
        blocked_seconds = login_rate_limit_remaining(*checked_keys)
        if blocked_seconds:
            log_security_event("login_blocked", get_login_client_ip(), account=get_login_account_key(username) or "-", seconds=int(blocked_seconds))
            st.error(f"Usuário ou senha incorretos, ou conta desativada. Tente novamente em {blocked_seconds} s.")
        else:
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
                failures, cooldown = record_login_failure(client_key, account_key if row and row["active"] else None)
                log_security_event("auth_failure", get_login_client_ip(), account=get_login_account_key(username) or "-", detail="password")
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
            "SELECT s.last_activity,u.id,u.username,u.active,u.idle_timeout_minutes,u.dashboard_viewer,u.dashboard_viewer_no_idle_expiration FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.session_hash=%s",
            (token_hash,),
        ).fetchone()
    if not row:
        release_session_locks(str(DB_PATH), token_hash)
        st.session_state.pop("user", None)
        st.session_state.pop("auth_session_token", None)
        st.session_state["flash_message"] = "A sessão foi invalidada. Entre novamente."
        st.rerun()
    timeout_minutes = int(row["idle_timeout_minutes"] or 15)
    no_idle_expiration = bool(row["dashboard_viewer"] and row["dashboard_viewer_no_idle_expiration"])
    if not row["active"] or (not no_idle_expiration and time.time() - float(row["last_activity"]) >= timeout_minutes * 60):
        release_session_locks(str(DB_PATH), token_hash)
        with db() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE session_hash=%s", (token_hash,))
        if row["active"]:
            audit_event("SESSION_IDLE_TIMEOUT", "user", row["id"], {"idle_timeout_minutes": timeout_minutes}, actor={"id": row["id"], "username": row["username"]})
        remove_auth_cookie(auth_cookie_controller)
        st.session_state.pop("user", None)
        st.session_state.pop("auth_session_token", None)
        st.session_state["flash_message"] = "Sua sessão foi encerrada após atingir o limite de inatividade. Entre novamente."
        st.rerun()
    # Non-expiring dashboard sessions already receive a long-lived cookie at login.
    # Rewriting it from this 10-second fragment can refresh the cookie component and
    # trigger visible layout jumps in the viewer interface.
    if expire_abandoned_edit_lock_if_needed():
        st.rerun()


get_fernet()
configure_session_logger()
init_db()
_SCA_CATALOG_BOOTSTRAPPED = globals().get("_SCA_CATALOG_BOOTSTRAPPED", False)
if not _SCA_CATALOG_BOOTSTRAPPED:
    try:
        import sca_catalog_store as _sca_catalog_store
        import security_sca as _security_sca_boot
        with db() as _sca_conn:
            _security_sca_boot.ensure_sca_host_settings(_sca_conn)
            _sca_boot_settings = _security_sca_boot.load_sca_settings(_sca_conn, get_fernet())
            _sca_catalog_store.sync_builtin_profiles(
                _sca_conn, auto_approve=bool(_sca_boot_settings.get("auto_approve_builtin")))
        _SCA_CATALOG_BOOTSTRAPPED = True
    except Exception:
        import logging as _sca_logging
        _sca_logging.getLogger("synapse_sca").warning("sca_catalog_bootstrap_failed", exc_info=True)
if os.getenv("SYNAPSE_TICKET_WORKER_MANAGED") != "1" and os.getenv("SYNAPSE_DISABLE_INLINE_TICKET_WORKER") != "1":
    start_background_worker(DB_PATH)
if os.getenv("SYNAPSE_PREDICTIVE_WORKER_MANAGED") != "1" and os.getenv("SYNAPSE_DISABLE_INLINE_PREDICTIVE_WORKER") != "1":
    start_predictive_worker(DB_PATH)
auth_cookie_controller = HttpOnlyAuthCookieController(key=AUTH_COOKIE_CONTROLLER_KEY)
logged_user = current_user()
if logged_user:
    saved_mode, saved_palette = load_interface_preferences(logged_user["id"])
    # The database is authoritative across pages, fragments, browser tabs, and reruns.
    # Widget callbacks persist changes before the next script execution.
    mode, palette = saved_mode, saved_palette
    st.session_state["ui_theme_mode_control"] = mode
    st.session_state["ui_palette_control"] = palette
else:
    mode, palette = "Escuro", "Azul ártico"
apply_interface_theme(mode, palette)
active_theme_colors = INTERFACE_PALETTES[mode][palette]
public_proposal_token = st.query_params.get("proposal_accept", "")
if public_proposal_token:
    render_public_acceptance_page(st, db, public_proposal_token, now, audit_event)
    st.stop()
# Normalize Material icon ligature text even on the login and MFA screens. This
# pre-authentication pass never calls the session activity gateway.
install_session_activity_monitor(enable_activity=False)
set_login(auth_cookie_controller)
if current_user():
    monitor_idle_session()
    expire_abandoned_edit_lock_if_needed()
    if get_system_control()["maintenance_enabled"] and not is_admin():
        st.warning("O Synapse Admin está em manutenção. Tente novamente mais tarde.")
        st.stop()

if not is_dashboard_viewer():
    st.title("Synapse Admin")
    st.caption("Administração centralizada de clientes, máquinas, sistemas, serviços e acessos.")
if not is_dashboard_viewer() and st.session_state.get("edit_lock_timeout_notice"):
    st.info(st.session_state.pop("edit_lock_timeout_notice"))
active_edit_meta_banner = st.session_state.get("active_record_edit_meta")
if current_user() and not is_dashboard_viewer() and st.session_state.get("active_record_edit") is not None and isinstance(active_edit_meta_banner, dict):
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
if active_user_for_alerts and not is_dashboard_viewer():
    if can_receive_payment_alerts():
        refresh_payment_notifications_throttled(active_user_for_alerts["id"])
    unread_alerts = get_user_notifications(active_user_for_alerts["id"], unread_only=True)
    _, alert_column = st.columns([9, 1])
    with alert_column:
        with st.popover(str(len(unread_alerts)), icon=":material/notifications:", key="user_notifications_popover", help="Abrir alertas disponíveis para sua conta"):
            st.markdown("**Alertas**")
            if not unread_alerts:
                st.caption("Nenhum alerta pendente.")
            for alert in unread_alerts:
                with st.container(border=True):
                    st.write(f"**{alert['title']}**")
                    st.caption(alert["body"])
                    st.caption(f"Data e hora do sistema: {format_server_datetime(alert.get('created_at'))}")
            if unread_alerts and st.button("Marcar alertas como lidos", key="mark_payment_alerts_read", width="stretch"):
                mark_user_notifications_read(active_user_for_alerts["id"])
                st.rerun()
with st.sidebar:
    st.subheader("Painel")
    user = current_user()
    visible_role = "Visualizador de painéis" if is_dashboard_viewer(user) else user["role"]
    st.caption(f"{user['full_name']} · {visible_role}")
    st.divider()
    if is_dashboard_viewer():
        allowed_pages = [NAV_MONITORING, NAV_LICENSES]
        groups = {MENU_GROUP_CRM: [], MENU_GROUP_SETTINGS: []}
    elif is_admin():
        allowed_pages = [NAV_OVERVIEW, NAV_MONITORING, NAV_CLIENTS_VIEW, NAV_CLIENTS_CREATE, NAV_MACHINES_VIEW, NAV_MACHINES_CREATE, NAV_ACCESSES_CREATE, NAV_ACCESSES_VIEW, NAV_REPORTS, NAV_CRM, NAV_PROPOSALS, NAV_COMPANY, NAV_LICENSES, NAV_HTTPS_CERT, NAV_USERS, NAV_AUDIT, NAV_BACKUP, NAV_RECREATE_DB, NAV_EMAIL, NAV_EMAIL_TICKETS, NAV_TELEGRAM, NAV_TICKET_ALERTS]
        groups = {
            MENU_GROUP_CLIENTS: [],
            MENU_GROUP_MACHINES: [],
            MENU_GROUP_ACCESSES: [],
        }
    else:
        allowed_pages = [NAV_OVERVIEW, NAV_LICENSES]
        groups = {}
        for module, group_code, view_code, create_code in (
            ("clients", MENU_GROUP_CLIENTS, NAV_CLIENTS_VIEW, NAV_CLIENTS_CREATE),
            ("machines", MENU_GROUP_MACHINES, NAV_MACHINES_VIEW, NAV_MACHINES_CREATE),
            ("accesses", MENU_GROUP_ACCESSES, NAV_ACCESSES_VIEW, NAV_ACCESSES_CREATE),
        ):
            level = module_access_level(module)
            if level == "none":
                continue
            if level == "edit":
                allowed_pages.append(create_code)
            allowed_pages.append(view_code)
            # Máquinas e Acessos mantêm rotas internas de formulário, mas
            # aparecem como uma única entrada no menu lateral.
            groups.setdefault(group_code, [])
        if can_access_reports(): allowed_pages.append(NAV_REPORTS)
    if can_access_module("monitoring"): allowed_pages.append(NAV_MONITORING)
    if can_access_finance(): allowed_pages.append(NAV_FINANCE)
    if can_access_module("crm") or can_access_module("proposals"):
        allowed_pages.append(NAV_CRM)
    if can_access_tickets(): allowed_pages.append(NAV_TICKETS)
    if is_admin(): allowed_pages.extend([NAV_COMPANY, NAV_HTTPS_CERT, NAV_USERS, NAV_AUDIT, NAV_BACKUP, NAV_EMAIL, NAV_EMAIL_TICKETS, NAV_TICKET_FIELDS, NAV_TELEGRAM, NAV_TICKET_ALERTS])
    page_fallback = NAV_MONITORING if is_dashboard_viewer() else NAV_OVERVIEW
    # Sessões abertas antes da separação valor × rótulo gravavam o texto da tela.
    st.session_state.current_page = nav_code(st.session_state.get("current_page"), page_fallback)
    if st.session_state.current_page == NAV_PROPOSALS:
        st.session_state.current_page = NAV_CRM
    if st.session_state.current_page not in allowed_pages: st.session_state.current_page = page_fallback

    groups[MENU_GROUP_CRM] = []
    groups[MENU_GROUP_SETTINGS] = []
    if is_admin():
        groups[MENU_GROUP_SETTINGS].extend([
            ("Minha Empresa", NAV_COMPANY),
            ("Usuários", NAV_USERS),
            ("Certificados HTTPS", NAV_HTTPS_CERT),
            ("Auditoria", NAV_AUDIT),
            ("Email do sistema", NAV_EMAIL),
            ("Chamados por Email", NAV_EMAIL_TICKETS),
            ("Campos e respostas dos Chamados", NAV_TICKET_FIELDS),
            ("Configuração do Telegram", NAV_TELEGRAM),
            ("Notificações internas dos Chamados", NAV_TICKET_ALERTS),
            ("Backup e Restauração", NAV_BACKUP),
            ("Licenças", NAV_LICENSES),
        ])
    else:
        # Operador e visualizador: em Configurações apenas Personalizar Interface e Licenças.
        groups[MENU_GROUP_SETTINGS].append(("Licenças", NAV_LICENSES))

    if not is_dashboard_viewer() and st.button("Visão Geral", key="menu_overview", width="stretch", type="primary" if st.session_state.current_page == NAV_OVERVIEW else "secondary"):
        st.session_state.current_page = NAV_OVERVIEW; st.session_state.open_menu = None; st.rerun()
    if "open_menu" not in st.session_state:
        st.session_state.open_menu = None
    st.session_state.open_menu = menu_group_code(st.session_state.open_menu)
    valid_groups = {code for code, children in groups.items() if children}
    if st.session_state.open_menu is not None and st.session_state.open_menu not in valid_groups:
        active = st.session_state.current_page
        page_groups = {
            NAV_CLIENTS_CREATE: MENU_GROUP_CLIENTS, NAV_CLIENTS_VIEW: MENU_GROUP_CLIENTS,
            NAV_MACHINES_CREATE: MENU_GROUP_MACHINES, NAV_MACHINES_VIEW: MENU_GROUP_MACHINES,
            NAV_ACCESSES_CREATE: MENU_GROUP_ACCESSES, NAV_ACCESSES_VIEW: MENU_GROUP_ACCESSES,
        }
        st.session_state.open_menu = (
            None if active == NAV_CRM else
            MENU_GROUP_SETTINGS if active in (NAV_LICENSES, NAV_HTTPS_CERT, NAV_USERS, NAV_AUDIT, NAV_BACKUP, NAV_EMAIL_TICKETS, NAV_TICKET_FIELDS, NAV_TELEGRAM, NAV_TICKET_ALERTS, NAV_EMAIL, NAV_COMPANY) and is_admin() else
            page_groups.get(active)
        )
    for group_code in (MENU_GROUP_CLIENTS, MENU_GROUP_MACHINES, MENU_GROUP_ACCESSES):
        group_name = MENU_GROUP_LABELS[group_code]
        child_pages = groups.get(group_code, [])
        if not child_pages:
            module_key, module_page, internal_page = {
                MENU_GROUP_CLIENTS: ("clients", NAV_CLIENTS_VIEW, NAV_CLIENTS_CREATE),
                MENU_GROUP_MACHINES: ("machines", NAV_MACHINES_VIEW, NAV_MACHINES_CREATE),
                MENU_GROUP_ACCESSES: ("accesses", NAV_ACCESSES_VIEW, NAV_ACCESSES_CREATE),
            }[group_code]
            if can_access_module(module_key) and st.button(group_name, key=f"menu_single_{module_key}", width="stretch", type="primary" if st.session_state.current_page in (module_page, internal_page) else "secondary"):
                st.session_state.current_page = module_page
                st.session_state.open_menu = None
                st.session_state.pop("selected_client_view_id", None)
                st.session_state.pop("selected_machine_view_id", None)
                st.session_state.pop("selected_access_view_id", None)
                st.rerun()
            continue
        expanded = st.session_state.open_menu == group_code
        if st.button(group_name, key=f"toggle_group_{group_code}", width="stretch", type="primary" if any(st.session_state.current_page == route for _, route in child_pages) else "secondary"):
            st.session_state.open_menu = None if expanded else group_code; st.rerun()
        if expanded:
            for child_label, child_page in child_pages:
                if st.button(f"↳ {child_label}", key=f"menu_{child_page}", width="stretch", type="primary" if st.session_state.current_page == child_page else "secondary"):
                    st.session_state.current_page = child_page; st.session_state.open_menu = group_code; st.rerun()
    if NAV_TICKETS in allowed_pages and st.button("Chamados", key="menu_tickets", width="stretch", type="primary" if st.session_state.current_page == NAV_TICKETS else "secondary"):
        st.session_state.current_page = NAV_TICKETS; st.session_state.open_menu = None; st.rerun()
    if NAV_MONITORING in allowed_pages:
        if st.button("Monitoração", key="menu_monitoring", width="stretch", type="primary" if st.session_state.current_page == NAV_MONITORING else "secondary"):
            st.session_state.current_page = NAV_MONITORING; st.session_state.open_menu = None; st.rerun()
    if NAV_CRM in allowed_pages and st.button("CRM", key="menu_crm", width="stretch", type="primary" if st.session_state.current_page == NAV_CRM else "secondary"):
        st.session_state.current_page = NAV_CRM; st.session_state.open_menu = None; st.rerun()
    if NAV_FINANCE in allowed_pages and st.button("Financeiro", key="menu_finance", width="stretch", type="primary" if st.session_state.current_page == NAV_FINANCE else "secondary"):
        st.session_state.current_page = NAV_FINANCE; st.session_state.open_menu = None; st.rerun()
    if NAV_REPORTS in allowed_pages:
        if st.button("Relatórios", key="menu_reports", width="stretch", type="primary" if st.session_state.current_page == NAV_REPORTS else "secondary"):
            st.session_state.current_page = NAV_REPORTS; st.session_state.open_menu = None; st.rerun()
    settings_children = groups[MENU_GROUP_SETTINGS]
    if settings_children:
        config_expanded = st.session_state.open_menu == MENU_GROUP_SETTINGS
        if st.button("Configurações", key="toggle_group_settings", width="stretch", type="primary" if st.session_state.current_page in [route for _, route in settings_children] else "secondary"):
            st.session_state.open_menu = None if config_expanded else MENU_GROUP_SETTINGS; st.rerun()
        if config_expanded:
            for child_label, child_page in settings_children[:-1]:
                if st.button(f"↳ {child_label}", key=f"menu_settings_{child_page}", width="stretch", type="primary" if st.session_state.current_page == child_page else "secondary"):
                    st.session_state.current_page = child_page; st.session_state.open_menu = MENU_GROUP_SETTINGS; st.rerun()
            if st.button("↳ Personalizar Interface", key="toggle_interface_customization", width="stretch"):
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
            child_label, child_page = settings_children[-1]
            if st.button(f"↳ {child_label}", key=f"menu_settings_{child_page}", width="stretch", type="primary" if st.session_state.current_page == child_page else "secondary"):
                st.session_state.current_page = child_page; st.session_state.open_menu = MENU_GROUP_SETTINGS; st.rerun()
    if st.button("Sair", key="sidebar_logout", width="stretch"):
        audit_event("LOGOUT", "user", user["id"])
        token = st.session_state.get("auth_session_token")
        if token:
            release_session_locks(str(DB_PATH), auth_session_hash(token))
            with db() as conn: conn.execute("DELETE FROM auth_sessions WHERE session_hash=%s", (auth_session_hash(token),))
        remove_auth_cookie(auth_cookie_controller); st.session_state.clear(); st.rerun()
page = nav_code(st.session_state.current_page, page_fallback)  # sessões antigas gravavam o texto da tela
st.session_state.current_page = page
if st.session_state.get("last_audited_page") != page:
    audit_event("VIEW_PAGE", "page", nav_label(page))
    st.session_state.last_audited_page = page

class _MainPageFragmentStreamlitProxy:
    def __init__(self, streamlit_module):
        self._streamlit_module = streamlit_module

    def __getattr__(self, name):
        return getattr(self._streamlit_module, name)

    def rerun(self, *, scope=None):
        return self._streamlit_module.rerun(scope=scope or "fragment")


@st.fragment(key="main_page_content")
def _render_main_page_content():
    page = nav_code(st.session_state.get("current_page"), page_fallback)
    clients = get_clients()
    client_map = client_selector_options(clients)
    fragment_st = _MainPageFragmentStreamlitProxy(st)
    if page == NAV_LICENSES:
        st.title("Licenças")
        st.caption("Informações sobre a licença do Synapse Admin e o código-fonte correspondente.")
        render_source_offer(st)
    elif page == NAV_CRM:
        active_user = current_user()
        crm_allowed = can_access_module("crm")
        with db() as conn:
            proposals_allowed = proposals_user_can_view(conn, int(active_user["id"]))
        available_crm_tabs = []
        if crm_allowed:
            available_crm_tabs.append("Oportunidades")
        if proposals_allowed:
            available_crm_tabs.append("Propostas")
        if not available_crm_tabs:
            st.error("Seu perfil não está autorizado a acessar Oportunidades nem Propostas do CRM.")
        elif len(available_crm_tabs) == 1:
            crm_tabs = [st.container()]
        else:
            crm_tabs = st.tabs(available_crm_tabs)
        for tab_label, tab_container in zip(available_crm_tabs, crm_tabs):
            with tab_container:
                if tab_label == "Oportunidades":
                    render_crm_page(fragment_st, db, active_user, clients, company_label, audit_event, now, format_brl)
                else:
                    try:
                        proposal_smtp_config = system_smtp_config()
                    except RuntimeError as exc:
                        proposal_smtp_config = {}
                        st.error(str(exc))
                    render_proposals_page(fragment_st, db, active_user, clients, company_label, audit_event, now, proposal_smtp_config, PUBLIC_APP_URL, send_configured_email)
    elif page == NAV_MONITORING:
        if not can_access_module("monitoring"):
            st.error("Seu perfil não está autorizado a acessar o módulo Monitoração.")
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
            fragment_st, db, DB_PATH, current_user(), clients, company_label, get_fernet, audit_event, now,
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
            dashboard_viewer=is_dashboard_viewer(),
        )
    elif page == NAV_FINANCE:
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
                        client_choices = dict(client_map.items())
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
                                if not is_client_allowed(conn, current_user(), chosen_client_id):
                                    st.error("O cliente não está autorizado para esta conta.")
                                    st.stop()
                                cli = conn.execute("SELECT * FROM clients WHERE id=%s", (chosen_client_id,)).fetchone()
                                if not cli:
                                    st.error("O cliente selecionado não existe mais.")
                                    st.stop()
                                recipient_name = (cli["invoice_name"] or cli["company"] or cli["name"]).strip()
                                recipient_document = cli["invoice_document"] or cli["document_number"]
                                recipient_email = cli["invoice_email"] or cli["email"]
                                municipal = cli["invoice_municipal_registration"] or ""
                                service_code = cli["invoice_service_code"] or ""
                                selected_payment_method = inv_payment_method or (cli["payment_type"] if cli["payment_type"] in payment_methods else "")
                                invoice_row = conn.execute("""INSERT INTO financial_invoices(client_id,invoice_type,description,amount_cents,due_date,competence_month,status,recipient_name,recipient_document,recipient_email,recipient_municipal_registration,service_code,payment_method,created_at,created_by,updated_at)
                                    VALUES(%s,%s,%s,%s,%s,%s,'Rascunho',%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""", (chosen_client_id, inv_type, inv_description.strip(), money_to_cents(inv_amount), inv_due.isoformat(), inv_competence.strip(), recipient_name, encrypt_financial_value(recipient_document), recipient_email, municipal, service_code, selected_payment_method, now(), current_user()["username"], now())).fetchone()
                            audit_event("CREATE_FINANCIAL_DRAFT", "financial_invoice", invoice_row["id"], {"client_id": chosen_client_id, "type": inv_type, "amount_cents": money_to_cents(inv_amount), "due_date": inv_due.isoformat(), "payment_method": selected_payment_method})
                            st.success("Rascunho salvo. Os dados fiscais usam os campos de emissão do cliente e recorrem aos dados principais quando necessário.")
                            st.rerun(scope="fragment")
                else:
                    st.caption("Somente usuários com acesso completo podem criar faturas ou NFS-e.")

            with invoice_view_tab:
                st.markdown("#### Faturas e NFS-e cadastradas")
                if not invoices:
                    st.info("Nenhuma fatura ou NFS-e cadastrada.")
                for inv in invoices:
                    label = f"#{inv['id']} · {inv['company'] or inv['name']} · {inv['invoice_type']} · {currency_symbol()} {money_from_cents(inv['amount_cents']):.2f} · vence {display_date(inv['due_date'])} · {inv['status']}"
                    with st.expander(label):
                        st.write(inv["description"] or "Sem descrição")
                        st.caption(f"Cliente: {inv['company'] or inv['name']} · Forma de pagamento: {inv['payment_method'] or '—'}")
                        st.caption(f"Tomador: {inv['recipient_name']} · Documento: {format_document(decrypt_financial_value(inv['recipient_document'])) or '—'} · E-mail: {inv['recipient_email'] or '—'}")
                        if inv["invoice_type"] == "NFS-e":
                            st.caption(f"Inscrição municipal: {inv['recipient_municipal_registration'] or '—'} · Código do serviço: {inv['service_code'] or '—'}")
                            st.info("Preparação manual: confira prestador, município, regime tributário, serviço, alíquota e demais campos no portal fiscal. O aplicativo não transmite nem emite NFS-e.")
                        with db() as conn:
                            reconciled = conn.execute("SELECT COALESCE(SUM(amount_cents),0) FROM financial_reconciliations WHERE invoice_id=%s", (inv["id"],)).fetchone()[0]
                        st.caption(f"Valor conciliado com o extrato: {currency_symbol()} {money_from_cents(reconciled):.2f} · saldo da fatura: R$ {money_from_cents(max(0, inv['amount_cents']-reconciled)):.2f}")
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
                    invoice_choices = {f"#{inv['id']} · {inv['company'] or inv['name']} · {inv['invoice_type']} · {currency_symbol()} {money_from_cents(inv['amount_cents']):.2f} · {inv['status']}": inv["id"] for inv in invoices}
                    selected_invoice_label = st.selectbox("Selecione um registro", list(invoice_choices), key="fin_invoice_manage_select")
                    selected_invoice_id = invoice_choices[selected_invoice_label]
                    inv = next(row for row in invoices if row["id"] == selected_invoice_id)
                    invoice_edit_target = ("financial_invoice", inv["id"])
                    if active_edit != invoice_edit_target:
                        if st.button("Editar fatura/NFS-e", key=f"open_edit_invoice_{inv['id']}", disabled=active_edit is not None):
                            if acquire_ui_record_lock("financial_invoice", inv["id"]):
                                st.session_state["active_record_edit"] = invoice_edit_target
                                st.rerun(scope="fragment")
                        if active_edit is not None:
                            st.caption("Finalize ou cancele a edição atual antes de editar outra fatura/NFS-e.")
                    else:
                        if st.button("Cancelar edição da fatura", key=f"cancel_edit_invoice_{inv['id']}"):
                            release_ui_record_lock("financial_invoice", inv["id"])
                            st.session_state.pop("active_record_edit", None)
                            st.rerun(scope="fragment")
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
                                already_applied = conn.execute("SELECT COALESCE(SUM(amount_cents),0) FROM financial_reconciliations WHERE invoice_id=%s", (inv["id"],)).fetchone()[0]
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
                                fresh_invoice = conn.execute("SELECT client_id FROM financial_invoices WHERE id=%s", (inv["id"],)).fetchone()
                                if not fresh_invoice or not is_client_allowed(conn, current_user(), fresh_invoice["client_id"]):
                                    st.error("A fatura não está autorizada para esta conta.")
                                    st.stop()
                                conn.execute("UPDATE financial_invoices SET description=%s,amount_cents=%s,due_date=%s,payment_method=%s,status=%s,updated_at=%s WHERE id=%s", (edit_description.strip(), cents, edit_due.isoformat(), edit_payment, edit_status, now(), inv["id"]))
                            audit_event("UPDATE_FINANCIAL_INVOICE", "financial_invoice", inv["id"], {"amount_cents": cents, "due_date": edit_due.isoformat(), "status": edit_status, "payment_method": edit_payment})
                            release_ui_record_lock("financial_invoice", inv["id"])
                            st.session_state.pop("active_record_edit", None)
                            st.success("Fatura atualizada.")
                            st.rerun(scope="fragment")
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
                                fresh_invoice = conn.execute("SELECT client_id FROM financial_invoices WHERE id=%s", (inv["id"],)).fetchone()
                                if not fresh_invoice or not is_client_allowed(conn, current_user(), fresh_invoice["client_id"]):
                                    st.error("A fatura não está autorizada para esta conta.")
                                    st.stop()
                                conn.execute("UPDATE financial_invoices SET bank_provider=%s,bank_reference=%s,charge_url=%s,barcode=%s,pix_copy_paste=%s,updated_at=%s WHERE id=%s", (provider, encrypt_financial_value(charge_reference.strip()[:300]), encrypt_financial_value(charge_url.strip()[:2000]), encrypt_financial_value(barcode.strip()[:500]), encrypt_financial_value(pix_copy.strip()[:2000]), now(), inv["id"]))
                            audit_event("UPDATE_CHARGE_TRACKING", "financial_invoice", inv["id"], {"provider": provider})
                            release_ui_record_lock("financial_invoice", inv["id"])
                            st.session_state.pop("active_record_edit", None)
                            st.success("Dados de acompanhamento salvos; não houve transmissão ao banco.")
                            st.rerun(scope="fragment")
                        with db() as conn:
                            invoice_reconciliations = conn.execute("SELECT COUNT(*) FROM financial_reconciliations WHERE invoice_id=%s", (inv["id"],)).fetchone()[0]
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
                                    current_invoice = conn.execute("SELECT id,client_id,invoice_type,amount_cents,status FROM financial_invoices WHERE id=%s", (inv["id"],)).fetchone()
                                    linked_count = conn.execute("SELECT COUNT(*) FROM financial_reconciliations WHERE invoice_id=%s", (inv["id"],)).fetchone()[0]
                                    if not current_invoice:
                                        st.error("O registro já não existe. Atualize a página.")
                                    elif not is_client_allowed(conn, current_user(), current_invoice["client_id"]):
                                        st.error("A fatura não está autorizada para esta conta.")
                                    elif linked_count:
                                        st.error("Exclusão bloqueada: desfaça primeiro as conciliações para preservar o histórico financeiro.")
                                    else:
                                        conn.execute("DELETE FROM financial_invoices WHERE id=%s", (inv["id"],))
                                        audit_event("DELETE_FINANCIAL_INVOICE", "financial_invoice", inv["id"], {"client_id": current_invoice["client_id"], "invoice_type": current_invoice["invoice_type"], "amount_cents": current_invoice["amount_cents"], "status": current_invoice["status"]}, connection=conn)
                                        invoice_deleted = True
                                if invoice_deleted:
                                    release_ui_record_lock("financial_invoice", inv["id"])
                                    st.session_state.pop("active_record_edit", None)
                                    st.success("Fatura/NFS-e excluída e ação registrada na auditoria.")
                                    st.rerun(scope="fragment")
        with finance_tabs[1]:
            st.markdown("#### Contratos cadastrados")
            reveal_contract_values = st.checkbox("Mostrar valores de mensalidades", value=False, key="reveal_financial_contract_values")
            contract_rows = [{"Cliente": company_label(client), "Contrato": client["contract_type"] or "—", "Vencimento": display_date(client["contract_expiration"]) or "—", "Mensalidade (R$)": format_brl(client["monthly_fee"]) if reveal_contract_values else "•••••• (oculto)", "Vencimento mensal": f"Dia {int(client['invoice_due_day']):02d}" if client["invoice_due_day"] else "—", "Pagamento": client["payment_type"] or "—", "Dados fiscais": client["invoice_name"] or client["company"] or client["name"]} for client in clients if client["contract_type"] or client["contract_expiration"] or client["monthly_fee"]]
            st.dataframe(contract_rows, width="stretch", hide_index=True)
            if finance_can_edit:
                active_edit = st.session_state.get("active_record_edit")
                contract_options = dict(client_map.items())
                contract_client_label = st.selectbox("Cliente", ["Selecione um cliente", *contract_options], key="finance_contract_client")
                contract_client_id = contract_options.get(contract_client_label)
                if contract_client_id:
                    contract_edit_target = ("finance_contract", contract_client_id)
                    if active_edit != contract_edit_target:
                        if st.button("Editar contrato", key=f"open_edit_contract_{contract_client_id}", disabled=active_edit is not None):
                            if acquire_ui_record_lock("client", contract_client_id):
                                st.session_state["active_record_edit"] = contract_edit_target
                                st.rerun(scope="fragment")
                        if active_edit is not None:
                            st.caption("Finalize ou cancele a edição atual antes de editar este contrato.")
                    else:
                        if st.button("Cancelar edição do contrato", key=f"cancel_edit_contract_{contract_client_id}"):
                            release_ui_record_lock("client", contract_client_id)
                            st.session_state.pop("active_record_edit", None)
                            st.rerun(scope="fragment")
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
                                if not is_client_allowed(conn, current_user(), contract_client_id):
                                    st.error("O cliente não está autorizado para esta conta.")
                                    st.stop()
                                conn.execute("UPDATE clients SET contract_type=%s,contract_expiration=%s,monthly_fee=%s WHERE id=%s", (contract_type_value.strip(), contract_expiration_value.isoformat(), contract_monthly_fee, contract_client_id))
                            audit_event("UPDATE_CLIENT_CONTRACT", "client", contract_client_id, {"contract_type": contract_type_value.strip(), "contract_expiration": contract_expiration_value.isoformat(), "monthly_fee": contract_monthly_fee})
                            release_ui_record_lock("client", contract_client_id)
                            st.session_state.pop("active_record_edit", None)
                            st.success("Contrato atualizado.")
                            st.rerun(scope="fragment")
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
                        if selected_entry_client is None and current_user_allowed_client_ids(conn) is not None:
                            st.error("Selecione um cliente autorizado para registrar este lançamento.")
                            st.stop()
                        if selected_entry_client is not None and not is_client_allowed(conn, current_user(), selected_entry_client):
                            st.error("O cliente não está autorizado para esta conta.")
                            st.stop()
                        entry_row = conn.execute("INSERT INTO financial_entries(client_id,entry_type,category,description,amount_cents,payment_method,entry_date,source,created_at,created_by) VALUES(%s,%s,%s,%s,%s,%s,%s,'Manual',%s,%s) RETURNING id", (selected_entry_client, entry_type, entry_category.strip(), entry_description.strip(), cents, entry_payment_method, entry_date.isoformat(), now(), current_user()["username"])).fetchone()
                    audit_event("CREATE_FINANCIAL_ENTRY", "financial_entry", entry_row["id"], {"type": entry_type, "amount_cents": cents, "date": entry_date.isoformat(), "source": "Manual", "payment_method": entry_payment_method})
                    st.success("Lançamento registrado.")
                    st.rerun(scope="fragment")
            else:
                st.caption("Somente usuários com acesso completo podem criar ou editar lançamentos.")
            with db() as conn:
                entry_scope, entry_scope_params = sql_client_filter("e.client_id", current_user_allowed_client_ids(conn))
                entry_where = f" WHERE {entry_scope}" if entry_scope else ""
                entries = conn.execute("SELECT e.id,e.client_id,e.entry_type,e.category,e.description,e.amount_cents,e.payment_method,e.entry_date,e.source,e.bank_provider,e.external_fitid,EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id) AS reconciled_as_target FROM financial_entries e" + entry_where + " ORDER BY e.entry_date DESC,e.id DESC LIMIT 500", entry_scope_params).fetchall()
                totals = conn.execute("SELECT COALESCE(SUM(CASE WHEN e.entry_type='Entrada' THEN e.amount_cents ELSE 0 END),0) AS incoming,COALESCE(SUM(CASE WHEN e.entry_type='Saída' THEN e.amount_cents ELSE 0 END),0) AS outgoing FROM financial_entries e WHERE NOT EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id)" + (f" AND {entry_scope}" if entry_scope else ""), entry_scope_params).fetchone()
            m1, m2, m3 = st.columns(3)
            m1.metric("Entradas", f"{currency_symbol()} {money_from_cents(totals['incoming']):,.2f}")
            m2.metric("Saídas", f"{currency_symbol()} {money_from_cents(totals['outgoing']):,.2f}")
            m3.metric("Saldo", f"{currency_symbol()} {money_from_cents(totals['incoming']-totals['outgoing']):,.2f}")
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
                    with st.expander(f"Editar lançamento manual #{entry['id']} · {entry['entry_type']} · {currency_symbol()} {money_from_cents(entry['amount_cents']):.2f}", expanded=active_edit == entry_edit_target):
                        if active_edit != entry_edit_target:
                            if st.button("Editar lançamento", key=f"open_edit_entry_{entry['id']}", disabled=active_edit is not None):
                                if acquire_ui_record_lock("financial_entry", entry["id"]):
                                    st.session_state["active_record_edit"] = entry_edit_target
                                    st.rerun(scope="fragment")
                            if active_edit is not None:
                                st.caption("Finalize ou cancele a edição atual antes de editar outro lançamento.")
                        else:
                            if st.button("Cancelar edição do lançamento", key=f"cancel_edit_entry_{entry['id']}"):
                                release_ui_record_lock("financial_entry", entry["id"])
                                st.session_state.pop("active_record_edit", None)
                                st.rerun(scope="fragment")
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
                                    fresh_entry = conn.execute("SELECT client_id FROM financial_entries WHERE id=%s AND source='Manual'", (entry["id"],)).fetchone()
                                    if not fresh_entry or not is_client_allowed(conn, current_user(), fresh_entry["client_id"]):
                                        st.error("O lançamento não está autorizado para esta conta.")
                                        st.stop()
                                    conn.execute("UPDATE financial_entries SET entry_type=%s,category=%s,description=%s,amount_cents=%s,entry_date=%s,payment_method=%s WHERE id=%s AND source='Manual'", (edit_type, edit_category.strip(), edit_description.strip(), cents, edit_date.isoformat(), edit_method, entry["id"]))
                                audit_event("UPDATE_FINANCIAL_ENTRY", "financial_entry", entry["id"], {"type": edit_type, "amount_cents": cents, "date": edit_date.isoformat(), "payment_method": edit_method})
                                release_ui_record_lock("financial_entry", entry["id"])
                                st.session_state.pop("active_record_edit", None)
                                st.rerun(scope="fragment")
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
                            ofx_scope, ofx_scope_params = sql_client_filter("client_id", current_user_allowed_client_ids(conn))
                            ofx_scope_sql = f" AND {ofx_scope}" if ofx_scope else ""
                            existing = {row[0] for row in conn.execute("SELECT external_fitid FROM financial_entries WHERE account_fingerprint=%s AND external_fitid IS NOT NULL" + ofx_scope_sql, [account_fingerprint, *ofx_scope_params]).fetchall()} if account_fingerprint else set()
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
                                if chosen_client is None and current_user_allowed_client_ids(conn) is not None:
                                    st.error("Selecione um cliente autorizado para importar estas transações.")
                                    st.stop()
                                if chosen_client is not None and not is_client_allowed(conn, current_user(), chosen_client):
                                    st.error("O cliente não está autorizado para esta conta.")
                                    st.stop()
                                for row in reviewed.to_dict("records"):
                                    if not row.get("Importar"):
                                        continue
                                    fitid = str(row["FITID"])
                                    duplicate = conn.execute("SELECT 1 FROM financial_entries WHERE account_fingerprint=%s AND external_fitid=%s", (account_fingerprint, fitid)).fetchone()
                                    if duplicate:
                                        continue
                                    cents = money_to_cents(row["Valor"])
                                    try:
                                        conn.execute("INSERT INTO financial_entries(client_id,entry_type,category,description,amount_cents,entry_date,source,bank_provider,account_fingerprint,external_fitid,created_at,created_by) VALUES(%s,%s,%s,%s,%s,%s,'OFX',%s,%s,%s,%s,%s)", (chosen_client, row["Tipo"], "Extrato bancário", str(row["Descrição"])[:500], cents, normalize_date(str(row["Data"])), bank_provider, account_fingerprint, fitid, now(), current_user()["username"]))
                                        imported += 1
                                    except IntegrityError:
                                        continue
                            audit_event("IMPORT_OFX", "financial_entry", details={"count": imported, "account_fingerprint_prefix": account_fingerprint[:12]})
                            st.success(f"{imported} lançamento(s) importado(s). FITIDs duplicados foram ignorados.")
                            st.rerun(scope="fragment")
                        if not account_fingerprint:
                            st.warning("Informe uma identificação de conta para habilitar a importação e a deduplicação.")
                    except (ValueError, UnicodeError) as exc:
                        st.error(str(exc))
        with finance_tabs[4]:
            st.markdown("#### Conciliar OFX com faturas ou lançamentos")
            st.caption("O vínculo registra uma conciliação sem criar outro lançamento de caixa. A transação bancária continua sendo o evento de caixa; o lançamento manual conciliado deixa de entrar no saldo.")
            with db() as conn:
                reconciliation_allowed_ids = current_user_allowed_client_ids(conn)
                bank_scope, bank_params = sql_client_filter("e.client_id", reconciliation_allowed_ids)
                bank_scope_sql = f" AND {bank_scope}" if bank_scope else ""
                unmatched_bank = conn.execute("SELECT e.* FROM financial_entries e LEFT JOIN financial_reconciliations r ON r.bank_entry_id=e.id WHERE e.source='OFX' AND r.id IS NULL" + bank_scope_sql + " ORDER BY e.entry_date,e.id LIMIT 500", bank_params).fetchall()
                if reconciliation_allowed_ids is None:
                    reconciled_rows = conn.execute("SELECT r.id,r.amount_cents,r.reconciled_at,r.invoice_id,r.target_entry_id,b.id AS bank_id,b.entry_type,b.description,b.entry_date FROM financial_reconciliations r JOIN financial_entries b ON b.id=r.bank_entry_id ORDER BY r.reconciled_at DESC LIMIT 200").fetchall()
                else:
                    invoice_scope, invoice_scope_params = sql_client_filter("i.client_id", reconciliation_allowed_ids)
                    target_scope, target_scope_params = sql_client_filter("t.client_id", reconciliation_allowed_ids)
                    bank_scope_r, bank_params_r = sql_client_filter("b.client_id", reconciliation_allowed_ids)
                    reconciled_rows = conn.execute("SELECT r.id,r.amount_cents,r.reconciled_at,r.invoice_id,r.target_entry_id,b.id AS bank_id,b.entry_type,b.description,b.entry_date FROM financial_reconciliations r JOIN financial_entries b ON b.id=r.bank_entry_id LEFT JOIN financial_entries t ON t.id=r.target_entry_id LEFT JOIN financial_invoices i ON i.id=r.invoice_id WHERE (r.invoice_id IS NULL OR " + invoice_scope + ") AND (r.target_entry_id IS NULL OR " + target_scope + ") AND " + bank_scope_r + " ORDER BY r.reconciled_at DESC LIMIT 200", [*invoice_scope_params, *target_scope_params, *bank_params_r]).fetchall()
            if not unmatched_bank:
                st.info("Não há transações OFX pendentes de conciliação.")
            for bank_row in unmatched_bank:
                with st.expander(f"OFX #{bank_row['id']} · {display_date(bank_row['entry_date'])} · {bank_row['entry_type']} · {currency_symbol()} {money_from_cents(bank_row['amount_cents']):.2f} · {bank_row['description'][:80]}"):
                    if finance_can_edit:
                        options = {"Não conciliar": None}
                        with db() as conn:
                            if bank_row["entry_type"] == "Entrada":
                                inv_match_scope, inv_match_params = sql_client_filter("i.client_id", current_user_allowed_client_ids(conn))
                                invoices_to_match = conn.execute("SELECT i.id,i.amount_cents,i.status,c.company,c.name,COALESCE((SELECT SUM(r.amount_cents) FROM financial_reconciliations r WHERE r.invoice_id=i.id),0) AS applied FROM financial_invoices i JOIN clients c ON c.id=i.client_id WHERE i.status<>'Cancelada'" + (f" AND {inv_match_scope}" if inv_match_scope else "") + " ORDER BY i.due_date,i.id", inv_match_params).fetchall()
                                for candidate in invoices_to_match:
                                    remaining = candidate["amount_cents"] - candidate["applied"]
                                    if remaining == bank_row["amount_cents"]:
                                        options[f"Fatura #{candidate['id']} · {candidate['company'] or candidate['name']} · saldo R$ {money_from_cents(remaining):.2f}"] = ("invoice", candidate["id"])
                            else:
                                target_scope, target_scope_params = sql_client_filter("e.client_id", current_user_allowed_client_ids(conn))
                                entries_to_match = conn.execute("SELECT e.id,e.entry_type,e.amount_cents,e.description,e.entry_date FROM financial_entries e WHERE e.source='Manual' AND e.entry_type=%s AND e.amount_cents=%s AND NOT EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id)" + (f" AND {target_scope}" if target_scope else "") + " ORDER BY e.entry_date DESC,e.id DESC LIMIT 100", [bank_row["entry_type"], bank_row["amount_cents"], *target_scope_params]).fetchall()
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
                                        current_bank = conn.execute("SELECT * FROM financial_entries WHERE id=%s AND source='OFX'", (bank_row["id"],)).fetchone()
                                        if not current_bank or not is_client_allowed(conn, current_user(), current_bank["client_id"]):
                                            st.error("A transação bancária não está autorizada para esta conta.")
                                            st.stop()
                                        already_linked = conn.execute("SELECT 1 FROM financial_reconciliations WHERE bank_entry_id=%s", (bank_row["id"],)).fetchone()
                                        if not current_bank or already_linked:
                                            raise ValueError("A transação OFX já foi conciliada ou não está disponível.")
                                        if target_kind == "invoice":
                                            target = conn.execute("SELECT client_id,amount_cents,status,COALESCE((SELECT SUM(amount_cents) FROM financial_reconciliations WHERE invoice_id=%s),0) AS applied FROM financial_invoices WHERE id=%s", (target_id,target_id)).fetchone()
                                            if not target or not is_client_allowed(conn, current_user(), target["client_id"]):
                                                st.error("A fatura não está autorizada para esta conta.")
                                                st.stop()
                                            if not target or target["status"] == "Cancelada" or target["amount_cents"]-target["applied"] != current_bank["amount_cents"] or current_bank["entry_type"] != "Entrada":
                                                raise ValueError("A fatura não corresponde ao valor disponível para conciliação.")
                                            conn.execute("INSERT INTO financial_reconciliations(bank_entry_id,invoice_id,target_entry_id,amount_cents,reconciled_at,reconciled_by) VALUES(%s,%s,NULL,%s,%s,%s)", (bank_row["id"],target_id,current_bank["amount_cents"],now(),current_user()["username"]))
                                        else:
                                            target = conn.execute("SELECT client_id,entry_type,amount_cents,source FROM financial_entries WHERE id=%s", (target_id,)).fetchone()
                                            if not target or not is_client_allowed(conn, current_user(), target["client_id"]):
                                                st.error("O lançamento alvo não está autorizado para esta conta.")
                                                st.stop()
                                            used = conn.execute("SELECT 1 FROM financial_reconciliations WHERE target_entry_id=%s", (target_id,)).fetchone()
                                            if not target or target["source"] != "Manual" or used or target["entry_type"] != current_bank["entry_type"] or target["amount_cents"] != current_bank["amount_cents"]:
                                                raise ValueError("O lançamento selecionado não corresponde à transação bancária.")
                                            conn.execute("INSERT INTO financial_reconciliations(bank_entry_id,invoice_id,target_entry_id,amount_cents,reconciled_at,reconciled_by) VALUES(%s,NULL,%s,%s,%s,%s)", (bank_row["id"],target_id,current_bank["amount_cents"],now(),current_user()["username"]))
                                    audit_event("RECONCILE_OFX", "financial_entry", bank_row["id"], {"target_type": target_kind, "target_id": target_id, "amount_cents": current_bank["amount_cents"]})
                                    st.success("Transação conciliada.")
                                    st.rerun(scope="fragment")
                                except (ValueError, IntegrityError) as exc:
                                    st.error(str(exc) or "A transação já foi conciliada.")
                    else:
                        st.caption("Somente usuários com acesso completo podem conciliar transações.")
            st.markdown("#### Conciliações registradas")
            if not reconciled_rows:
                st.info("Nenhuma conciliação registrada.")
            for reconciliation in reconciled_rows:
                target_label = f"fatura #{reconciliation['invoice_id']}" if reconciliation["invoice_id"] else f"lançamento #{reconciliation['target_entry_id']}"
                st.write(f"OFX #{reconciliation['bank_id']} → {target_label} · {currency_symbol()} {money_from_cents(reconciliation['amount_cents']):.2f} · {display_date(reconciliation['reconciled_at'][:10])}")
                if finance_can_edit and st.button("Desfazer conciliação", key=f"undo_reconciliation_{reconciliation['id']}"):
                    if not can_edit_finance():
                        st.error("A permissão de edição foi revogada. Recarregue a página.")
                        st.stop()
                    with db() as conn:
                        sides = conn.execute("SELECT b.client_id AS bank_client_id,i.client_id AS invoice_client_id,t.client_id AS target_client_id FROM financial_reconciliations r JOIN financial_entries b ON b.id=r.bank_entry_id LEFT JOIN financial_invoices i ON i.id=r.invoice_id LEFT JOIN financial_entries t ON t.id=r.target_entry_id WHERE r.id=%s", (reconciliation["id"],)).fetchone()
                        if not sides or not is_client_allowed(conn, current_user(), sides["bank_client_id"]) or (sides["invoice_client_id"] is not None and not is_client_allowed(conn, current_user(), sides["invoice_client_id"])) or (sides["target_client_id"] is not None and not is_client_allowed(conn, current_user(), sides["target_client_id"])):
                            st.error("A conciliação não está autorizada para esta conta.")
                            st.stop()
                        conn.execute("DELETE FROM financial_reconciliations WHERE id=%s", (reconciliation["id"],))
                    audit_event("UNRECONCILE_OFX", "financial_entry", reconciliation["bank_id"], {"reconciliation_id": reconciliation["id"], "amount_cents": reconciliation["amount_cents"]})
                    st.rerun(scope="fragment")
        with finance_tabs[5]:
            st.markdown("#### Formas de pagamento configuradas")
            with db() as conn:
                method_rows = conn.execute("SELECT id,name,active FROM financial_payment_methods ORDER BY name").fetchall()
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
                                method_row = conn.execute("INSERT INTO financial_payment_methods(name,active,created_at,created_by) VALUES(%s,1,%s,%s) RETURNING id", (clean_name,now(),current_user()["username"])).fetchone()
                            audit_event("CREATE_FINANCIAL_PAYMENT_METHOD", "financial_payment_method", method_row["id"], {"name": clean_name})
                            st.success("Forma de pagamento adicionada.")
                            st.rerun(scope="fragment")
                        except IntegrityError:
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
                            conn.execute("UPDATE financial_payment_methods SET active=0 WHERE name=%s", (method_to_disable,))
                        audit_event("DISABLE_FINANCIAL_PAYMENT_METHOD", "financial_payment_method", method_to_disable, {"name": method_to_disable})
                        st.success("Forma desativada. Registros existentes mantêm o valor salvo.")
                        st.rerun(scope="fragment")
                if inactive_methods:
                    with st.form("reactivate_financial_payment_method"):
                        method_to_reactivate = st.selectbox("Reativar forma de pagamento", [row["name"] for row in inactive_methods])
                        reactivate_method = st.form_submit_button("Reativar forma selecionada")
                    if reactivate_method:
                        if not can_edit_finance():
                            st.error("A permissão de edição foi revogada. Recarregue a página.")
                            st.stop()
                        with db() as conn:
                            conn.execute("UPDATE financial_payment_methods SET active=1 WHERE name=%s", (method_to_reactivate,))
                        audit_event("REACTIVATE_FINANCIAL_PAYMENT_METHOD", "financial_payment_method", method_to_reactivate, {"name": method_to_reactivate})
                        st.success("Forma reativada.")
                        st.rerun(scope="fragment")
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
                                method_row = conn.execute("SELECT id,name FROM financial_payment_methods WHERE name=%s", (method_to_delete,)).fetchone()
                                if not method_row:
                                    st.error("A forma selecionada não existe mais no catálogo.")
                                    st.stop()
                                conn.execute("DELETE FROM financial_payment_methods WHERE id=%s", (method_row["id"],))
                            audit_event("DELETE_FINANCIAL_PAYMENT_METHOD", "financial_payment_method", method_row["id"], {"name": method_row["name"], "historical_values_preserved": True})
                            st.success("Forma removida do catálogo. Valores históricos em clientes, faturas e lançamentos foram preservados.")
                            st.rerun(scope="fragment")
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
                        entry_scope, entry_scope_params = sql_client_filter("e.client_id", current_user_allowed_client_ids(conn))
                        invoice_scope, invoice_scope_params = sql_client_filter("i.client_id", current_user_allowed_client_ids(conn))
                        entry_scope_sql = f" AND {entry_scope}" if entry_scope else ""
                        invoice_scope_sql = f" AND {invoice_scope}" if invoice_scope else ""
                        entry_totals = conn.execute("""SELECT
                            COALESCE(SUM(CASE WHEN e.entry_type='Entrada' THEN e.amount_cents ELSE 0 END),0) AS incoming,
                            COALESCE(SUM(CASE WHEN e.entry_type='Saída' THEN e.amount_cents ELSE 0 END),0) AS outgoing,
                            COUNT(*) AS total
                            FROM financial_entries e
                            WHERE e.entry_date>=%s AND e.entry_date<=%s
                            AND NOT EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id)""" + entry_scope_sql, [start_iso, end_iso, *entry_scope_params]).fetchone()
                        entry_rows = conn.execute("""SELECT e.entry_date,e.entry_type,e.category,e.description,e.amount_cents,e.payment_method,e.source,
                            COALESCE(NULLIF(c.company,''),c.name,'Sem cliente') AS client_name
                            FROM financial_entries e LEFT JOIN clients c ON c.id=e.client_id
                            WHERE e.entry_date>=%s AND e.entry_date<=%s
                            AND NOT EXISTS(SELECT 1 FROM financial_reconciliations r WHERE r.target_entry_id=e.id)""" + entry_scope_sql + " ORDER BY e.entry_date,e.id LIMIT 5001", [start_iso, end_iso, *entry_scope_params]).fetchall()
                        invoice_totals = conn.execute("""SELECT COUNT(*) AS total,COALESCE(SUM(i.amount_cents),0) AS amount_cents
                            FROM financial_invoices i WHERE i.due_date>=%s AND i.due_date<=%s AND i.status<>'Cancelada'""" + invoice_scope_sql, [start_iso, end_iso, *invoice_scope_params]).fetchone()
                        invoice_rows = conn.execute("""SELECT i.due_date,i.invoice_type,i.description,i.amount_cents,i.status,i.payment_method,
                            COALESCE(NULLIF(c.company,''),c.name) AS client_name
                            FROM financial_invoices i JOIN clients c ON c.id=i.client_id
                            WHERE i.due_date>=%s AND i.due_date<=%s AND i.status<>'Cancelada'""" + invoice_scope_sql + " ORDER BY i.due_date,i.id LIMIT 5001", [start_iso, end_iso, *invoice_scope_params]).fetchall()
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
                        f"Faturas/NFS-e não canceladas com vencimento no período (valor nominal, não representa saldo a receber): {invoice_total_count} · {format_brl(money_from_cents(invoice_totals['amount_cents']))}",
                    ]
                    pdf_sections = [
                        {"title": "Entradas e saídas", "headers": ["Data", "Cliente", "Tipo", "Categoria", "Descrição", "Valor", "Origem"], "rows": entry_lines, "description": f"Detalhamento limitado a {max_rows} linhas." if entries_truncated else ""},
                        {"title": "Faturas e NFS-e — valor nominal por vencimento (não representa saldo a receber)", "headers": ["Vencimento", "Cliente", "Tipo", "Descrição", "Valor", "Estado", "Pagamento"], "rows": invoice_lines, "description": f"Detalhamento limitado a {max_rows} linhas." if invoices_truncated else ""},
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
    elif page == NAV_TICKET_FIELDS:
        if not is_admin():
            st.error("A administração de campos e modelos está disponível somente para administradores.")
            st.stop()
        st.subheader("Campos encadeados e modelos de resposta")
        st.caption("Campos e opções são configurados separadamente da classificação automática de e-mails. Alterações de opções não alteram snapshots já gravados nos chamados.")
        _preset_summary = preset_summary()
        if st.session_state.get("ticket_preset_import_result"):
            st.session_state["ticket_preset_expander"] = True
            st.success(st.session_state.pop("ticket_preset_import_result"))
        with st.expander("Importar modelo de campos recomendado (Tipo de suporte › Sistema › Componente › Evento)", key="ticket_preset_expander"):
            st.write(
                "Cria a hierarquia de campos recomendada no documento *Recomendações para campos de chamados*: "
                f"**{_preset_summary['fields']} campos**, **{_preset_summary['roots']} tipos de suporte** "
                f"(TI, Comercial, Financeiro e Administrativo), **{_preset_summary['systems']} sistemas ou serviços** "
                f"e **{_preset_summary['options']} opções**, com a opção “Outro” no fim de cada ramo. "
                "Depois da importação os campos ficam como se tivessem sido criados manualmente: é possível renomear, "
                "reordenar, trocar a opção superior, desativar, adicionar ou remover campos e opções nas telas abaixo."
            )
            preset_tree_lines = []
            for _root, _systems in SUPPORT_TREE.items():
                for _system, _components in _systems.items():
                    for _component, _events in _components.items():
                        preset_tree_lines.append(f"- **{_root} › {_system} › {_component}**: " + " · ".join([*_events, "Outro"]))
            with st.expander("Ver a hierarquia que será criada"):
                st.markdown("\n".join(preset_tree_lines))
                st.markdown("**Campos independentes (sem dependência):** " + " · ".join(f"{name} ({', '.join(labels)})" for name, labels in INDEPENDENT_FIELDS))
            st.caption("A importação é idempotente: campos e opções que já existirem com o mesmo nome (e a mesma opção superior) são reaproveitados, não duplicados.")
            with st.form("ticket_custom_field_preset_import"):
                include_independent = st.checkbox("Incluir também os campos independentes (Tipo de ocorrência, Origem, Impacto, Urgência, Ambiente, Reincidente, Aguardando terceiro)", value=True)
                confirm_preset = st.checkbox("Confirmo importar o modelo recomendado")
                submit_preset = st.form_submit_button("Importar modelo de campos recomendado")
            if submit_preset:
                if not confirm_preset:
                    st.error("Marque a confirmação para importar o modelo.")
                else:
                    _preset_def = preset_definition()
                    if not include_independent:
                        _keep = {item["key"] for item in _preset_def["fields"] if not item["key"].startswith("independent-")}
                        _preset_def = {
                            "fields": [item for item in _preset_def["fields"] if item["key"] in _keep],
                            "options": [item for item in _preset_def["options"] if item["field_key"] in _keep],
                        }
                    try:
                        with db() as conn:
                            preset_result = import_ticket_field_preset(conn, _preset_def)
                        audit_event("IMPORT_TICKET_CUSTOM_FIELDS_PRESET", "ticket_custom_field", details={"include_independent": bool(include_independent), **preset_result})
                        st.session_state["ticket_preset_import_result"] = (
                            f"Modelo importado: {preset_result['fields_created']} campo(s) e {preset_result['options_created']} opção(ões) criados"
                            f"; {preset_result['fields_reused']} campo(s) e {preset_result['options_reused']} opção(ões) já existiam e foram reaproveitados."
                        )
                        st.rerun(scope="fragment")
                    except Exception:
                        st.error("Não foi possível importar o modelo. Nenhuma alteração foi mantida; verifique os campos existentes e tente novamente.")
        with db() as conn:
            custom_fields = conn.execute("SELECT id,name,parent_field_id,sort_order,required,enabled FROM ticket_custom_fields ORDER BY sort_order,id").fetchall()
            custom_options = conn.execute("SELECT id,field_id,label,value,parent_option_id,sort_order,enabled FROM ticket_custom_field_options ORDER BY field_id,parent_option_id,sort_order,id").fetchall()
            reply_templates = conn.execute("SELECT id,name,body,enabled FROM ticket_reply_templates ORDER BY name,id").fetchall()
        with st.expander("Adicionar campo de chamado", expanded=not custom_fields):
            parent_labels = {"Campo raiz (sem dependência)": None}
            parent_labels.update({f"{row['name']} (#{row['id']})": int(row["id"]) for row in custom_fields})
            if st.session_state.get("ticket_field_created_notice"):
                st.success(st.session_state.pop("ticket_field_created_notice"))
            _field_reset = st.session_state.pop("ticket_field_form_reset", False)
            if _field_reset or "ticket_field_name_input" not in st.session_state:
                st.session_state["ticket_field_name_input"] = ""
            if _field_reset or "ticket_field_order_input" not in st.session_state:
                st.session_state["ticket_field_order_input"] = int(len(custom_fields))
            with st.form("ticket_custom_field_create"):
                field_name_input = st.text_input("Nome do campo", max_chars=100, placeholder="Ex.: Tipo de ocorrência", key="ticket_field_name_input")
                parent_field_label = st.selectbox("Campo superior (opcional)", list(parent_labels))
                field_required_input = st.checkbox("Obrigatório ao abrir chamado", value=False)
                field_order_input = st.number_input("Ordem", min_value=0, max_value=10000, step=1, key="ticket_field_order_input")
                create_custom_field = st.form_submit_button("Criar campo")
            if create_custom_field:
                try:
                    clean_name = validate_field_name(field_name_input)
                    with db() as conn:
                        conn.execute("INSERT INTO ticket_custom_fields(name,parent_field_id,sort_order,required) VALUES(%s,%s,%s,%s)", (clean_name, parent_labels[parent_field_label], int(field_order_input), bool(field_required_input)))
                    audit_event("CREATE_TICKET_CUSTOM_FIELD", "ticket_custom_field", details={"name": clean_name, "parent_field_id": parent_labels[parent_field_label]})
                    st.session_state["ticket_field_form_reset"] = True
                    st.session_state["ticket_field_created_notice"] = f"Campo “{clean_name}” criado. Cadastre agora as opções em Opções dos campos."
                    st.rerun(scope="fragment")
                except ValueError as exc:
                    st.error(str(exc))
        for existing_field in custom_fields:
            with st.expander(f"Editar campo: {existing_field['name']} · #{existing_field['id']}"):
                with st.form(f"ticket_custom_field_edit_{existing_field['id']}"):
                    edited_field_name = st.text_input("Nome do campo", value=existing_field["name"], max_chars=100, key=f"custom_field_name_{existing_field['id']}")
                    edited_field_required = st.checkbox("Obrigatório ao abrir chamado", value=bool(existing_field["required"]), key=f"custom_field_required_{existing_field['id']}")
                    edited_field_enabled = st.checkbox("Campo ativo", value=bool(existing_field["enabled"]), key=f"custom_field_enabled_{existing_field['id']}")
                    edited_field_order = st.number_input("Ordem", min_value=0, max_value=10000, value=int(existing_field["sort_order"]), step=1, key=f"custom_field_order_{existing_field['id']}")
                    save_custom_field = st.form_submit_button("Salvar campo")
                if save_custom_field:
                    try:
                        clean_field_name = validate_field_name(edited_field_name)
                        with db() as conn:
                            conn.execute("UPDATE ticket_custom_fields SET name=%s,required=%s,enabled=%s,sort_order=%s,updated_at=CURRENT_TIMESTAMP WHERE id=%s", (clean_field_name, edited_field_required, edited_field_enabled, int(edited_field_order), int(existing_field["id"])))
                        audit_event("UPDATE_TICKET_CUSTOM_FIELD", "ticket_custom_field", existing_field["id"], {"name": clean_field_name, "enabled": edited_field_enabled, "required": edited_field_required})
                        st.success("Campo atualizado; snapshots em chamados antigos não foram alterados.")
                        st.rerun(scope="fragment")
                    except ValueError as exc:
                        st.error(str(exc))
        st.markdown("#### Remover campos de chamado")
        st.caption("Um campo só pode ser removido quando não tiver campos dependentes: remova primeiro os campos filhos, na ordem inversa da criação. As opções do campo e os valores já gravados nos chamados para ele também são removidos; o restante do chamado não muda.")
        if custom_fields:
            removable_fields, children_of = ticket_field_removal_plan(list(custom_fields))
            blocked_fields = [row for row in custom_fields if int(row["id"]) in children_of]
            if blocked_fields:
                st.info("Ainda têm campos dependentes (remova os filhos primeiro): " + " · ".join(f"{row['name']} (#{row['id']}) → {', '.join(children_of[int(row['id'])])}" for row in sorted(blocked_fields, key=lambda row: int(row["id"]))))
            if not removable_fields:
                st.caption("Nenhum campo pode ser removido enquanto todos tiverem dependentes.")
            else:
                remove_field_options = {f"{row['name']} (#{row['id']})": row for row in removable_fields}
                with st.form("ticket_custom_field_delete"):
                    remove_field_label = st.selectbox("Campo para remover (somente campos sem dependentes)", list(remove_field_options), key="ticket_custom_field_delete_choice")
                    confirm_field_delete = st.checkbox("Confirmo remover este campo, suas opções e os valores gravados nos chamados")
                    remove_field_submit = st.form_submit_button("Remover campo")
                if remove_field_submit:
                    target_field = remove_field_options[remove_field_label]
                    target_field_id = int(target_field["id"])
                    if not confirm_field_delete:
                        st.error("Marque a confirmação para remover o campo.")
                    else:
                        try:
                            with db() as conn:
                                still_children = conn.execute("SELECT COUNT(*) FROM ticket_custom_fields WHERE parent_field_id=%s", (target_field_id,)).fetchone()[0]
                                if still_children:
                                    raise ValueError("Este campo passou a ter campos dependentes; remova os filhos primeiro.")
                                deleted_values = conn.execute("DELETE FROM ticket_custom_field_values WHERE field_id=%s", (target_field_id,)).rowcount
                                deleted_field = conn.execute("DELETE FROM ticket_custom_fields WHERE id=%s", (target_field_id,)).rowcount
                                if not deleted_field:
                                    raise ValueError("O campo já não existe.")
                            audit_event("DELETE_TICKET_CUSTOM_FIELD", "ticket_custom_field", target_field_id, {"name": target_field["name"], "deleted_ticket_values": int(deleted_values or 0)})
                            st.success(f"Campo {target_field['name']} removido" + (f"; valores apagados em {int(deleted_values)} chamado(s)." if deleted_values else "."))
                            st.rerun(scope="fragment")
                        except ValueError as exc:
                            st.error(str(exc))
                        except Exception:
                            st.error("Não foi possível remover o campo. Verifique dependências e tente novamente.")
        if custom_fields:
            st.markdown("#### Opções dos campos")
            field_by_label = {f"{row['name']} (#{row['id']})": row for row in custom_fields}
            selected_field_label = st.selectbox("Campo para administrar opções", list(field_by_label), key="ticket_custom_option_field")
            selected_field = field_by_label[selected_field_label]
            parent_options = [row for row in custom_options if int(row["field_id"]) == int(selected_field["parent_field_id"])] if selected_field["parent_field_id"] else []
            parent_choice_labels = {"Opção raiz": None}
            parent_choice_labels.update({f"{row['label']} (#{row['id']})": int(row["id"]) for row in parent_options})
            _option_form = f"ticket_custom_option_create_{selected_field['id']}"
            _option_reset = st.session_state.pop("ticket_option_form_reset", False)
            if _option_reset or st.session_state.get("ticket_option_form_owner") != _option_form:
                st.session_state["ticket_option_form_owner"] = _option_form
                for _key, _default in (("ticket_option_label_input", ""), ("ticket_option_value_input", ""), ("ticket_option_order_input", 0)):
                    if _option_reset or _key not in st.session_state:
                        st.session_state[_key] = _default
            if st.session_state.get("ticket_option_created_notice"):
                st.success(st.session_state.pop("ticket_option_created_notice"))
            with st.form(f"ticket_custom_option_create_{selected_field['id']}"):
                option_label_input = st.text_input("Rótulo da opção", max_chars=200, key="ticket_option_label_input")
                option_value_input = st.text_input("Valor gravado (opcional)", max_chars=500, key="ticket_option_value_input")
                parent_option_label = st.selectbox("Opção do campo superior", list(parent_choice_labels), disabled=selected_field["parent_field_id"] is None)
                option_order_input = st.number_input("Ordem da opção", min_value=0, max_value=10000, step=1, key="ticket_option_order_input")
                add_option = st.form_submit_button("Adicionar opção")
            if add_option:
                try:
                    clean_label = validate_option(option_label_input)
                    parent_option_id = parent_choice_labels[parent_option_label]
                    if selected_field["parent_field_id"] is not None and parent_option_id is None:
                        raise ValueError("Escolha a opção superior que libera esta opção dependente.")
                    with db() as conn:
                        conn.execute("INSERT INTO ticket_custom_field_options(field_id,label,value,parent_option_id,sort_order) VALUES(%s,%s,%s,%s,%s)", (int(selected_field["id"]), clean_label, option_value_input.strip(), parent_option_id, int(option_order_input)))
                    audit_event("CREATE_TICKET_CUSTOM_OPTION", "ticket_custom_field", selected_field["id"], {"label": clean_label, "parent_option_id": parent_option_id})
                    st.session_state["ticket_option_form_reset"] = True
                    st.session_state["ticket_option_created_notice"] = f"Opção “{clean_label}” adicionada a {selected_field['name']}."
                    st.rerun(scope="fragment")
                except Exception as exc:
                    st.error(str(exc) if isinstance(exc, ValueError) else "Não foi possível adicionar a opção. Verifique se já existe uma opção com este rótulo no mesmo ramo (mesma opção superior).")
            existing_options = [row for row in custom_options if int(row["field_id"]) == int(selected_field["id"])]
            parent_label_by_id = {int(row["id"]): str(row["label"]) for row in custom_options}
            for option in existing_options:
                current_parent_id = int(option["parent_option_id"]) if option["parent_option_id"] else None
                dependency_label = "raiz" if current_parent_id is None else f"mostra só após “{parent_label_by_id.get(current_parent_id, current_parent_id)}”"
                option_key = f"ticket_option_parent_{option['id']}"
                if option_key not in st.session_state:
                    st.session_state[option_key] = current_parent_id if current_parent_id in parent_choice_labels.values() else None
                with st.form(f"ticket_option_disable_{option['id']}"):
                    st.write(f"{option['label']} · valor: {option['value'] or '—'} · dependência: {dependency_label}")
                    parent_select_labels = list(parent_choice_labels)
                    option_parent_label = st.selectbox(
                        "Opção do campo superior que libera esta opção", parent_select_labels,
                        index=parent_select_labels.index(next(label for label, value in parent_choice_labels.items() if value == st.session_state[option_key])),
                        disabled=selected_field["parent_field_id"] is None,
                        help="Campos derivados só mostram a opção quando o campo superior tem a escolha indicada aqui.",
                    )
                    enable_option = st.checkbox("Opção ativa", value=bool(option["enabled"]), key=f"ticket_option_active_{option['id']}")
                    save_option_state = st.form_submit_button("Salvar estado")
                if save_option_state:
                    new_parent_id = parent_choice_labels[option_parent_label] if selected_field["parent_field_id"] is not None else None
                    if new_parent_id != current_parent_id and new_parent_id is not None:
                        with db() as conn:
                            used_count = int(conn.execute("SELECT COUNT(*) FROM ticket_custom_field_values WHERE option_id=%s", (int(option["id"]),)).fetchone()[0])
                        if used_count and not enable_option:
                            st.warning(f"{used_count} chamado(s) usam esta opção; ela foi mantida ativa para não perder a classificação. Use “Limpar classificação” no chamado antes de desativá-la.")
                            enable_option = True
                        audit_event("UPDATE_TICKET_CUSTOM_OPTION_PARENT", "ticket_custom_field_option", option["id"],
                                    {"label": option["label"], "previous_parent_option_id": current_parent_id, "parent_option_id": new_parent_id, "enabled": bool(enable_option)})
                    with db() as conn:
                        conn.execute("UPDATE ticket_custom_field_options SET enabled=%s,parent_option_id=%s WHERE id=%s",
                                     (bool(enable_option), new_parent_id, int(option["id"])))
                    st.session_state[option_key] = new_parent_id
                    st.success("Opção atualizada. Recarregue o chamado para ver a nova hierarquia.")
                    st.rerun(scope="fragment")
        st.divider()
        st.markdown("#### Modelos de resposta ao solicitante")
        st.caption("Variáveis permitidas: " + ", ".join(f"`[{key}]` ({label})" for key, label in ALLOWED_VARIABLES.items()) + ". Selecionar um modelo nunca envia e-mail; o envio exige ação explícita no chamado.")
        default_col, default_info_col = st.columns([1, 2])
        if default_col.button("Criar modelos padrão (Cancelado, Finalizado, Pendente, Transferido)", key="reply_template_seed_defaults"):
            created_defaults = []
            with db() as conn:
                for item in DEFAULT_REPLY_TEMPLATES:
                    existing = conn.execute("SELECT id FROM ticket_reply_templates WHERE name=%s", (item["name"],)).fetchone()
                    if existing:
                        template_id = int(existing["id"])
                    else:
                        template_id = int(conn.execute("INSERT INTO ticket_reply_templates(name,body,updated_by) VALUES(%s,%s,%s) RETURNING id", (item["name"], item["body"], current_user()["username"])).fetchone()["id"])
                        created_defaults.append(item["name"])
                    conn.execute("INSERT INTO ticket_reply_suggestion_rules(template_id,status,service_mode,cause,updated_by) VALUES(%s,%s,'','',%s) ON CONFLICT(template_id,status,service_mode,cause) DO UPDATE SET enabled=TRUE,updated_at=CURRENT_TIMESTAMP,updated_by=EXCLUDED.updated_by",
                                 (template_id, item["status"], current_user()["username"]))
            audit_event("SEED_DEFAULT_TICKET_REPLY_TEMPLATES", "ticket_reply_template", details={"created": created_defaults, "statuses": [item["status"] for item in DEFAULT_REPLY_TEMPLATES]})
            st.success("Modelos padrão criados e ligados à sugestão pelo status." + ("" if created_defaults else " Os modelos já existiam e foram mantidos sem alteração."))
            st.rerun(scope="fragment")
        default_info_col.caption("Exemplo: o modelo Finalizado com Sucesso usa [cliente], [assunto] e #[chamado] e é sugerido quando o status escolhido no registro de atividade for Resolvido.")
        with st.form("ticket_reply_template_create"):
            new_template_name = st.text_input("Nome do modelo", max_chars=120, key="reply_template_new_name")
            new_template_body = st.text_area("Texto do modelo", max_chars=10000, height=180, key="reply_template_new_body", placeholder="Olá [solicitante], seu chamado #[chamado] ([assunto])...")
            create_template = st.form_submit_button("Salvar novo modelo")
        if create_template:
            try:
                clean_name, clean_body = validate_template(new_template_name, new_template_body)
                with db() as conn:
                    conn.execute("INSERT INTO ticket_reply_templates(name,body,updated_by) VALUES(%s,%s,%s)", (clean_name, clean_body, current_user()["username"]))
                audit_event("CREATE_TICKET_REPLY_TEMPLATE", "ticket_reply_template", details={"name": clean_name, "body_chars": len(clean_body)})
                st.success("Modelo salvo."); st.rerun(scope="fragment")
            except ValueError as exc:
                st.error(str(exc))
            except Exception:
                st.error("Não foi possível salvar; verifique se já existe um modelo com esse nome.")
        deleted_template_name = st.session_state.pop("ticket_template_deleted", None)
        if deleted_template_name:
            st.success(f"Modelo {deleted_template_name} removido.")
        for template in reply_templates:
            with st.expander(f"{template['name']} · {'Ativo' if template['enabled'] else 'Inativo'}"):
                with st.form(f"ticket_reply_template_edit_{template['id']}"):
                    edit_template_name = st.text_input("Nome", value=template["name"], max_chars=120, key=f"reply_tname_{template['id']}")
                    edit_template_body = st.text_area("Texto", value=template["body"], max_chars=10000, height=160, key=f"reply_tbody_{template['id']}")
                    edit_template_enabled = st.checkbox("Modelo ativo", value=bool(template["enabled"]), key=f"reply_tenabled_{template['id']}")
                    save_template = st.form_submit_button("Salvar alterações")
                if save_template:
                    try:
                        clean_name, clean_body = validate_template(edit_template_name, edit_template_body)
                        with db() as conn:
                            conn.execute("UPDATE ticket_reply_templates SET name=%s,body=%s,enabled=%s,updated_at=CURRENT_TIMESTAMP,updated_by=%s WHERE id=%s", (clean_name, clean_body, edit_template_enabled, current_user()["username"], int(template["id"])))
                        audit_event("UPDATE_TICKET_REPLY_TEMPLATE", "ticket_reply_template", template["id"], {"name": clean_name, "body_chars": len(clean_body)})
                        st.rerun(scope="fragment")
                    except ValueError as exc:
                        st.error(str(exc))
                    except Exception:
                        st.error("Não foi possível salvar; verifique se o nome já está em uso.")
                quick_col, quick_status_col, quick_btn_col = st.columns([1.2, 1, 1])
                quick_status = quick_status_col.selectbox("Sugerir quando o status for", ["Novo", "Em triagem", "Em andamento", "Resolvido", "Fechado", "Cancelado"], key=f"reply_quick_status_{template['id']}",
                                                                         format_func=ticket_status_label)
                if quick_btn_col.button("Usar como sugestão", key=f"reply_quick_btn_{template['id']}"):
                    with db() as conn:
                        conn.execute("INSERT INTO ticket_reply_suggestion_rules(template_id,status,service_mode,cause,updated_by) VALUES(%s,%s,'','',%s) ON CONFLICT(template_id,status,service_mode,cause) DO UPDATE SET enabled=TRUE,updated_at=CURRENT_TIMESTAMP,updated_by=EXCLUDED.updated_by", (int(template["id"]), quick_status, current_user()["username"]))
                    audit_event("UPSERT_TICKET_REPLY_SUGGESTION_RULE", "ticket_reply_template", template["id"], {"status": quick_status, "service_mode": "", "cause": ""})
                    st.success(f"{template['name']} será sugerido quando o status for {quick_status}.")
                    st.rerun(scope="fragment")
                with st.form(f"ticket_reply_template_delete_{template['id']}"):
                    confirm_template_delete = st.checkbox("Confirmo remover este modelo", key=f"reply_tdelete_confirm_{template['id']}")
                    delete_template = st.form_submit_button("Remover modelo")
                if delete_template:
                    if confirm_template_delete:
                        with db() as conn:
                            conn.execute("DELETE FROM ticket_reply_templates WHERE id=%s", (int(template["id"]),))
                        audit_event("DELETE_TICKET_REPLY_TEMPLATE", "ticket_reply_template", template["id"], {"name": template["name"]})
                        st.session_state["ticket_template_deleted"] = template["name"]
                        st.rerun(scope="fragment")
                    else:
                        st.error("Marque a confirmação para remover o modelo.")

        st.divider()
        st.markdown("#### Padrões de sugestão manual")
        st.caption("As regras apenas destacam modelos como ponto de partida editável. Nunca enviam mensagens automaticamente.")
        enabled_reply_templates = [row for row in reply_templates if row["enabled"]]
        if enabled_reply_templates:
          template_rule_options = {row["name"]: int(row["id"]) for row in enabled_reply_templates}
          with st.form("ticket_reply_suggestion_rule_create"):
              rule_template_label = st.selectbox("Resposta pronta", list(template_rule_options))
              # SELECT_ANY ("") = qualquer valor; nunca o texto "Qualquer …".
              rule_status = st.selectbox("Sugerir quando o status for", [SELECT_ANY, *TICKET_STATUS_SELECTABLE],
                                           format_func=lambda v: "Qualquer status" if v == SELECT_ANY else ticket_status_label(v))
              rule_mode = st.selectbox("Forma de atendimento", [SELECT_ANY, *SERVICE_MODES],
                                       format_func=lambda v: "Qualquer forma" if v == SELECT_ANY else v)
              rule_cause = st.selectbox("Causa", [SELECT_ANY, *WORK_CAUSES],
                                        format_func=lambda v: "Qualquer causa" if v == SELECT_ANY else v)
              save_suggestion_rule = st.form_submit_button("Salvar padrão de sugestão")
          if save_suggestion_rule:
              try:
                  with db() as conn:
                      conn.execute("INSERT INTO ticket_reply_suggestion_rules(template_id,status,service_mode,cause,updated_by) VALUES(%s,%s,%s,%s,%s) ON CONFLICT(template_id,status,service_mode,cause) DO UPDATE SET enabled=TRUE,updated_at=CURRENT_TIMESTAMP,updated_by=EXCLUDED.updated_by", (template_rule_options[rule_template_label], rule_status, rule_mode, rule_cause, current_user()["username"]))
                  audit_event("UPSERT_TICKET_REPLY_SUGGESTION_RULE", "ticket_reply_template", template_rule_options[rule_template_label], {"status": rule_status, "service_mode": rule_mode, "cause": rule_cause})
                  st.success("Padrão salvo. Ele apenas sugere o texto no editor.")
                  st.rerun(scope="fragment")
              except Exception:
                  st.error("Não foi possível salvar o padrão. Verifique se a combinação ainda não existe.")
        else:
          st.info("Ative ao menos uma resposta pronta antes de criar padrões de sugestão.")
        with db() as conn:
            suggestion_rows = conn.execute("SELECT r.id,t.name,r.status,r.service_mode,r.cause,r.enabled FROM ticket_reply_suggestion_rules r JOIN ticket_reply_templates t ON t.id=r.template_id ORDER BY t.name,r.status,r.service_mode,r.cause,r.id").fetchall()
        for rule in suggestion_rows:
            with st.form(f"ticket_reply_rule_{rule['id']}"):
                st.write(f"{rule['name']} · status: {rule['status'] or 'qualquer'} · forma: {rule['service_mode'] or 'qualquer'} · causa: {rule['cause'] or 'qualquer'}")
                rule_enabled = st.checkbox("Padrão ativo", value=bool(rule["enabled"]), key=f"ticket_reply_rule_enabled_{rule['id']}")
                save_rule_state = st.form_submit_button("Salvar estado do padrão")
            if save_rule_state:
                with db() as conn:
                    conn.execute("UPDATE ticket_reply_suggestion_rules SET enabled=%s,updated_at=CURRENT_TIMESTAMP,updated_by=%s WHERE id=%s", (rule_enabled, current_user()["username"], int(rule["id"])))
                st.rerun(scope="fragment")

    elif page == NAV_EMAIL_TICKETS:
        if not is_admin():
            st.error("A configuração da caixa de chamados está disponível somente para administradores.")
            st.stop()
        st.subheader("Recebimento de chamados por e-mail")
        st.caption("Quando habilitada, a caixa é consultada continuamente pelo worker iniciado com ./run_https.sh. A leitura inicial é somente leitura; depois da persistência, mensagens processadas são marcadas como lidas e movidas para 'Chamados Processados' quando o servidor IMAP oferece operação segura. Cada ciclo processa até 100 mensagens recentes e deduplica por caixa e Message-ID.")
        mailbox = load_integration_setting("ticket_imap")
        imap_widget_keys = ("ticket_imap_provider", "ticket_imap_config_name", "ticket_imap_enabled", "ticket_imap_host", "ticket_imap_port", "ticket_imap_folder", "ticket_imap_poll_interval", "ticket_imap_username", "ticket_imap_password", "ticket_imap_token_url", "ticket_imap_client_id", "ticket_imap_client_secret", "ticket_imap_refresh_token", "ticket_imap_scope")
        if st.session_state.pop("_ticket_imap_clear_form", False):
            for widget_key in imap_widget_keys:
                st.session_state.pop(widget_key, None)
            st.session_state.pop("_ticket_imap_provider_previous", None)
            st.session_state["_ticket_imap_is_editing"] = False
        if st.session_state.pop("_ticket_imap_load_saved", False):
            st.session_state["_ticket_imap_is_editing"] = True
            saved_provider = mailbox.get("provider", "Conta comum de e-mail")
            if saved_provider not in {"Conta comum de e-mail", "Google", "Microsoft 365", "OAuth2 genérico"}:
                saved_provider = "Conta comum de e-mail"
            st.session_state["ticket_imap_provider"] = saved_provider
            st.session_state["_ticket_imap_provider_previous"] = saved_provider
            st.session_state["ticket_imap_config_name"] = str(mailbox.get("configuration_name", ""))
            st.session_state["ticket_imap_enabled"] = bool(mailbox.get("enabled", False))
            st.session_state["ticket_imap_host"] = str(mailbox.get("host", ""))
            st.session_state["ticket_imap_port"] = int(mailbox.get("port", 993) or 993)
            st.session_state["ticket_imap_folder"] = str(mailbox.get("folder", "INBOX"))
            st.session_state["ticket_imap_poll_interval"] = int(mailbox.get("poll_interval_minutes", 5) or 5)
            st.session_state["ticket_imap_username"] = str(mailbox.get("username", ""))
            st.session_state["ticket_imap_token_url"] = str(mailbox.get("token_url", ""))
            st.session_state["ticket_imap_client_id"] = str(mailbox.get("client_id", ""))
            st.session_state["ticket_imap_scope"] = str(mailbox.get("oauth_scope", ""))
            for secret_key in ("ticket_imap_password", "ticket_imap_client_secret", "ticket_imap_refresh_token"):
                st.session_state.pop(secret_key, None)
        with db() as conn:
            rule_client_rows = conn.execute("SELECT id,name,company FROM clients ORDER BY COALESCE(NULLIF(TRIM(company),''),TRIM(name)),id").fetchall()
        rule_client_options = client_selector_options(rule_client_rows)
        provider_options = ["Conta comum de e-mail", "Google", "Microsoft 365", "OAuth2 genérico"]
        provider_defaults = {
            "Conta comum de e-mail": {"host": "", "token_url": "", "scope": ""},
            "Google": {"host": "imap.gmail.com", "token_url": "https://oauth2.googleapis.com/token", "scope": "https://mail.google.com/"},
            "Microsoft 365": {"host": "outlook.office365.com", "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token", "scope": "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"},
            "OAuth2 genérico": {"host": "", "token_url": "", "scope": ""},
        }
        if "ticket_imap_provider" not in st.session_state:
            st.session_state["ticket_imap_provider"] = provider_options[0]
        if "ticket_imap_poll_interval" not in st.session_state:
            st.session_state["ticket_imap_poll_interval"] = 5
        if mailbox:
            st.markdown("**Configurações salvas**")
            saved_cols = st.columns([2, 2, 2, 1])
            saved_cols[0].write(str(mailbox.get("configuration_name") or "Caixa de chamados"))
            saved_cols[1].write(str(mailbox.get("username") or "Conta não identificada"))
            saved_cols[2].write(f"{mailbox.get('provider', 'Conta comum de e-mail')} · {'Ativa' if mailbox.get('enabled') else 'Desativada'}")
            if saved_cols[3].button("Editar", key="edit_ticket_imap_saved"):
                st.session_state["_ticket_imap_is_editing"] = True
                st.session_state["_ticket_imap_load_saved"] = True
                st.rerun(scope="fragment")
        else:
            st.info("Nenhuma configuração de recebimento foi salva ainda.")
        provider = st.selectbox("Provedor", provider_options, key="ticket_imap_provider")
        if st.session_state.get("_ticket_imap_provider_previous") != provider:
            previous_provider = st.session_state.get("_ticket_imap_provider_previous")
            defaults_for_provider = provider_defaults[provider]
            for key, value in (("ticket_imap_host", defaults_for_provider["host"]), ("ticket_imap_token_url", defaults_for_provider["token_url"]), ("ticket_imap_scope", defaults_for_provider["scope"]), ("ticket_imap_port", 993), ("ticket_imap_folder", "INBOX")):
                st.session_state[key] = value
            if previous_provider is not None:
                for secret_key in ("ticket_imap_password", "ticket_imap_client_secret", "ticket_imap_refresh_token", "ticket_imap_client_id"):
                    st.session_state.pop(secret_key, None)
            st.session_state["_ticket_imap_provider_previous"] = provider
        is_password_provider = provider == "Conta comum de e-mail"
        provider_defaults[provider]
        with st.form("ticket_imap_settings_form"):
            configuration_name = st.text_input("Nome da configuração", max_chars=100, placeholder="Ex.: Caixa de suporte", key="ticket_imap_config_name")
            enabled = st.checkbox("Habilitar recebimento de chamados por esta caixa", key="ticket_imap_enabled")
            imap_host = st.text_input("Servidor IMAP", placeholder="imap.exemplo.com", key="ticket_imap_host")
            col1, col2 = st.columns(2)
            imap_port = col1.number_input("Porta TLS", min_value=1, max_value=65535, key="ticket_imap_port")
            imap_folder = col2.text_input("Pasta", key="ticket_imap_folder")
            poll_interval_minutes = st.selectbox("Verificar automaticamente a cada (minutos)", TICKET_POLL_INTERVAL_OPTIONS, format_func=lambda minutes: f"A cada {minutes} minuto(s)", help="O worker relê este valor após salvar. Intervalos disponíveis: 2, 5, 10, 15 ou 20 minutos.", key="ticket_imap_poll_interval")
            imap_username = st.text_input("Endereço/usuário da caixa", key="ticket_imap_username")
            if is_password_provider:
                new_mail_password = st.text_input("Senha/token de aplicativo (vazio preserva o valor salvo)", type="password", key="ticket_imap_password")
                new_client_secret = ""
                new_refresh_token = ""
                token_url = ""
                client_id = ""
                scope = ""
                st.caption("Use TLS implícito na porta configurada. Muitos provedores exigem senha de aplicativo em vez da senha normal.")
            else:
                new_mail_password = ""
                token_url = st.text_input("URL HTTPS do token OAuth2", key="ticket_imap_token_url")
                client_id = st.text_input("OAuth2 client ID", key="ticket_imap_client_id")
                new_client_secret = st.text_input("OAuth2 client secret (vazio preserva o valor salvo)", type="password", key="ticket_imap_client_secret")
                new_refresh_token = st.text_input("OAuth2 refresh token (vazio preserva o valor salvo)", type="password", key="ticket_imap_refresh_token")
                scope = st.text_input("Escopo OAuth2", key="ticket_imap_scope")
                st.caption("O administrador precisa registrar o aplicativo e fornecer um refresh token autorizado para acesso IMAP. O Synapse não executa o fluxo interativo de consentimento do provedor.")
                if provider == "Google":
                    st.info("Google: configure IMAP em imap.gmail.com, porta 993 com TLS, escopo https://mail.google.com/ e token em https://oauth2.googleapis.com/token. Na autorização externa, solicite acesso offline para receber refresh token. A aplicação pode exigir verificação do Google por usar acesso amplo ao e-mail.")
                elif provider == "Microsoft 365":
                    st.info("Microsoft 365: configure IMAP em outlook.office365.com, porta 993 com TLS, permissão delegada IMAP.AccessAsUser.All e escopo offline_access. Autorize o consentimento exigido pelo tenant e gere um refresh token. O endpoint padrão usa /common; para tenant específico, substitua /common pelo ID do tenant.")
                else:
                    st.info("OAuth2 genérico: informe endpoint HTTPS de token compatível com grant_type=refresh_token, client ID/segredo, refresh token, escopo IMAP e servidor XOAUTH2.")
            save_col, cancel_col = st.columns(2)
            save_mailbox = save_col.form_submit_button("Salvar configuração", type="primary", disabled=bool(mailbox and not st.session_state.get("_ticket_imap_is_editing", False)))
            cancel_mailbox = cancel_col.form_submit_button("Cancelar e limpar campos")
        if cancel_mailbox:
            st.session_state["_ticket_imap_clear_form"] = True
            st.rerun(scope="fragment")
        if save_mailbox:
            merged = dict(mailbox)
            merged.update({"configuration_name": configuration_name.strip(), "enabled": bool(enabled), "provider": provider, "auth_mode": "password" if is_password_provider else "oauth2", "host": imap_host.strip(), "port": int(imap_port), "folder": imap_folder.strip() or "INBOX", "username": imap_username.strip(), "poll_interval_minutes": int(poll_interval_minutes)})
            if is_password_provider:
                if new_mail_password:
                    merged["password"] = new_mail_password
                for oauth_key in ("token_url", "client_id", "client_secret", "refresh_token", "oauth_scope"):
                    merged.pop(oauth_key, None)
            else:
                merged.pop("password", None)
                merged.update({"token_url": token_url.strip(), "client_id": client_id.strip(), "oauth_scope": scope.strip()})
                if new_client_secret:
                    merged["client_secret"] = new_client_secret
                if new_refresh_token:
                    merged["refresh_token"] = new_refresh_token
            try:
                if not merged["configuration_name"]:
                    raise ValueError("Informe um nome para esta configuração.")
                validate_mailbox_settings(merged, require_credentials=bool(enabled))
            except ValueError as exc:
                st.error(str(exc))
            else:
                save_integration_setting("ticket_imap", merged)
                audit_event("UPDATE_TICKET_IMAP_SETTINGS", "integration", "ticket_imap", {"configuration_name": merged["configuration_name"], "enabled": bool(enabled), "provider": provider, "auth_mode": merged["auth_mode"], "poll_interval_minutes": int(poll_interval_minutes)})
                st.session_state["_ticket_imap_clear_form"] = True
                st.success("Configuração da caixa salva cifrada; os campos foram limpos.")
                st.rerun(scope="fragment")
        if mailbox:
            st.divider()
            st.warning("Remover esta configuração interrompe a leitura automática dessa caixa e a criação de novos chamados por e-mail. Chamados já registrados não serão apagados.")
            with st.form("delete_ticket_imap_settings_form"):
                confirm_delete_mailbox = st.checkbox("Confirmo remover a configuração de chamados por e-mail", key="confirm_delete_ticket_imap")
                delete_mailbox = st.form_submit_button("Remover configuração de chamados por e-mail")
            if delete_mailbox:
                if not confirm_delete_mailbox:
                    st.error("Marque a confirmação antes de remover a configuração.")
                elif delete_integration_setting("ticket_imap"):
                    st.session_state["_ticket_imap_clear_form"] = True
                    audit_event("DELETE_TICKET_IMAP_SETTINGS", "integration", "ticket_imap", {"enabled": bool(mailbox.get("enabled")), "provider": mailbox.get("provider", "Conta comum de e-mail")})
                    st.success("Configuração de chamados por e-mail removida. Os chamados existentes foram preservados.")
                    st.rerun(scope="fragment")
                else:
                    st.info("A configuração já havia sido removida.")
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
            st.warning("Sincronizar agora acessará a caixa real configurada. Após persistir as mensagens, o sistema as marcará como lidas e moverá para 'Chamados Processados'. Nenhuma caixa foi acessada até este clique.")
            if st.button("Sincronizar agora", type="primary", key="sync_ticket_mailbox"):
                try:
                    messages = fetch_recent_emails(mailbox, limit=100)
                    mailbox_key = hashlib.sha256("\0".join((mailbox.get("host", "").casefold(), mailbox.get("username", "").casefold(), mailbox.get("folder", "INBOX"))).encode("utf-8")).hexdigest()
                    result = store_incoming_ticket_messages(messages, mailbox_key)
                    mailbox_processing = {"moved": 0, "copied": 0, "deferred": 0}
                    try:
                        mailbox_processing = move_processed_emails(mailbox, messages)
                    except Exception as move_exc:
                        audit_event("TICKET_EMAIL_POSTPROCESS_FAILED", "integration", "ticket_imap", {"error_type": type(move_exc).__name__, "messages": len(messages)})
                        mailbox_processing = {"moved": 0, "copied": 0, "deferred": len(messages)}
                    audit_event("SYNC_TICKET_MAILBOX", "integration", "ticket_imap", {"read": len(messages), "messages_moved": mailbox_processing["moved"], "messages_copied": mailbox_processing["copied"], "messages_deferred": mailbox_processing["deferred"], **result})
                    st.success(f"Sincronização concluída: {result['created']} chamado(s) criado(s); {result['moved']} resposta(s) com conteúdo novo anexada(s); {result.get('empty_replies', 0)} resposta(s) sem conteúdo novo apenas indexada(s); {result.get('attachments', 0)} e-mail(s) com anexos importados; {result['duplicates']} mensagem(ns) já processada(s); {mailbox_processing['moved']} e-mail(s) movido(s) para Chamados Processados.")
                    if mailbox_processing["deferred"]:
                        st.warning("Os chamados foram persistidos, mas algumas mensagens permaneceram na caixa de origem porque o servidor IMAP não concluiu a movimentação. O worker tentará novamente no próximo ciclo.")
                except Exception as exc:
                    audit_event("SYNC_TICKET_MAILBOX_FAILED", "integration", "ticket_imap", {"error_type": type(exc).__name__})
                    st.error(f"Não foi possível sincronizar a caixa: {exc}")
        else:
            st.info("A configuração está desabilitada. Nenhuma conexão será feita.")

        st.divider()
        st.subheader("Retenção de chamados")
        st.warning("Quando ativado, o sistema excluirá permanentemente chamados de qualquer status, inclusive em aberto, se a data de criação e a última atualização forem anteriores ao prazo; histórico, comentários, atividades e vínculos de e-mail serão removidos pelas cascatas do banco. Confira a prévia antes de habilitar. A política fica desativada por padrão.")
        retention = validate_retention_config(load_integration_setting("ticket_retention"))
        retention_labels = {key: label for key, (label, _months) in RETENTION_PERIODS.items()}
        with st.form("ticket_retention_form"):
            retention_enabled = st.checkbox("Ativar expurgo automático de chamados", value=retention["enabled"])
            retention_period = st.selectbox(
                "Manter chamados por",
                list(RETENTION_PERIODS),
                index=list(RETENTION_PERIODS).index(retention["period"]),
                format_func=lambda key: retention_labels[key],
            )
            confirm_retention = st.checkbox(
                "Confirmo a exclusão permanente dos chamados vencidos e de seus dados dependentes",
                value=retention["enabled"],
                key="confirm_ticket_retention",
            )
            save_retention = st.form_submit_button("Salvar retenção", type="primary")
        if save_retention:
            if retention_enabled and not confirm_retention:
                st.error("Marque a confirmação explícita antes de ativar o expurgo automático.")
            else:
                normalized_retention = {"enabled": bool(retention_enabled), "period": retention_period}
                save_integration_setting("ticket_retention", normalized_retention)
                audit_event("UPDATE_TICKET_RETENTION", "integration", "ticket_retention", normalized_retention)
                st.success("Política de retenção salva. O expurgo periódico é executado pelo worker de chamados; nenhum registro foi apagado por este salvamento.")
                st.rerun(scope="fragment")
        if st.button("Pré-visualizar chamados elegíveis (não exclui nada)", key="ticket_retention_preview"):
            try:
                with db() as conn:
                    preview = count_expired_tickets(conn, retention_period)
                st.info(f"Prévia somente leitura: {preview['eligible']} chamado(s) elegível(is) pela criação e última atualização anteriores a {format_server_datetime(preview['cutoff'])}. Nenhum registro foi excluído.")
            except Exception as exc:
                st.error(f"Não foi possível gerar a prévia de retenção ({type(exc).__name__}). Nenhum registro foi excluído.")

        st.divider()
        st.subheader("Regras de classificação automática por cliente")
        st.caption("As regras são avaliadas para cada mensagem que possa abrir novo chamado. Com vários itens de comparação, a regra pode exigir todos eles (E) ou qualquer um deles (OU). Comparações são sem distinção entre maiúsculas/minúsculas. Há correspondência exata, trecho literal e regex restrita (até um quantificador; sem grupos/alternância, para reduzir risco de regex lenta). Regras conflitantes ou sem correspondência ficam para classificação manual; domínios cadastrados no cliente são usados apenas quando nenhuma regra corresponde. Assunto pode sugerir thread, mas associa automaticamente apenas com remetente igual, prefixo de resposta e uma única thread aberta; sugestões incertas ficam marcadas para revisão.")
        rule_config = load_integration_setting("ticket_email_classification_rules")
        classification_rules = rule_config.get("rules", [])
        if not isinstance(classification_rules, list):
            classification_rules = []
        rule_type_labels = {
            "email_exact": "E-mail do remetente — exato",
            "email_regex": "E-mail do remetente — regex restrita",
            "domain": "Domínio do remetente — domínio/subdomínios",
            "domain_regex": "Domínio do remetente — regex restrita",
            "subject_exact": "Assunto — exato",
            "subject_contains": "Assunto — contém parte",
            "subject_regex": "Assunto — regex restrita",
            "body_exact": "Corpo — exato",
            "body_contains": "Corpo — contém parte",
            "body_regex": "Corpo — regex restrita",
        }
        classification_match_mode_labels = {
            "all": "Todos os itens (E)",
            "any": "Qualquer item (OU)",
        }
        if rule_client_options:
            with st.expander("Adicionar regra de classificação", expanded=not classification_rules):
                if st.session_state.pop("_ticket_rule_new_clear", False):
                    for key in list(st.session_state):
                        if key.startswith("ticket_rule_new_"):
                            st.session_state.pop(key, None)
                new_rule_notice = st.session_state.pop("_ticket_rule_new_notice", None)
                if new_rule_notice:
                    st.success(new_rule_notice)
                # Cada criação/cancelamento incrementa a versão: as chaves mudam e todos os
                # campos do formulário voltam aos valores padrão (mesmo reenviados pelo form).
                new_rule_version = int(st.session_state.get("ticket_rule_new_version", 0) or 0)
                new_prefix = f"ticket_rule_new_{new_rule_version}_"

                def reset_new_rule_form():
                    st.session_state["ticket_rule_new_version"] = new_rule_version + 1
                    for key in [k for k in st.session_state if k.startswith("ticket_rule_new_") and not k.startswith(new_prefix)]:
                        st.session_state.pop(key, None)

                st.caption("Escolha se todos os itens de comparação precisam corresponder (E) ou se basta qualquer um (OU). Você pode repetir tipos de critério com valores diferentes.")
                new_condition_count = st.selectbox("Quantidade de itens para comparação", range(1, 11), index=0, key=f"{new_prefix}count")
                new_match_mode = "all"
                if new_condition_count > 1:
                    new_match_mode = st.selectbox(
                        "Combinar os itens de comparação", list(classification_match_mode_labels),
                        format_func=lambda item: classification_match_mode_labels[item], index=0,
                        key=f"{new_prefix}mode",
                        help="E: a regra só vale se todos os itens corresponderem. OU: a regra vale se pelo menos um item corresponder.",
                    )
                with st.form("ticket_email_classification_rule_new"):
                    new_rule_name = st.text_input("Nome da regra", max_chars=100, placeholder="Ex.: Suporte do Cliente A", key=f"{new_prefix}name")
                    new_conditions = []
                    for condition_index in range(new_condition_count):
                        st.markdown(f"**Item de comparação {condition_index + 1}**")
                        type_col, value_col = st.columns([1, 2])
                        condition_type = type_col.selectbox("Critério", list(rule_type_labels), format_func=lambda item: rule_type_labels[item], key=f"{new_prefix}type_{condition_index}")
                        condition_value = value_col.text_input("Valor a comparar", max_chars=1000, key=f"{new_prefix}value_{condition_index}", help="E-mail, domínio ou texto completo/parcial. Para regex: até 256 caracteres e um único quantificador; grupos e alternância não são aceitos.")
                        new_conditions.append({"match_type": condition_type, "value": condition_value})
                    new_rule_client = st.selectbox("Classificar para o cliente", list(rule_client_options), key=f"{new_prefix}client")
                    new_rule_enabled = st.checkbox("Regra ativa", value=True, key=f"{new_prefix}enabled")
                    create_classification_rule = st.form_submit_button("Adicionar regra", type="primary")
                    cancel_new_classification_rule = st.form_submit_button("Cancelar e limpar campos")
                if cancel_new_classification_rule:
                    reset_new_rule_form()
                    st.session_state["_ticket_rule_new_clear"] = True
                    st.rerun(scope="fragment")
                if create_classification_rule:
                    try:
                        normalized_rule = validate_email_classification_rule({"id": secrets.token_hex(16), "name": new_rule_name, "conditions": new_conditions, "match_mode": new_match_mode, "client_id": rule_client_options[new_rule_client], "enabled": new_rule_enabled, "sort_order": len(classification_rules)})
                        classification_rules.append(normalized_rule)
                        save_integration_setting("ticket_email_classification_rules", {"rules": classification_rules})
                        audit_event("CREATE_TICKET_EMAIL_CLASSIFICATION_RULE", "integration", normalized_rule["id"], {"condition_count": len(normalized_rule["conditions"]), "match_mode": normalized_rule["match_mode"], "client_id": normalized_rule["client_id"], "enabled": normalized_rule["enabled"]})
                        reset_new_rule_form()
                        st.session_state["_ticket_rule_new_clear"] = True
                        st.session_state["_ticket_rule_new_notice"] = "Regra salva. Os campos foram limpos para a próxima regra; todos os itens de comparação foram armazenados cifrados."
                        st.rerun(scope="fragment")
                    except ValueError as exc:
                        st.error(str(exc))
        else:
            st.info("Cadastre pelo menos um cliente antes de criar regras de classificação.")
        if classification_rules:
            for rule_index, stored_rule in enumerate(classification_rules):
                if not isinstance(stored_rule, dict):
                    continue
                rule_id = str(stored_rule.get("id") or f"legacy-{rule_index}")
                selected_client_id = int(stored_rule.get("client_id", 0) or 0)
                client_option_labels = list(rule_client_options)
                current_client_label = next((label for label, client_id in rule_client_options.items() if client_id == selected_client_id), None)
                summary_conditions = stored_rule.get("conditions")
                summary_count = len(summary_conditions) if isinstance(summary_conditions, list) and summary_conditions else 1
                summary_combine = "qualquer critério (OU)" if stored_rule.get("match_mode") == "any" else "todos obrigatórios (E)"
                with st.expander(f"{stored_rule.get('name') or 'Regra sem nome'} · {summary_count} critério(s), {summary_combine} · {'Ativa' if stored_rule.get('enabled', True) else 'Inativa'}"):
                    if rule_client_options:
                        selected_index = client_option_labels.index(current_client_label) if current_client_label else 0
                        raw_match_mode = str(stored_rule.get("match_mode") or "all")
                        raw_conditions = stored_rule.get("conditions")
                        if not isinstance(raw_conditions, list) or not raw_conditions:
                            raw_conditions = [{"match_type": stored_rule.get("match_type"), "value": stored_rule.get("value", "")}]
                        raw_conditions = [item for item in raw_conditions[:10] if isinstance(item, dict)] or [{"match_type": "email_exact", "value": ""}]
                        edit_count_key = f"ticket_rule_conditions_count_{rule_id}"
                        if st.session_state.pop(f"_ticket_rule_edit_clear_{rule_id}", False):
                            for key in list(st.session_state):
                                if key.startswith((f"ticket_rule_name_{rule_id}", f"ticket_rule_conditions_count_{rule_id}", f"ticket_rule_condition_{rule_id}_", f"ticket_rule_client_{rule_id}", f"ticket_rule_enabled_{rule_id}", f"ticket_rule_mode_{rule_id}")):
                                    st.session_state.pop(key, None)
                        if edit_count_key not in st.session_state:
                            st.session_state[edit_count_key] = len(raw_conditions)
                        edit_condition_count = st.selectbox("Quantidade de itens para comparação", range(1, 11), key=edit_count_key)
                        edit_match_mode = "all"
                        if edit_condition_count > 1:
                            mode_key = f"ticket_rule_mode_{rule_id}"
                            if mode_key not in st.session_state:
                                st.session_state[mode_key] = raw_match_mode if raw_match_mode in classification_match_mode_labels else "all"
                            edit_match_mode = st.selectbox(
                                "Combinar os itens de comparação", list(classification_match_mode_labels),
                                format_func=lambda item: classification_match_mode_labels[item],
                                key=mode_key,
                                help="E: a regra só vale se todos os itens corresponderem. OU: a regra vale se pelo menos um item corresponder.",
                            )
                        for condition_index in range(edit_condition_count):
                            condition = raw_conditions[condition_index] if condition_index < len(raw_conditions) else {"match_type": "email_exact", "value": ""}
                            type_key = f"ticket_rule_condition_{rule_id}_{condition_index}_type"
                            value_key = f"ticket_rule_condition_{rule_id}_{condition_index}_value"
                            if type_key not in st.session_state:
                                st.session_state[type_key] = condition.get("match_type") if condition.get("match_type") in rule_type_labels else "email_exact"
                            if value_key not in st.session_state:
                                st.session_state[value_key] = str(condition.get("value", ""))
                        name_key = f"ticket_rule_name_{rule_id}"
                        if name_key not in st.session_state:
                            st.session_state[name_key] = str(stored_rule.get("name", ""))
                        with st.form(f"ticket_email_classification_rule_edit_{rule_id}"):
                            edit_rule_name = st.text_input("Nome da regra", max_chars=100, key=name_key)
                            edit_conditions = []
                            for condition_index in range(edit_condition_count):
                                type_col, value_col = st.columns([1, 2])
                                type_key = f"ticket_rule_condition_{rule_id}_{condition_index}_type"
                                value_key = f"ticket_rule_condition_{rule_id}_{condition_index}_value"
                                condition_type = type_col.selectbox(f"Critério {condition_index + 1}", list(rule_type_labels), format_func=lambda item: rule_type_labels[item], key=type_key)
                                condition_value = value_col.text_input(f"Valor {condition_index + 1}", max_chars=1000, key=value_key)
                                edit_conditions.append({"match_type": condition_type, "value": condition_value})
                            edit_rule_client = st.selectbox("Classificar para o cliente", client_option_labels, index=selected_index, key=f"ticket_rule_client_{rule_id}")
                            edit_rule_enabled = st.checkbox("Regra ativa", value=bool(stored_rule.get("enabled", True)), key=f"ticket_rule_enabled_{rule_id}")
                            save_rule = st.form_submit_button("Salvar alterações")
                            cancel_edit_rule = st.form_submit_button("Cancelar edição")
                        if cancel_edit_rule:
                            st.session_state[f"_ticket_rule_edit_clear_{rule_id}"] = True
                            st.rerun(scope="fragment")
                        if save_rule:
                            try:
                                normalized_rule = validate_email_classification_rule({"id": rule_id, "name": edit_rule_name, "conditions": edit_conditions, "match_mode": edit_match_mode, "client_id": rule_client_options[edit_rule_client], "enabled": edit_rule_enabled, "sort_order": stored_rule.get("sort_order", rule_index)})
                                classification_rules[rule_index] = normalized_rule
                                save_integration_setting("ticket_email_classification_rules", {"rules": classification_rules})
                                audit_event("UPDATE_TICKET_EMAIL_CLASSIFICATION_RULE", "integration", rule_id, {"condition_count": len(normalized_rule["conditions"]), "match_mode": normalized_rule["match_mode"], "client_id": normalized_rule["client_id"], "enabled": normalized_rule["enabled"]})
                                st.success("Regra atualizada.")
                                st.rerun(scope="fragment")
                            except ValueError as exc:
                                st.error(str(exc))
                    else:
                        st.warning("O cliente selecionado não está mais cadastrado. Você ainda pode remover esta regra salva.")
                    with st.form(f"ticket_email_classification_rule_delete_{rule_id}"):
                        delete_rule_confirm = st.checkbox("Confirmo remover esta regra", key=f"ticket_rule_delete_confirm_{rule_id}")
                        delete_rule = st.form_submit_button("Remover regra salva")
                    if delete_rule:
                        if not delete_rule_confirm:
                            st.error("Marque a confirmação para remover esta regra.")
                        else:
                            classification_rules = [item for item in classification_rules if not isinstance(item, dict) or str(item.get("id")) != rule_id]
                            save_integration_setting("ticket_email_classification_rules", {"rules": classification_rules})
                            audit_event("DELETE_TICKET_EMAIL_CLASSIFICATION_RULE", "integration", rule_id, {"remaining_rules": len(classification_rules)})
                            st.success("Regra removida.")
                            st.rerun(scope="fragment")

    elif page == NAV_TELEGRAM:
        if not is_admin():
            st.error("A configuração do Telegram está disponível somente para administradores.")
            st.stop()
        st.subheader("Configurações Telegram para chamados")
        st.caption("Crie várias conexões nomeadas. Tokens ficam cifrados no PostgreSQL e não são reapresentados. A seleção de quais conexões enviam notificações é feita em Notificações internas de chamados.")
        telegram_configs = load_ticket_telegram_configs()
        new_tg_form_nonce = int(st.session_state.get("new_tg_form_nonce", 0) or 0)
        with st.expander("Adicionar configuração Telegram", expanded=not telegram_configs):
            with st.form(f"new_ticket_telegram_config_{new_tg_form_nonce}"):
                new_tg_name = st.text_input("Nome único da configuração", max_chars=80, help="Exemplos: Plantão, Suporte N1, Infraestrutura.")
                new_tg_token = st.text_input("Token do bot", type="password")
                new_tg_chat = st.text_input("ID numérico do chat ou grupo")
                new_tg_events = [tg_event_code(v) for v in st.multiselect("Eventos habilitados nesta configuração", list(TG_EVENTS), default=list(TG_EVENTS), key=f"new_tg_events_{new_tg_form_nonce}", format_func=label_func(TG_EVENT_LABELS))]
                new_tg_events = [code for code in new_tg_events if code]
                new_tg_enabled = st.checkbox("Ativar esta configuração", value=True, key=f"new_tg_enabled_{new_tg_form_nonce}")
                create_tg = st.form_submit_button("Salvar nova configuração", type="primary")
                cancel_create_tg = st.form_submit_button("Cancelar")
            if cancel_create_tg:
                st.session_state["new_tg_form_nonce"] = new_tg_form_nonce + 1
                st.rerun(scope="fragment")
            if create_tg:
                names = {str(c.get("name", "")).strip().casefold() for c in telegram_configs}
                if not new_tg_name.strip() or new_tg_name.strip().casefold() in names:
                    st.error("Informe um nome e garanta que ele seja único.")
                else:
                    payload = {"name": new_tg_name.strip(), "enabled": bool(new_tg_enabled), "chat_id": new_tg_chat.strip(),
                        "notify_opening": TG_EVENT_OPENING in new_tg_events, "notify_movement": TG_EVENT_MOVEMENT in new_tg_events, "notify_closure": TG_EVENT_CLOSURE in new_tg_events}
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
                        st.session_state["new_tg_form_nonce"] = new_tg_form_nonce + 1
                        st.rerun(scope="fragment")
        for tg in telegram_configs:
            setting_id = tg["id"]
            tg_key = hashlib.sha256(setting_id.encode()).hexdigest()[:12]
            edit_tg_form_nonce = int(st.session_state.get(f"edit_tg_form_nonce_{tg_key}", 0) or 0)
            with st.expander(f"{tg['name']} · {'Ativa' if tg.get('enabled') else 'Desativada'}"):
                with st.form(f"edit_tg_{tg_key}_{edit_tg_form_nonce}"):
                    edit_name = st.text_input("Nome", value=tg.get("name", ""), max_chars=80)
                    edit_enabled = st.checkbox("Ativa", value=bool(tg.get("enabled")), key=f"tg_enabled_{tg_key}_{edit_tg_form_nonce}")
                    edit_token = st.text_input("Novo token (vazio preserva o token atual)", type="password", key=f"tg_token_{tg_key}_{edit_tg_form_nonce}")
                    edit_chat = st.text_input("ID numérico do chat ou grupo", value=tg.get("chat_id", ""), key=f"tg_chat_{tg_key}_{edit_tg_form_nonce}")
                    defaults = [code for code, flag in ((TG_EVENT_OPENING, "notify_opening"), (TG_EVENT_MOVEMENT, "notify_movement"), (TG_EVENT_CLOSURE, "notify_closure")) if tg.get(flag, True)]
                    edit_events = [tg_event_code(v) for v in st.multiselect("Eventos", list(TG_EVENTS), default=defaults, key=f"tg_events_{tg_key}_{edit_tg_form_nonce}", format_func=label_func(TG_EVENT_LABELS))]
                    edit_events = [code for code in edit_events if code]
                    confirm_delete_tg = st.checkbox("Confirmo excluir esta configuração", key=f"tg_delete_confirm_{tg_key}_{edit_tg_form_nonce}")
                    save_tg = st.form_submit_button("Salvar alterações", type="primary")
                    delete_tg = st.form_submit_button("Remover configuração Telegram")
                    cancel_tg = st.form_submit_button("Cancelar")
                if cancel_tg:
                    st.session_state[f"edit_tg_form_nonce_{tg_key}"] = edit_tg_form_nonce + 1
                    st.rerun(scope="fragment")
                if save_tg:
                    if not edit_name.strip() or any(c["id"] != setting_id and str(c.get("name", "")).strip().casefold() == edit_name.strip().casefold() for c in telegram_configs):
                        st.error("O nome é obrigatório e deve ser único.")
                    else:
                        merged = dict(tg); merged.update({"name": edit_name.strip(), "enabled": bool(edit_enabled), "chat_id": edit_chat.strip(),
                            "notify_opening": TG_EVENT_OPENING in edit_events, "notify_movement": TG_EVENT_MOVEMENT in edit_events, "notify_closure": TG_EVENT_CLOSURE in edit_events})
                        if edit_token.strip(): merged["bot_token"] = edit_token.strip()
                        try:
                            if edit_enabled: validate_telegram_settings(merged.get("bot_token", ""), merged["chat_id"])
                        except ValueError as exc: st.error(str(exc))
                        else:
                            save_integration_setting(setting_id, merged)
                            audit_event("UPDATE_TICKET_TELEGRAM_CONFIG", "integration", setting_id, {"name": merged["name"], "enabled": merged["enabled"], "chat_configured": bool(merged["chat_id"])})
                            st.success("Configuração atualizada.")
                            st.session_state[f"edit_tg_form_nonce_{tg_key}"] = edit_tg_form_nonce + 1
                            st.rerun(scope="fragment")
                if delete_tg:
                    if not confirm_delete_tg:
                        st.error("Marque a confirmação antes de remover.")
                    elif not is_admin():
                        st.error("Somente administradores podem remover configurações do Telegram.")
                    else:
                        if delete_integration_setting(setting_id):
                            audit_event("DELETE_TICKET_TELEGRAM_CONFIG", "integration", setting_id, {"name": tg.get("name", "")})
                            st.success("Configuração do Telegram removida."); st.rerun(scope="fragment")
                        else:
                            st.info("A configuração já havia sido removida.")
                if tg.get("enabled") and st.button("Enviar mensagem de teste", key=f"test_{hashlib.sha256(setting_id.encode()).hexdigest()[:12]}"):
                    try:
                        send_telegram_message(tg.get("bot_token", ""), tg.get("chat_id", ""), format_ticket_notification(0, "", "", "test"))
                        audit_event("TEST_TICKET_TELEGRAM_SENT", "integration", setting_id, {"result": "success"})
                        st.success("Mensagem de teste enviada ao destino configurado.")
                    except Exception:
                        audit_event("TEST_TICKET_TELEGRAM_FAILED", "integration", setting_id, {"error_type": "SendError"})
                        st.error("Não foi possível enviar. Confira token, destino, participação do bot e conectividade.")

    elif page == NAV_TICKET_ALERTS:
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
                st.rerun(scope="fragment")
        try:
            smtp_ready = bool(system_smtp_config().get("enabled"))
        except RuntimeError:
            smtp_ready = False
        if "E-mail" in initial_channels and not smtp_ready:
            st.warning("O canal de e-mail interno está selecionado, mas a conta de envio SMTP ainda não está habilitada.")
        st.caption("Atribuição envia também uma mensagem direta ao e-mail da conta responsável quando existe e o SMTP está habilitado.")

    elif page == NAV_EMAIL:
        if not is_admin():
            st.error("A configuração de e-mail está disponível somente para administradores.")
            st.stop()
        st.subheader("Envios por e-mail")
        smtp_accounts = load_smtp_accounts()
        st.caption("Notificações do sistema, propostas, atividades de chamados e respostas ao cliente usam as contas ativas abaixo: primeiro a atribuída ao usuário, depois a de “Todos”. Credenciais ficam cifradas no PostgreSQL e não são exibidas após salvar.")
        with st.expander("Contas SMTP e ativação", expanded=True):
            if smtp_accounts:
                smtp_rows = [{
                    "id": str(a.get("id")), "Ativa": bool(a.get("enabled")), "Nome": a.get("name"),
                    "E-mail": a.get("from_email") or a.get("smtp_username"), "Nome do remetente": a.get("sender_name") or "",
                    "Autenticação": smtp_auth_preset(smtp_auth_provider_from_config(a))["label"],
                    "Usuários": ", ".join(a.get("assigned_users", [])) or "Todos",
                } for a in smtp_accounts]
                edited_accounts = st.data_editor(
                    smtp_rows, hide_index=True, width="stretch", key="smtp_accounts_editor",
                    disabled=["Nome", "E-mail", "Nome do remetente", "Autenticação", "Usuários"],
                    column_config={"id": None, "Ativa": st.column_config.CheckboxColumn("Ativa", help="Marque para usar esta conta nos envios do sistema.")},
                )
                edited_records = edited_accounts.to_dict("records") if hasattr(edited_accounts, "to_dict") else list(edited_accounts or [])
                toggled = {str(row["id"]): bool(row["Ativa"]) for row in edited_records if isinstance(row, dict) and "id" in row}
                changed = [a for a in smtp_accounts if toggled.get(str(a.get("id")), bool(a.get("enabled"))) != bool(a.get("enabled"))]
                if changed:
                    save_smtp_accounts([dict(a, enabled=toggled.get(str(a.get("id")), bool(a.get("enabled")))) for a in smtp_accounts])
                    audit_event("UPDATE_SMTP_ACCOUNTS_ACTIVE", "integration", "smtp_accounts", {"changed": len(changed), "active_total": sum(toggled.values())})
                    st.rerun(scope="fragment")
                active_accounts = [a for a in smtp_accounts if a.get("enabled")]
                st.caption(f"{len(active_accounts)} de {len(smtp_accounts)} conta(s) ativa(s)." + ("" if active_accounts else " Sem conta ativa, os envios por e-mail do sistema ficam desligados."))
            account_choice = st.selectbox("Conta para criar ou editar", [SMTP_NEW_ACCOUNT, *[f"{a.get('name')} · {a.get('id')}" for a in smtp_accounts]], key="smtp_named_edit_choice",
                                          format_func=lambda v: "Nova conta" if v == SMTP_NEW_ACCOUNT else v)
            editing_id = account_choice.rsplit(" · ", 1)[-1] if account_choice != SMTP_NEW_ACCOUNT else ""
            editing_account = next((a for a in smtp_accounts if str(a.get("id")) == editing_id), {})
            named_default_provider = smtp_auth_provider_from_config(editing_account)
            named_provider = st.selectbox(
                "Provedor e autenticação", list(SMTP_AUTH_ORDER),
                index=list(SMTP_AUTH_ORDER).index(named_default_provider),
                format_func=lambda value: smtp_auth_preset(value)["label"],
                key=f"smtp_named_provider_{editing_id or 'nova'}",
                help="Microsoft 365 e Google (OAuth2) preenchem servidor, porta, TLS, URL do token e escopo padrão do provedor.",
            )
            named_scope_id = editing_id or "nova"
            named_preset = smtp_auth_preset(named_provider)
            named_provider_selected = named_provider not in {"password", "oauth2"}
            if named_provider_selected:
                st.caption(named_preset["help"])

            def _named_value(field: str) -> str:
                """Saved value for the current auth mode, otherwise the provider default."""
                if not named_provider_selected and editing_account:
                    return str(editing_account.get(field) or "")
                return str(named_preset[{"smtp_host": "host"}.get(field, field)] or "")

            with st.form("smtp_named_account_form"):
                account_name = st.text_input("Nome da conta SMTP", value=str(editing_account.get("name") or ""))
                account_email = st.text_input("Endereço remetente / usuário", value=str(editing_account.get("from_email") or editing_account.get("smtp_username") or ""))
                account_host = st.text_input("Servidor SMTP", value=_named_value("smtp_host") if named_provider_selected else str(editing_account.get("smtp_host") or ""), key=f"named_smtp_host_{named_scope_id}_{named_provider}")
                pc1, pc2 = st.columns(2)
                named_saved_security = str(editing_account.get("smtp_security") or "starttls")
                named_security_default = named_preset["security"] if named_provider_selected else named_saved_security
                account_port = pc1.number_input("Porta SMTP", 1, 65535, int(named_preset["port"]) if named_provider_selected else int(editing_account.get("smtp_port") or 587))
                account_security = pc2.selectbox("Segurança", ["starttls", "ssl"], index=1 if named_security_default == "ssl" else 0, format_func=lambda x: "SSL implícito" if x == "ssl" else "STARTTLS")
                account_auth = named_preset["auth_mode"]
                account_sender_name = st.text_input("Nome do remetente", value=str(editing_account.get("sender_name") or ""))
                account_password = st.text_input("Senha/token (vazio preserva ao editar)", type="password", key=f"named_smtp_password_{named_scope_id}_{named_provider}") if account_auth == "password" else ""
                oauth_url = oauth_client = oauth_secret = oauth_refresh = oauth_scope = ""
                if account_auth == "oauth2":
                    oauth_url = st.text_input("URL HTTPS do token OAuth2", value=_named_value("token_url") if named_provider_selected else str(editing_account.get("oauth_token_url") or ""))
                    oauth_client = st.text_input("OAuth2 client ID", value=str(editing_account.get("oauth_client_id") or ""))
                    oauth_secret = st.text_input("Client secret (vazio preserva ao editar)", type="password")
                    oauth_refresh = st.text_input("Refresh token (vazio preserva ao editar)", type="password")
                    oauth_scope = st.text_input("Escopo OAuth2", value=_named_value("scope") if named_provider_selected else str(editing_account.get("oauth_scope") or ""))
                with db() as users_conn:
                    active_usernames = [str(r[0]) for r in users_conn.execute("SELECT username FROM users WHERE active=1 ORDER BY username").fetchall()]
                selected_account_users = st.multiselect("Usuários autorizados (vazio = todos)", active_usernames, default=[v for v in editing_account.get("assigned_users", []) if v in active_usernames])
                account_enabled = st.checkbox("Habilitar conta", value=bool(editing_account.get("enabled", True)))
                save_named = st.form_submit_button("Salvar conta SMTP", type="primary")
                cancel_named = st.form_submit_button("Cancelar / limpar")
            if save_named:
                try:
                    if not all((account_name.strip(), account_email.strip(), account_host.strip())):
                        raise ValueError("Preencha nome, endereço e servidor.")
                    candidate = dict(editing_account)
                    candidate.update({"id": editing_id or secrets.token_hex(12), "name": account_name.strip(), "configuration_name": account_name.strip(), "smtp_host": account_host.strip(), "smtp_port": str(int(account_port)), "smtp_security": account_security, "smtp_username": account_email.strip(), "from_email": account_email.strip(), "sender_name": account_sender_name.strip(), "smtp_auth_mode": account_auth, "smtp_provider": named_provider, "enabled": account_enabled, "assigned_users": selected_account_users})
                    if account_auth == "password":
                        if account_password:
                            candidate["smtp_password"] = account_password
                        for key in ("oauth_token_url", "oauth_client_id", "oauth_client_secret", "oauth_refresh_token", "oauth_scope"):
                            candidate.pop(key, None)
                    else:
                        candidate.update({"oauth_token_url": oauth_url.strip(), "oauth_client_id": oauth_client.strip(), "oauth_scope": oauth_scope.strip()})
                        candidate.pop("smtp_password", None)
                        if oauth_secret: candidate["oauth_client_secret"] = oauth_secret
                        if oauth_refresh: candidate["oauth_refresh_token"] = oauth_refresh
                    validate_configured_email(candidate)
                    new_accounts = [a for a in smtp_accounts if str(a.get("id")) != str(candidate["id"])] + [candidate]
                    save_smtp_accounts(new_accounts)
                    st.success("Conta SMTP validada e salva com credenciais cifradas.")
                    st.rerun(scope="fragment")
                except Exception as exc:
                    st.error(f"Não foi possível validar/salvar a conta SMTP ({type(exc).__name__}): {exc}")
            elif cancel_named:
                st.info("Operação cancelada; nenhuma conta foi alterada.")
            if smtp_accounts:
                delete_account_label = st.selectbox("Remover conta", [f"{a.get('name')} · {a.get('id')}" for a in smtp_accounts], key="smtp_account_delete_select")
                if st.button("Excluir conta selecionada", key="smtp_account_delete_button"):
                    target_id = delete_account_label.rsplit(" · ", 1)[-1]
                    save_smtp_accounts([a for a in smtp_accounts if str(a.get("id")) != target_id])
                    st.rerun(scope="fragment")
        if any(a.get("enabled") for a in smtp_accounts):
            st.divider()
            st.caption("A validação da conta testa só a conexão e a autenticação. O teste abaixo envia um e-mail real pela conta escolhida.")
            test_accounts = [a for a in smtp_accounts if a.get("enabled")]
            tc1, tc2 = st.columns([2, 2])
            test_account_label = tc1.selectbox("Conta para enviar o teste", [f"{a.get('name')} · {a.get('id')}" for a in test_accounts], key="smtp_test_account")
            test_recipient = tc2.text_input("Destinatário do teste", value=(current_user() or {}).get("email", ""), key="smtp_test_recipient")
            if st.button("Enviar e-mail de teste", key="smtp_test_send"):
                test_account = next(a for a in test_accounts if f"{a.get('name')} · {a.get('id')}" == test_account_label)
                if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", test_recipient.strip()):
                    st.error("Informe um e-mail destinatário válido.")
                else:
                    try:
                        send_configured_email(test_account, test_recipient.strip(), "Teste Synapse Admin", "Este é um teste solicitado por um administrador.")
                        audit_event("SMTP_TEST_SENT", "integration", "smtp", {"recipient": test_recipient.strip(), "account_id": str(test_account.get("id"))})
                        st.success("Mensagem de teste enviada.")
                    except Exception as exc:
                        audit_event("SMTP_TEST_FAILED", "integration", "smtp", {"error_type": type(exc).__name__, "account_id": str(test_account.get("id"))})
                        st.error(str(exc))
        with st.expander("Assinaturas de e-mail", expanded=False):
            signatures = load_email_signatures()
            with st.form("email_signature_form"):
                sig_name = st.text_input("Nome da assinatura")
                sig_identity = st.text_input("Nome/identidade")
                sig_title = st.text_input("Cargo")
                sig_org = st.text_input("Organização")
                sig_phone = st.text_input("Telefone")
                sig_email = st.text_input("E-mail")
                sig_text = st.text_area("Texto adicional")
                with db() as users_conn:
                    signature_usernames = [str(r[0]) for r in users_conn.execute("SELECT username FROM users WHERE active=1 ORDER BY username").fetchall()]
                sig_users = st.multiselect("Usuário(s) que usarão esta assinatura (vazio = todos)", signature_usernames)
                sig_upload = st.file_uploader("Imagem inline (PNG/JPEG/GIF/WebP; até 4 MiB)", type=["png", "jpg", "jpeg", "gif", "webp"])
                if st.form_submit_button("Adicionar assinatura"):
                    signature = {"id": secrets.token_hex(12), "label": sig_name.strip() or f"Assinatura {len(signatures)+1}", "name": sig_identity, "title": sig_title, "organization": sig_org, "phone": sig_phone, "email": sig_email, "text": sig_text, "assigned_users": sig_users}
                    if sig_upload:
                        raw_image = sig_upload.getvalue()
                        mime, _ = validate_signature_image(raw_image, sig_upload.type)
                        signature["image_data"] = base64.b64encode(raw_image).decode("ascii")
                        signature["image_mime"] = mime
                    signatures.append(signature)
                    save_email_signatures(signatures)
                    st.success("Assinatura salva e atribuída.")
                    st.rerun(scope="fragment")
            if signatures:
                st.dataframe([{"Nome": s.get("label"), "Identidade": s.get("name"), "Cargo": s.get("title"), "E-mail": s.get("email"), "Usuários": ", ".join(s.get("assigned_users", [])) or "Todos"} for s in signatures], hide_index=True, width="stretch")
                sig_delete_label = st.selectbox("Remover assinatura", [f"{s.get('label')} · {s.get('id')}" for s in signatures], key="email_signature_delete_select")
                if st.button("Excluir assinatura selecionada", key="email_signature_delete_button"):
                    target = sig_delete_label.rsplit(" · ", 1)[-1]
                    save_email_signatures([s for s in signatures if str(s.get("id")) != target])
                    st.rerun(scope="fragment")
    elif page == NAV_TICKETS:
        if not can_access_tickets():
            st.error("Você não tem permissão para acessar os chamados.")
            st.stop()
        st.subheader("Chamados")
        try:
            with db() as conn:
                stale_attachment_keys = collect_orphaned_objects(conn)
            for stale_key in stale_attachment_keys:
                remove_blob(stale_key)
        except Exception:
            pass
        notice_failure = st.session_state.pop("ticket_client_notice_failed", "")
        if notice_failure:
            st.warning("A atividade foi registrada, mas o aviso ao cliente falhou: " + str(notice_failure)[:220] + ". Confira Email do sistema e a auditoria.")
        st.caption("Chamados de e-mail são categorizados apenas quando o domínio corresponde a um único cliente. Associação de máquina e registro de trabalho realizado são ações explícitas.")
        _ticket_view_initial = TICKET_VIEW_LEGACY.get(st.session_state.get("ticket_main_view") or "", TICKET_VIEW_LIST)
        if st.session_state.get("ticket_main_view") not in TICKET_VIEW_OPTIONS:
            st.session_state["ticket_main_view"] = _ticket_view_initial  # códigos; rótulos antigos convertidos
        ticket_main_view = st.radio("Visão de chamados", list(TICKET_VIEW_OPTIONS), index=TICKET_VIEW_OPTIONS.index(_ticket_view_initial),
                                    horizontal=True, key="ticket_main_view", format_func=lambda v: TICKET_VIEW_LABELS.get(v, v))
        if ticket_main_view == TICKET_VIEW_DASHBOARD:
            with db() as conn:
                stats_allowed_clients = current_user_allowed_client_ids(conn)
                stats_scope, stats_scope_params = sql_client_filter("t.client_id", stats_allowed_clients)
                stats_base = ["COALESCE(t.is_archived,0)=0"]
                stats_params = []
                if stats_scope:
                    stats_base.append(stats_scope)
                    stats_params.extend(stats_scope_params)
                stats_users = conn.execute("SELECT id,full_name,username,active FROM users WHERE dashboard_viewer=0 ORDER BY full_name,username").fetchall() if is_admin() else []
                grouped_stats = conn.execute(
                    "SELECT t.assigned_to,t.status,COUNT(*) AS total FROM tickets t WHERE " + " AND ".join(stats_base) + " GROUP BY t.assigned_to,t.status",
                    stats_params,
                ).fetchall()
                month_now = parse_timestamp(now()) or datetime.now().astimezone()
                months = ticket_month_labels(month_now, 12)
                first_month = f"{months[0][0]:04d}-{months[0][1]:02d}-01"
                stats_history_conditions = ["(t.created_at >= %s OR t.resolved_at >= %s)"]
                stats_history_params = [first_month, first_month]
                if stats_scope:
                    stats_history_conditions.append(stats_scope)
                    stats_history_params.extend(stats_scope_params)
                if is_admin():
                    stats_user_options = {"Todos os usuários": None, "Sem responsável": -1}
                    for user_row in stats_users:
                        inactive_tag = " · inativo" if not user_row["active"] else ""
                        stats_user_options[f"{user_row['full_name']} (@{user_row['username']}){inactive_tag}"] = int(user_row["id"])
                else:
                    stats_user_options = {f"Meus chamados · {current_user().get('full_name') or current_user().get('username')}": int(current_user()["id"])}
                stats_user_label = st.selectbox("Estatísticas por responsável", list(stats_user_options), key="ticket_statistics_user")
                stats_user_id = stats_user_options[stats_user_label]
                if stats_user_id is None:
                    history_user_clause = ""
                elif stats_user_id == -1:
                    history_user_clause = " AND t.assigned_to IS NULL"
                else:
                    history_user_clause = " AND t.assigned_to=%s"
                    stats_history_params.append(stats_user_id)
                monthly_history = conn.execute(
                    "SELECT t.created_at,t.resolved_at,t.status FROM tickets t WHERE " + " AND ".join(stats_history_conditions) + history_user_clause,
                    stats_history_params,
                ).fetchall()
            stats_by_user = {}
            for row in grouped_stats:
                uid = int(row["assigned_to"]) if row["assigned_to"] is not None else None
                item = stats_by_user.setdefault(uid, {"Total": 0, "Abertos": 0, "Aguardando cliente": 0, "Resolvidos": 0, "Fechados": 0, "Cancelados": 0})
                amount = int(row["total"])
                status_value = str(row["status"] or "")
                item["Total"] += amount
                if status_value in set(TICKET_STATUS_ACTIVE):
                    item["Abertos"] += amount
                if status_value == "Aguardando cliente":
                    item["Aguardando cliente"] += amount
                if status_value == TICKET_STATUS_RESOLVED:
                    item["Resolvidos"] += amount
                if status_value == TICKET_STATUS_CLOSED:
                    item["Fechados"] += amount
                if status_value == TICKET_STATUS_CANCELED:
                    item["Cancelados"] += amount
            if stats_user_id is None:
                selected_stats = {key: sum(value[key] for value in stats_by_user.values()) for key in ("Total", "Abertos", "Aguardando cliente", "Resolvidos", "Fechados", "Cancelados")}
            else:
                selected_stats = stats_by_user.get(None if stats_user_id == -1 else int(stats_user_id), {key: 0 for key in ("Total", "Abertos", "Aguardando cliente", "Resolvidos", "Fechados", "Cancelados")})
            metric_cols = st.columns(4)
            metric_cols[0].metric("Chamados", selected_stats["Total"])
            metric_cols[1].metric("Em aberto", selected_stats["Abertos"])
            metric_cols[2].metric("Aguardando cliente", selected_stats["Aguardando cliente"])
            metric_cols[3].metric("Resolvidos / fechados", selected_stats["Resolvidos"] + selected_stats["Fechados"])
            monthly_rows = aggregate_ticket_activity_by_month([dict(row) for row in monthly_history], months, parse_timestamp)
            month_frame = pd.DataFrame(monthly_rows).set_index("Mês")
            active_chart_mode = st.session_state.get("ui_theme_mode_control", "Escuro")
            chart_palette_options = INTERFACE_PALETTES.get(active_chart_mode, INTERFACE_PALETTES["Escuro"])
            chart_palette_name = st.session_state.get("ui_palette_control", next(iter(chart_palette_options)))
            chart_palette = chart_palette_options.get(chart_palette_name, next(iter(chart_palette_options.values())))
            chart_style = ticket_chart_style(chart_palette, active_chart_mode == "Escuro")
            stat_cols = st.columns([1.7, 1])
            with stat_cols[0]:
                st.markdown("**Chamados criados e finalizados por mês**")
                import plotly.graph_objects as go
                fig_month = go.Figure([
                    go.Bar(x=month_frame.index.tolist(), y=month_frame["Criados"].tolist(), name="Criados", marker_color="#38A7E8", hovertemplate="%{x}<br>Criados: %{y}<extra></extra>"),
                    go.Bar(x=month_frame.index.tolist(), y=month_frame["Finalizados"].tolist(), name="Finalizados", marker_color="#1769C2", hovertemplate="%{x}<br>Finalizados: %{y}<extra></extra>"),
                ])
                month_layout = {
                    **chart_style,
                    "xaxis": {**chart_style["xaxis"], "tickangle": -35, "title": None},
                    "yaxis": {**chart_style["yaxis"], "title": None},
                    "legend": {**chart_style["legend"], "orientation": "h", "x": 0, "y": -0.25},
                }
                fig_month.update_layout(**month_layout, height=320, margin={"l": 8, "r": 8, "t": 8, "b": 8}, barmode="group", bargap=0.28)
                st.plotly_chart(fig_month, theme=None, width="stretch", config={"displayModeBar": False})
            with stat_cols[1]:
                st.markdown("**Distribuição por status**")
                status_names = list(TICKET_STATUS_CODES)
                if stats_user_id is None:
                    status_totals = {name: sum(int(row["total"]) for row in grouped_stats if row["status"] == name) for name in status_names}
                else:
                    uid_for_status = None if stats_user_id == -1 else int(stats_user_id)
                    status_totals = {name: sum(int(row["total"]) for row in grouped_stats if row["status"] == name and (int(row["assigned_to"]) if row["assigned_to"] is not None else None) == uid_for_status) for name in status_names}
                status_frame = pd.DataFrame({"Chamados": status_totals}).loc[lambda frame: frame["Chamados"] > 0]
                if status_frame.empty:
                    st.info("Ainda não há chamados para este responsável.")
                else:
                    import plotly.graph_objects as go
                    status_colors = {
                        TICKET_STATUS_NEW: "#1F5EFF", TICKET_STATUS_TRIAGE: "#4389F5", TICKET_STATUS_IN_PROGRESS: "#1648D8",
                        TICKET_STATUS_WAITING_CLIENT: "#7BB9F4", TICKET_STATUS_RESOLVED: "#21A36A", TICKET_STATUS_CLOSED: "#147A50", TICKET_STATUS_CANCELED: "#D94A4A",
                    }
                    fig_status = go.Figure(go.Pie(
                        labels=status_frame.index.tolist(),
                        values=status_frame["Chamados"].tolist(),
                        hole=0.72,
                        sort=False,
                        textinfo="none",
                        marker={"colors": [status_colors.get(name, "#718096") for name in status_frame.index]},
                        hovertemplate="%{label}: %{value} (%{percent})<extra></extra>",
                    ))
                    status_layout = {**chart_style, "legend": {**chart_style["legend"], "orientation": "v", "x": 1.0, "y": 0.5}}
                    fig_status.update_layout(
                        **status_layout,
                        height=320,
                        margin={"l": 0, "r": 0, "t": 8, "b": 8},
                        showlegend=True,
                        annotations=[{"text": f"{int(status_frame['Chamados'].sum())}<br>Chamados", "x": 0.38, "y": 0.5, "showarrow": False, "font": {"size": 16, "color": chart_palette.get("text", "#E6EDF3")}}],
                    )
                    st.plotly_chart(fig_status, theme=None, width="stretch", config={"displayModeBar": False})
            if is_admin():
                stats_user_lines = []
                for uid, counts in stats_by_user.items():
                    if uid is None:
                        label = "Sem responsável"
                    else:
                        user_match = next((item for item in stats_users if int(item["id"]) == uid), None)
                        if user_match:
                            inactive_tag = " · inativo" if not user_match["active"] else ""
                            label = f"{user_match['full_name']} (@{user_match['username']}){inactive_tag}"
                        else:
                            label = f"Conta não disponível ({uid})"
                    stats_user_lines.append({"Responsável": label, **counts})
                st.markdown("**Resumo por usuário responsável**")
                if stats_user_lines:
                    st.dataframe(pd.DataFrame(stats_user_lines).sort_values(["Total", "Responsável"], ascending=[False, True]), hide_index=True, width="stretch")
                else:
                    st.info("Não há chamados ativos no escopo dos clientes disponíveis.")
            st.caption("A distribuição considera o responsável atual do chamado. Administradores veem todos os usuários; demais perfis veem somente seus próprios chamados e clientes autorizados.")
            st.stop()
        if can_manage_tickets():
            with st.expander("Criar chamado manual", expanded=False):
                create_client_options = {"Sem cliente / sem categorização": None, **client_selector_options(clients)}
                create_client_label = st.selectbox(
                    "Cliente", list(create_client_options), key="new_ticket_client",
                    on_change=lambda: st.session_state.__setitem__("new_ticket_machine", "Sem máquina"),
                )
                create_client_id = create_client_options[create_client_label]
                with db() as conn:
                    machine_rows = conn.execute("SELECT id,name,client_machine_number FROM machines WHERE client_id=%s ORDER BY name,id", (create_client_id,)).fetchall() if create_client_id else []
                    active_ticket_users = conn.execute("SELECT id,full_name,username FROM users WHERE active=1 AND role<>'admin' AND dashboard_viewer=0 ORDER BY full_name").fetchall()
                machine_options = {"Sem máquina": None}
                for row in machine_rows:
                    machine_options[f"{row['name']} ({machine_number_label(row['client_machine_number'])})"] = int(row["id"])
                assigned_options = {"Sem responsável": None, **{f"{row['full_name']} (@{row['username']})": int(row["id"]) for row in active_ticket_users}}
                new_requester = st.text_input("Solicitante")
                new_requester_email = st.text_input("E-mail do solicitante")
                new_ticket_subject = st.text_input("Assunto *", max_chars=200)
                new_ticket_description = st.text_area("Descrição", max_chars=8000, height=120)
                create_cols = st.columns(3)
                new_ticket_machine_label = create_cols[0].selectbox(
                    "Máquina", list(machine_options), key="new_ticket_machine", disabled=create_client_id is None,
                    help="Selecione um cliente primeiro; a lista contém somente as máquinas desse cliente.",
                )
                new_ticket_priority = create_cols[1].selectbox("Prioridade", ["Baixa", "Normal", "Alta", "Urgente"], index=1, key="new_ticket_priority")
                new_ticket_assignee_label = create_cols[2].selectbox("Responsável", list(assigned_options), key="new_ticket_assignee")
                ticket_custom_fields, ticket_custom_options = [], []
                try:
                    with db() as conn:
                        ticket_custom_fields = [dict(row) for row in conn.execute("SELECT id,name,parent_field_id,sort_order,required,enabled FROM ticket_custom_fields WHERE enabled=TRUE ORDER BY sort_order,id").fetchall()]
                        ticket_custom_options = [dict(row) for row in conn.execute("SELECT id,field_id,label,value,parent_option_id,sort_order,enabled FROM ticket_custom_field_options WHERE enabled=TRUE ORDER BY field_id,sort_order,id").fetchall()]
                except Exception:
                    ticket_custom_fields, ticket_custom_options = [], []
                custom_field_map = {int(row["id"]): row for row in ticket_custom_fields}
                options_by_field = {}
                for option in ticket_custom_options:
                    options_by_field.setdefault(int(option["field_id"]), []).append(option)
                # Render parent fields before their descendants, independent of the configured display order.
                ordered_custom_fields, pending_fields = [], list(ticket_custom_fields)
                while pending_fields:
                    ready = [row for row in pending_fields if row["parent_field_id"] is None or int(row["parent_field_id"]) in {int(x["id"]) for x in ordered_custom_fields}]
                    if not ready:
                        break
                    ready.sort(key=lambda row: (int(row["sort_order"]), int(row["id"])))
                    ordered_custom_fields.extend(ready)
                    pending_fields = [row for row in pending_fields if row not in ready]
                custom_selected_option_ids = {}
                for custom_field in ordered_custom_fields:
                    fid = int(custom_field["id"])
                    parent_id = custom_field["parent_field_id"]
                    parent_option = custom_selected_option_ids.get(int(parent_id)) if parent_id is not None else None
                    valid_options = [opt for opt in options_by_field.get(fid, []) if opt.get("parent_option_id") == parent_option]
                    if parent_id is not None and parent_option is None:
                        st.caption(f"{custom_field['name']}: selecione primeiro o campo superior.")
                        continue
                    option_labels = {f"{opt['label']}" + (f" — {opt['value']}" if opt["value"] else ""): int(opt["id"]) for opt in valid_options}
                    choices = ["— Selecione —"] + list(option_labels)
                    if not choices:
                        st.caption(f"{custom_field['name']}: nenhuma opção configurada para esta combinação.")
                        continue
                    chosen_label = st.selectbox(custom_field["name"] + (" *" if custom_field["required"] else ""), choices, key=f"new_ticket_custom_field_{fid}")
                    chosen_id = option_labels.get(chosen_label)
                    if chosen_id is not None:
                        custom_selected_option_ids[fid] = chosen_id
                if st.button("Criar chamado", type="primary", key="create_manual_ticket"):
                    try:
                        fields_for_validation = []
                        for field_row in ordered_custom_fields:
                            field_dict = dict(field_row)
                            field_dict["options"] = [dict(opt, enabled=True) for opt in options_by_field.get(int(field_row["id"]), [])]
                            fields_for_validation.append(field_dict)
                        selected_custom_values = validate_selected_options(fields_for_validation, custom_selected_option_ids)
                        for fid, selected_value in selected_custom_values.items():
                            selected_value["field_name"] = custom_field_map[fid]["name"]
                        for field_row in ordered_custom_fields:
                            if field_row["required"] and int(field_row["id"]) not in selected_custom_values:
                                parent_id = field_row["parent_field_id"]
                                if parent_id is None or int(parent_id) in selected_custom_values:
                                    raise ValueError(f"O campo {field_row['name']} é obrigatório.")
                        ticket_id = create_manual_ticket(create_client_id, machine_options[new_ticket_machine_label], new_requester, new_requester_email, new_ticket_subject, new_ticket_description, new_ticket_priority, assigned_options[new_ticket_assignee_label], selected_custom_values)
                        st.success(f"Chamado #{ticket_id} criado.")
                        st.rerun(scope="fragment")
                    except (ValueError, PermissionError) as exc:
                        st.error(str(exc))

        def _ticket_client_filter_options(conn):
            """Clientes acessíveis + 'Todos os clientes' (só quando o operador escolher)."""
            allowed = current_user_allowed_client_ids(conn)
            allowed_set = None if allowed is None else {int(cid) for cid in allowed}
            visible_clients = [c for c in clients if allowed_set is None or int(c["id"]) in allowed_set]
            options = {"Todos os clientes": "all"}
            if is_admin():
                options["Chamados sem cliente"] = "none"
            options.update({label: str(client_id) for label, client_id in client_selector_options(visible_clients).items()})
            return options

        def _load_ticket_client_filter(user_id):
            try:
                with db() as conn:
                    row = conn.execute("SELECT client_filter FROM ticket_user_preferences WHERE user_id=%s", (int(user_id),)).fetchone()
                return str(row["client_filter"] or "") if row else ""
            except Exception:
                return ""

        def _save_ticket_client_filter(user_id, value):
            try:
                with db() as conn:
                    conn.execute(
                        "INSERT INTO ticket_user_preferences(user_id,client_filter,updated_at) VALUES(%s,%s,%s) "
                        "ON CONFLICT(user_id) DO UPDATE SET client_filter=EXCLUDED.client_filter,updated_at=EXCLUDED.updated_at",
                        (int(user_id), str(value or ""), now()),
                    )
            except Exception:
                pass

        def _on_ticket_client_filter_change():
            if st.session_state.get("ticket_open_id") is not None:
                # Recriação do seletor depois do chamado aberto em tela própria: não é escolha do usuário.
                return
            st.session_state["_ticket_client_keep"] = st.session_state.get("ticket_client_filter")
            _save_ticket_client_filter(current_user()["id"], st.session_state.get("ticket_client_filter"))
            clear_ticket_selection(st.session_state)

        def _on_ticket_queue_change():
            # Guarda a aba fora da chave do widget: o Streamlit descarta o estado de widgets
            # que deixam de ser renderizados enquanto o chamado está aberto em tela própria.
            if st.session_state.get("ticket_open_id") is not None:
                return
            st.session_state["_ticket_queue_keep"] = st.session_state.get("ticket_queue_category")
            clear_ticket_selection(st.session_state)

        with db() as conn:
            assignee_catalog = conn.execute("SELECT id,full_name,username FROM users WHERE active=1 AND role<>'admin' AND dashboard_viewer=0 ORDER BY full_name").fetchall()
            active_ticket_users = conn.execute("SELECT id,full_name,username FROM users WHERE active=1 AND role<>'admin' AND dashboard_viewer=0 ORDER BY full_name").fetchall()
            ticket_client_options = _ticket_client_filter_options(conn)
        assignee_labels = {"Todos": None, "Sem responsável": -1, **{f"{u['full_name']} (@{u['username']})": int(u["id"]) for u in assignee_catalog}}
        queue_categories = visible_ticket_queue_categories(bool(is_admin()))
        if st.session_state.get("ticket_queue_category") not in queue_categories:
            st.session_state["ticket_queue_category"] = st.session_state.get("_ticket_queue_keep") if st.session_state.get("_ticket_queue_keep") in queue_categories else DEFAULT_TICKET_QUEUE_CATEGORY
        if st.session_state.get("ticket_queue_category") not in queue_categories:
            st.session_state["ticket_queue_category"] = DEFAULT_TICKET_QUEUE_CATEGORY
        ticket_query = """SELECT t.*,c.name AS client_name,c.company AS client_company,c.sla AS client_sla,c.ticket_notify_channels,c.ticket_telegram_chat_id,m.name AS machine_name,m.client_machine_number,u.full_name AS assignee_name
            FROM tickets t LEFT JOIN clients c ON c.id=t.client_id LEFT JOIN machines m ON m.id=t.machine_id LEFT JOIN users u ON u.id=t.assigned_to"""
        sla_now = parse_timestamp(now()) or datetime.now().astimezone()
        ticket_reply_available = ticket_reply_smtp_config() is not None or any(ticket_reply_smtp_config(item.get("id")) for item in load_smtp_accounts())
        # "Todos os clientes" só quando o operador escolher; a última escolha fica salva no perfil.
        # No primeiro acesso, a lista abre no primeiro cliente acessível (como na Monitoração).
        if "ticket_client_filter" not in st.session_state:
            stored_filter = _load_ticket_client_filter(current_user()["id"])
            first_client_label = next((label for label, value in ticket_client_options.items() if value not in ("all", "none")), "Todos os clientes")
            kept_filter = st.session_state.get("_ticket_client_keep")
            st.session_state["ticket_client_filter"] = kept_filter if kept_filter in ticket_client_options else (stored_filter if stored_filter in ticket_client_options else first_client_label)
            if not stored_filter:
                # Primeiro acesso: fixa o cliente inicial para que fechar o chamado volte ao mesmo filtro.
                _save_ticket_client_filter(current_user()["id"], st.session_state["ticket_client_filter"])
        opened_ticket_id = st.session_state.get("ticket_open_id")
        ticket_rows = []
        if opened_ticket_id is not None:
            with db() as conn:
                open_scope, open_scope_params = sql_client_filter("t.client_id", current_user_allowed_client_ids(conn))
                opened_conditions, opened_params = ["t.id=%s"], [int(opened_ticket_id)]
                if open_scope:
                    opened_conditions.append(open_scope)
                    opened_params.extend(open_scope_params)
                ticket_rows = conn.execute(ticket_query + " WHERE " + " AND ".join(opened_conditions), opened_params).fetchall()
            if not ticket_rows:
                clear_ticket_selection(st.session_state)
                opened_ticket_id = None
        if opened_ticket_id is not None:
            if st.button("← Voltar à lista", key="ticket_back_to_list"):
                if st.session_state.get("active_record_edit") == ("ticket", int(opened_ticket_id)):
                    release_ui_record_lock("ticket", int(opened_ticket_id))
                    st.session_state.pop("active_record_edit", None)
                clear_ticket_selection(st.session_state)
                st.rerun()
        else:
            if st.session_state.pop("ticket_edit_finished_notice", None):
                st.success("Edição concluída, bloqueio liberado e formulário limpo.")
            st.radio("Situação", queue_categories, index=None if "ticket_queue_category" in st.session_state else queue_categories.index(DEFAULT_TICKET_QUEUE_CATEGORY), horizontal=True, key="ticket_queue_category", on_change=_on_ticket_queue_change, label_visibility="collapsed",
                     captions=[None] * len(queue_categories))
            st.caption("Aguardando atendimento reúne chamados nos estados Novo e Em triagem.")
            filter_cols = st.columns([1.5, 2, 1.1, 1.6], vertical_alignment="bottom")
            ticket_client_label = filter_cols[0].selectbox("Cliente", list(ticket_client_options), key="ticket_client_filter", on_change=_on_ticket_client_filter_change,
                                                           help="Mostra os chamados do cliente escolhido. 'Todos os clientes' lista tudo o que você pode acessar; a escolha fica salva no seu perfil.")
            ticket_search = filter_cols[1].text_input("Buscar chamado", placeholder="Título, cliente, máquina ou solicitante", key="ticket_search_query").strip()
            priority_filter = filter_cols[2].selectbox("Prioridade", [FILTER_ALL, *TICKET_PRIORITIES], key="ticket_priority_filter", format_func=label_func({}, empty_label=TICKET_PRIORITY_ALL_LABEL))
            assignee_filter = filter_cols[3].selectbox("Responsável", list(assignee_labels), key="ticket_assignee_filter")
            reset_page_on_signature_change(
                st.session_state,
                page_key="ticket_page",
                signature_key="_ticket_page_filter_signature",
                signature=(queue_categories.index(st.session_state.get("ticket_queue_category", DEFAULT_TICKET_QUEUE_CATEGORY)), ticket_search, priority_filter, assignee_filter, ticket_client_label),
            )
            with db() as conn:
                category_predicate, category_params = ticket_queue_predicate(st.session_state.get("ticket_queue_category", DEFAULT_TICKET_QUEUE_CATEGORY), int(current_user()["id"]))
                t_conds, t_params = [category_predicate], list(category_params)
                selected_client_value = ticket_client_options.get(ticket_client_label, "all")
                if selected_client_value == "none":
                    t_conds.append("t.client_id IS NULL")
                elif selected_client_value != "all":
                    t_conds.append("t.client_id=%s")
                    t_params.append(int(selected_client_value))
                if priority_filter:
                    t_conds.append("t.priority=%s")
                    t_params.append(priority_filter)
                if ticket_search:
                    like = f"%{ticket_search[:150]}%"
                    t_conds.append("(t.subject LIKE %s OR t.description LIKE %s OR c.name LIKE %s OR c.company LIKE %s OR m.name LIKE %s OR t.requester_name LIKE %s OR t.requester_email LIKE %s)")
                    t_params.extend([like] * 7)
                selected_assignee = assignee_labels[assignee_filter]
                if selected_assignee == -1:
                    t_conds.append("t.assigned_to IS NULL")
                elif selected_assignee is not None:
                    t_conds.append("t.assigned_to=%s")
                    t_params.append(selected_assignee)
                t_scope, t_scope_params = sql_client_filter("t.client_id", current_user_allowed_client_ids(conn))
                if t_scope:
                    t_conds.append(t_scope)
                    t_params.extend(t_scope_params)
                archive_where = " WHERE " + " AND ".join(t_conds)
                total_ticket_rows = int(conn.execute("SELECT COUNT(*) FROM tickets t LEFT JOIN clients c ON c.id=t.client_id LEFT JOIN machines m ON m.id=t.machine_id" + archive_where, t_params).fetchone()[0])
                page_size = 100
                page_count = max(1, (total_ticket_rows + page_size - 1) // page_size)
                ticket_page = 1
                if page_count > 1:
                    ticket_page = int(st.number_input("Página", min_value=1, max_value=page_count, value=min(int(st.session_state.get("ticket_page", 1)), page_count), step=1, key="ticket_page"))
                ticket_rows = conn.execute(ticket_query + archive_where + " ORDER BY CASE t.status WHEN 'Fechado' THEN 2 WHEN 'Cancelado' THEN 3 WHEN 'Resolvido' THEN 1 ELSE 0 END,t.updated_at DESC,t.id DESC LIMIT %s OFFSET %s", [*t_params, page_size, (ticket_page - 1) * page_size]).fetchall()
                visible_due_ids = visible_overdue_ticket_ids(ticket_rows, sla_now)
                overdue_assigned_count = 0
                for sla_row in ticket_rows:
                    if sla_row["is_archived"] or sla_row["status"] in TICKET_STATUS_TERMINAL:
                        continue
                    ticket_sla_deadline(sla_row["created_at"], sla_row["client_sla"])
                    should_be_overdue = sla_row["id"] in visible_due_ids
                    if should_be_overdue and not sla_row["sla_overdue"]:
                        conn.execute("UPDATE tickets SET sla_overdue=1 WHERE id=%s AND COALESCE(sla_overdue,0)=0 AND COALESCE(sla_overdue_cleared_at,'')=''", (sla_row["id"],))
                        sla_row["sla_overdue"] = 1
                    if (bool(sla_row["sla_overdue"]) or should_be_overdue) and sla_row["assigned_to"] == current_user()["id"]:
                        overdue_assigned_count += 1
            summary_caption = f"{total_ticket_rows} chamado(s)"
            if page_count > 1:
                summary_caption += f" · página {ticket_page} de {page_count}"
            st.caption(summary_caption + " · Clique em uma linha para abrir o chamado.")
            if overdue_assigned_count:
                st.warning(f"Atenção: nesta página, {overdue_assigned_count} chamado(s) vencido(s) está(ão) atribuído(s) a você. O status desses chamados não foi alterado.")
            ticket_reply_notice = st.session_state.pop("ticket_reply_notice", None)
            if ticket_reply_notice:
                (st.success if ticket_reply_notice[0] == "success" else st.warning)(ticket_reply_notice[1])
            if not ticket_rows:
                st.info("Nenhum chamado corresponde ao filtro.")
            else:
                table_records = []
                for row in ticket_rows:
                    client_label = row["client_company"] or row["client_name"] or "Sem cliente"
                    responsible_label = row["assignee_name"] or "Na fila"
                    table_records.append({
                        "Código": int(row["id"]),
                        "Pr.": row["priority"],
                        "Criação": format_server_datetime(row["created_at"]),
                        "Alterado": format_server_datetime(row["updated_at"]),
                        "Status": row["status"],
                        "Assunto": row["subject"],
                        "Cliente": client_label,
                        "Solicitante": row["requester_name"] or row["requester_email"] or "—",
                        "Responsável": responsible_label,
                        "SLA": row["client_sla"] or "—",
                        "_ticket_id": int(row["id"]),
                    })
                table_frame = pd.DataFrame(table_records).drop(columns=["_ticket_id"])
                # The dataframe follows the app theme: a pandas Styler here only repainted the cells
                # (light background) while the header kept the dark-theme text, making it unreadable.
                themed_ticket_frame = table_frame
                table_event = st.dataframe(
                    themed_ticket_frame,
                    hide_index=True,
                    width="stretch",
                    height=min(560, max(180, 36 * len(table_records) + 38)),
                    on_select="rerun",
                    selection_mode="single-row",
                    key="ticket_list_table",
                )
                selected_rows = getattr(getattr(table_event, "selection", None), "rows", []) or []
                if selected_rows:
                    selected_index = int(selected_rows[-1])
                    if 0 <= selected_index < len(table_records):
                        opened_ticket_id = table_records[selected_index]["_ticket_id"]
                        st.session_state["ticket_open_id"] = opened_ticket_id
                        # A seleção chega num rerun do fragmento; o chamado abre no seguinte.
                        st.rerun(scope="fragment")
        shown_tickets = [row for row in ticket_rows if opened_ticket_id is not None and int(row["id"]) == int(opened_ticket_id)]
        active_edit = st.session_state.get("active_record_edit")
        for ticket in shown_tickets:
            tid = int(ticket["id"])
            ticket_edit_target = ("ticket", tid)
            ticket_terminal_read_only = ticket_is_read_only(ticket["status"])
            if ticket_terminal_read_only and active_edit == ticket_edit_target:
                release_ui_record_lock("ticket", tid)
                st.session_state.pop("active_record_edit", None)
                st.session_state.pop("pending_ticket_delete_id", None)
                active_edit = None
            can_edit_any_ticket_action = is_admin() or can_manage_tickets() or can_delete("tickets")
            # Bloqueio automático: abrir o chamado (aba de escrita) assume a edição para a sessão.
            ticket_lock_owned = False
            lock_conflict = False
            if can_edit_any_ticket_action and not ticket_terminal_read_only and not ticket["is_archived"]:
                if active_edit not in (None, ticket_edit_target):
                    lock_conflict = True
                elif ui_record_lock_owned("ticket", tid):
                    ticket_lock_owned = True
                    st.session_state["active_record_edit"] = ticket_edit_target
                elif acquire_ui_record_lock("ticket", tid):
                    st.session_state["active_record_edit"] = ticket_edit_target
                    ticket_lock_owned = True
                else:
                    lock_conflict = True
            ticket_is_editing = ticket_lock_owned
            client_title = ticket["client_company"] or ticket["client_name"] or "Sem cliente"
            machine_title = f" · {ticket['machine_name']} ({machine_number_label(ticket['client_machine_number'])})" if ticket["machine_name"] else ""
            st.markdown(f"### #{tid} · {html_lib.escape(str(ticket['subject']))}")
            meta_bits = [f"<b>{html_lib.escape(str(ticket['status']))}</b>", html_lib.escape(str(ticket["priority"])), html_lib.escape(client_title + machine_title)]
            meta_bits.append(html_lib.escape(ticket["assignee_name"] or "Na fila"))
            created_label = format_server_datetime(ticket.get("created_at"))
            meta_bits.append(("Recebido por e-mail em " if ticket["source"] == "E-mail" else "Criado em ") + created_label)
            if ticket["is_archived"]:
                meta_bits.append("Arquivado")
            st.markdown("<div class='syn-ticket-meta'>" + " · ".join(meta_bits) + "</div>", unsafe_allow_html=True)
            with db() as conn:
                scope_select = "a.scope" if ticket_attachment_scope_supported(conn) else "'internal' AS scope"
                ticket_file_rows = conn.execute(f"SELECT a.id,a.original_filename,a.uploaded_by,a.created_at,{scope_select},o.byte_size,o.mime_type,o.sha256,o.storage_key FROM ticket_attachments a JOIN ticket_attachment_objects o ON o.id=a.object_id WHERE a.ticket_id=%s ORDER BY a.created_at,a.id", (tid,)).fetchall()
            history_rows_for_timeline, ticket_activities, machine_activity = [], [], None
            with db() as conn:
                history_rows_for_timeline = conn.execute(ticket_history_query(is_admin()), (tid,)).fetchall()
                ticket_activities = conn.execute("SELECT id,activity_date,start_time,end_time,description,created_by,created_at,service_mode,cause,result FROM ticket_activities WHERE ticket_id=%s ORDER BY activity_date,start_time,id", (tid,)).fetchall()
                machine_activity = conn.execute("SELECT id,activity_date,start_time,end_time,description,created_at,service_mode,cause,result FROM machine_activities WHERE id=%s", (ticket["activity_id"],)).fetchone() if ticket.get("activity_id") else None
            effort_rows = [dict(row) for row in ticket_activities]
            if machine_activity:
                effort_rows.append(dict(machine_activity))
            total_effort_minutes = total_activity_minutes(effort_rows)
            left_col, right_col = st.columns([2.2, 1], gap="large")
            # ------------------------------------------------------------------
            # Coluna esquerda: descrição, classificação, interação e linha do tempo
            # ------------------------------------------------------------------
            with left_col:
                with st.container(border=True):
                    st.markdown("**" + ("E-mail de abertura" if ticket["source"] == "E-mail" else "Descrição do chamado") + "**")
                    requester_label = ticket["requester_name"] or ticket["requester_email"] or "solicitante"
                    st.caption(f"{requester_label} <{ticket['requester_email'] or '—'}> · {created_label} · origem: {ticket['source']}")
                    st.write(_plain_ticket_text(ticket["description"]) or "Sem descrição.")
                # A classificação aparece em uma única linha logo abaixo (render_ticket_classification).
                render_ticket_classification(ticket, can_edit=bool(not ticket_terminal_read_only and can_manage_tickets()))
                reply_recipient = str(ticket["requester_email"] or "").strip()
                reply_recipient_valid = bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", reply_recipient))
                reply_allowed = can_manage_tickets() and ticket_reply_available and reply_recipient_valid
                note_allowed = can_manage_tickets()
                activity_entry_allowed = can_manage_tickets() or can_log_ticket_activity()
                st.markdown("#### Interação com o chamado")
                available_write_tabs = [name for name, allowed in (("reply", reply_allowed), ("note", note_allowed), ("activity", activity_entry_allowed)) if allowed]
                if ticket_terminal_read_only:
                    st.info("Responder, registrar notas e registrar atividades ficam disponíveis depois que um administrador reabrir o chamado.")
                elif not available_write_tabs:
                    st.info("Seu perfil não tem permissão para responder, registrar notas ou registrar atividades neste chamado.")
                else:
                    write_tab_key = f"ticket_write_tab_{tid}"
                    if st.session_state.get(write_tab_key) not in available_write_tabs:
                        st.session_state[write_tab_key] = available_write_tabs[0]
                    current_write_tab = st.session_state[write_tab_key]
                    write_tab_labels = {"reply": "✉ Responder ao cliente", "note": "🔒 Nota interna", "activity": "⏱ Atividade"}
                    write_tab_help = {"reply": "Envia e-mail ao solicitante", "note": "Fica no chamado, sem envio ao cliente", "activity": "Registra trabalho, tempo, causa e resultado"}
                    tab_columns = st.columns(len(available_write_tabs))
                    for tab_index, tab_name in enumerate(available_write_tabs):
                        with tab_columns[tab_index]:
                            if st.button(write_tab_labels[tab_name], key=f"ticket_tab_{tab_name}_{tid}", width="stretch", type="primary" if tab_name == current_write_tab else "secondary", help=write_tab_help[tab_name]):
                                st.session_state[write_tab_key] = tab_name
                                st.rerun(scope="fragment")
                    st.caption(write_tab_help[current_write_tab] + ".")
                    if "reply" not in available_write_tabs and can_manage_tickets() and not ticket_terminal_read_only:
                        if not reply_recipient_valid:
                            st.caption("Responder ao cliente: informe o e-mail do solicitante (Triagem › associar cliente e máquina ou Editar chamado completo) para habilitar o envio.")
                        elif not ticket_reply_available:
                            st.caption("Responder ao cliente indisponível: " + (_ticket_reply_smtp_lookup()[1] or "nenhuma conta de e-mail compatível") + ". Ajuste em Configurações › Email do sistema ou em Chamados por E-mail.")
                    with st.container(border=True):
                        if ticket_lock_owned:
                            lock_cols = st.columns([4.2, 1.2], vertical_alignment="center")
                            lock_cols[0].markdown(f"🔒 **Você assumiu a edição deste chamado.** O bloqueio vale para a sua sessão até clicar em **Concluir edição** ou ficar {get_edit_lock_timeout_minutes()} minutos sem atividade.")
                            if lock_cols[1].button("Concluir edição", key=f"finish_ticket_edit_{tid}", width="stretch"):
                                release_ui_record_lock("ticket", tid)
                                st.session_state.pop("active_record_edit", None)
                                st.session_state.pop("pending_ticket_delete_id", None)
                                reset_ticket_activity_form(tid)
                                clear_ticket_selection(st.session_state)
                                st.session_state["ticket_edit_finished_notice"] = "Edição concluída, bloqueio liberado e formulário limpo."
                                st.rerun()
                        else:
                            st.warning("Este chamado está em edição por outro usuário ou por outra edição aberta. Escreva apenas quando o bloqueio for seu; o envio e as gravações ficam desabilitados até lá.")
                        if current_write_tab == "reply":
                            reply_body_key = f"ticket_reply_body_{tid}"
                            if st.session_state.pop(f"ticket_reply_sent_{tid}", False):
                                st.session_state[reply_body_key] = ""
                                st.session_state[f"ticket_reply_sent_notice_{tid}"] = f"E-mail enviado para {reply_recipient} e registrado no histórico."
                            if st.session_state.get(f"ticket_reply_sent_notice_{tid}"):
                                st.success(st.session_state.pop(f"ticket_reply_sent_notice_{tid}"))
                            st.caption(f"Para: **{ticket['requester_name'] or 'solicitante'} <{reply_recipient}>** · o e-mail vai somente para o solicitante.")
                            try:
                                with db() as conn:
                                    available_reply_templates = conn.execute("SELECT id,name,body FROM ticket_reply_templates WHERE enabled=TRUE ORDER BY name,id").fetchall()
                                    favorite_ids = {int(row["template_id"]) for row in conn.execute("SELECT template_id FROM ticket_reply_template_favorites WHERE user_id=%s", (int(current_user()["id"]),)).fetchall()}
                                    recent_work = conn.execute("SELECT service_mode,cause FROM ticket_activities WHERE ticket_id=%s ORDER BY activity_date DESC,start_time DESC,id DESC LIMIT 1", (tid,)).fetchone()
                                    if not recent_work and ticket.get("activity_id"):
                                        recent_work = conn.execute("SELECT service_mode,cause FROM machine_activities WHERE id=%s", (int(ticket["activity_id"]),)).fetchone()
                                    suggestion_rows = conn.execute("SELECT t.id,t.name,t.body,r.status,r.service_mode,r.cause FROM ticket_reply_suggestion_rules r JOIN ticket_reply_templates t ON t.id=r.template_id WHERE r.enabled=TRUE AND t.enabled=TRUE ORDER BY t.name,r.id").fetchall()
                            except Exception:
                                available_reply_templates, favorite_ids, recent_work, suggestion_rows = [], set(), None, []
                            reply_accounts = [item for item in load_smtp_accounts() if ticket_reply_smtp_config(item.get("id"))]
                            account_labels = {f"{item.get('name') or item.get('configuration_name') or 'Conta'} · {item.get('from_email') or item.get('smtp_username','')}": item.get("id") for item in reply_accounts}
                            available_signatures = load_email_signatures()
                            active_username = str(current_user().get("username") or "")
                            if not is_admin():
                                available_signatures = [item for item in available_signatures if not item.get("assigned_users") or active_username in {str(v) for v in item.get("assigned_users", [])}]
                            signature_labels = {str(item.get("label") or f"Assinatura {index}"): item for index, item in enumerate(available_signatures, 1)}
                            select_cols = st.columns([1.15, 1, 1.35, 1.9], vertical_alignment="bottom")
                            selected_account_label = select_cols[0].selectbox("Conta de envio", list(account_labels), key=f"ticket_reply_account_{tid}") if account_labels else ""
                            signature_label = select_cols[1].selectbox("Assinatura", ["Sem assinatura", *signature_labels], key=f"ticket_reply_signature_{tid}")
                            selected_signature = signature_labels.get(signature_label)
                            selected_ticket_status = str(st.session_state.get(f"ticket_status_{tid}", ticket["status"]))
                            suggested_ids = {int(row["id"]) for row in matching_reply_templates(suggestion_rows, status=selected_ticket_status, service_mode=str(recent_work["service_mode"] or "") if recent_work else "", cause=str(recent_work["cause"] or "") if recent_work else "")}
                            reply_template_labels = {"— Escrever resposta livre —": None}
                            for row in available_reply_templates:
                                template_id = int(row["id"])
                                marker = "Sugestão · " if template_id in suggested_ids else ""
                                marker += "★ " if template_id in favorite_ids else ""
                                reply_template_labels[f"{marker}{row['name']} · {template_id}"] = template_id
                            template_options = list(reply_template_labels)
                            template_key = f"ticket_reply_template_select_{tid}"
                            suggested_first = next((label for label in template_options[1:] if label.startswith("Sugestão · ")), None)
                            default_index = template_options.index(suggested_first) if suggested_first else 0
                            with select_cols[2]:
                                template_label = st.selectbox("Modelo de resposta", template_options, index=default_index, key=template_key,
                                                              help="Modelos com o marcador 'Sugestão' têm regra de sugestão compatível com o status, forma de atendimento e causa atuais. O administrador define as regras; o operador pode editar a mensagem antes de enviar.")
                                selected_template_id = reply_template_labels[template_label]
                                selected_template = next((row for row in available_reply_templates if selected_template_id is not None and int(row["id"]) == selected_template_id), None)
                            with select_cols[3]:
                                template_action_cols = st.columns([1.15, 2], vertical_alignment="bottom")
                                if selected_template:
                                    favorite_action = "★ Fixado" if selected_template_id in favorite_ids else "☆ Fixar"
                                    if template_action_cols[0].button(favorite_action, key=f"ticket_reply_favorite_{tid}_{selected_template_id}", width="stretch", help="Modelos fixados aparecem com ★ na lista de modelos."):
                                        with db() as conn:
                                            if selected_template_id in favorite_ids:
                                                conn.execute("DELETE FROM ticket_reply_template_favorites WHERE user_id=%s AND template_id=%s", (int(current_user()["id"]), selected_template_id))
                                            else:
                                                conn.execute("INSERT INTO ticket_reply_template_favorites(user_id,template_id) VALUES(%s,%s) ON CONFLICT DO NOTHING", (int(current_user()["id"]), selected_template_id))
                                        st.rerun(scope="fragment")
                                if template_action_cols[1].button("Carregar modelo", key=f"ticket_reply_load_{tid}", width="stretch", disabled=selected_template is None, help="Copia o texto do modelo para a mensagem; nada é enviado."):
                                    st.session_state[reply_body_key] = selected_template["body"] if selected_template else ""
                                    st.rerun(scope="fragment")
                            st.caption("Escolher ou editar um modelo não envia a mensagem; o envio ocorre somente ao pressionar o botão abaixo.")
                            reply_body = st.text_area("Mensagem", key=reply_body_key, max_chars=10000, height=180, help="Variáveis permitidas: [chamado], [assunto], [solicitante], [email_solicitante], [cliente], [maquina], [status], [prioridade], [categoria], [resolucao]. Exemplo: \"Seu chamado com o Assunto: [assunto] e número: #[chamado] foi finalizado com sucesso.\"")
                            try:
                                with db() as conn:
                                    reply_classification = ticket_classification_summary(conn, tid)
                                preview_reply = interpolate_ticket_reply(reply_body, ticket, ticket["client_company"] or ticket["client_name"] or "", ticket["machine_name"] or "", reply_classification)
                            except ValueError as exc:
                                preview_reply = ""
                                st.error(str(exc))
                            if preview_reply:
                                with st.expander("Pré-visualização da mensagem", expanded=False):
                                    st.code(preview_reply, language=None)
                            reply_files = st.file_uploader("Anexos desta resposta (vão ao cliente)", type=["pdf", "png", "jpg", "jpeg", "gif", "webp", "txt", "csv", "log", "md", "json", "docx", "xlsx", "odt", "ods", "zip"], accept_multiple_files=True, max_upload_size=20, key=f"ticket_reply_files_{tid}", help="Até cinco arquivos por e-mail, somando no máximo 12 MiB. Os arquivos também ficam no chamado, marcados como 'Vai ao cliente'.")
                            send_cols = st.columns([2.3, 3], vertical_alignment="center")
                            send_reply_now = send_cols[0].button(f"Enviar e-mail para {reply_recipient}", type="primary", key=f"ticket_reply_send_{tid}", width="stretch", disabled=not bool(preview_reply.strip()) or not ticket_lock_owned)
                            send_cols[1].caption("O envio fica registrado no histórico e na auditoria.")
                            if send_reply_now:
                                reply_uploads = []
                                try:
                                    reply_uploads = validate_uploads((uploaded_file.name, uploaded_file.getvalue()) for uploaded_file in (reply_files or []))
                                    if len(reply_uploads) > 5 or sum(item["size"] for item in reply_uploads) > 12 * 1024 * 1024:
                                        raise ValueError("O e-mail aceita até cinco anexos, somando no máximo 12 MiB.")
                                except ValueError as exc:
                                    st.error(f"Nenhum e-mail foi enviado: {exc}")
                                    reply_uploads = None
                                if reply_uploads is not None:
                                    if not can_manage_tickets():
                                        st.error("Sua permissão para responder foi revogada.")
                                    elif not ticket_lock_owned:
                                        st.error("Assuma a edição deste chamado (Concluir edição e abra novamente) antes de enviar a resposta.")
                                    else:
                                        try:
                                            with db() as conn:
                                                fresh_reply_ticket = conn.execute("SELECT client_id,status,is_archived FROM tickets WHERE id=%s", (tid,)).fetchone()
                                                if not fresh_reply_ticket or fresh_reply_ticket["is_archived"] or not is_client_allowed(conn, current_user(), fresh_reply_ticket["client_id"]):
                                                    raise PermissionError("O chamado não está disponível para esta conta.")
                                                if ticket_is_read_only(fresh_reply_ticket["status"]):
                                                    raise PermissionError("Chamados resolvidos/fechados são somente leitura; reabra antes de responder.")
                                                stamp = now()
                                                reply_subject = format_ticket_reply_subject(tid, ticket["subject"])
                                                attempt = conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Tentativa de resposta por e-mail',%s,%s,%s,%s,'comment') RETURNING id", (tid, reply_subject, preview_reply[:10000], current_user()["username"], stamp)).fetchone()
                                                audit_event("TICKET_CUSTOMER_REPLY_ATTEMPT", "ticket", tid, {"recipient_domain": reply_recipient.rsplit("@", 1)[-1].casefold(), "body_chars": len(preview_reply), "subject": reply_subject, "attachments": [item["filename"] for item in reply_uploads]}, connection=conn)
                                                conn.execute("UPDATE tickets SET updated_at=%s WHERE id=%s", (stamp, tid))
                                            try:
                                                send_ticket_customer_reply(ticket, preview_reply, account_labels.get(selected_account_label), selected_signature,
                                                                           attachments=[(item["filename"], item["mime_type"], item["content"]) for item in reply_uploads])
                                            except Exception as reply_exc:
                                                with db() as conn:
                                                    conn.execute("UPDATE ticket_history SET event_type='Falha no envio da resposta por e-mail' WHERE id=%s", (attempt["id"],))
                                                    audit_event("TICKET_CUSTOMER_REPLY_FAILED", "ticket", tid, {"recipient_domain": reply_recipient.rsplit("@", 1)[-1].casefold(), "error": smtp_failure_detail(reply_exc)[:220]}, connection=conn)
                                                raise
                                            with db() as conn:
                                                conn.execute("UPDATE ticket_history SET event_type='Resposta por e-mail enviada' WHERE id=%s", (attempt["id"],))
                                                audit_event("SEND_TICKET_CUSTOMER_REPLY", "ticket", tid, {"recipient_domain": reply_recipient.rsplit("@", 1)[-1].casefold(), "body_chars": len(preview_reply)}, connection=conn)
                                                for item in reply_uploads:
                                                    linked, attachment_id = persist_attachment(conn, tid, item, current_user()["username"], scope="client")
                                                    if linked:
                                                        audit_event("ADD_TICKET_ATTACHMENT", "ticket", tid, {"attachment_id": attachment_id, "sha256": item["sha256"], "size": item["size"], "scope": "client"}, connection=conn)
                                            touch_ui_record_lock("ticket", tid)
                                            st.session_state[f"ticket_reply_sent_{tid}"] = True
                                            st.rerun(scope="fragment")
                                        except Exception as exc:
                                            if isinstance(exc, (PermissionError, ValueError)) and str(exc):
                                                st.error(str(exc))
                                            else:
                                                st.error(f"Não foi possível confirmar o envio da resposta ({type(exc).__name__}). A tentativa permanece no histórico para auditoria; verifique a caixa do solicitante antes de tentar novamente para evitar duplicidade.")
                        elif current_write_tab == "note":
                            if st.session_state.get(f"ticket_comment_notice_{tid}"):
                                st.success(st.session_state.pop(f"ticket_comment_notice_{tid}"))
                            ticket_comment = st.text_area("Nota interna", max_chars=5000, height=140, key=f"ticket_comment_text_{tid}", help="Até 5.000 caracteres. A nota é interna e não é enviada ao cliente.")
                            note_files = st.file_uploader("Anexos internos (não vão ao cliente)", type=["pdf", "png", "jpg", "jpeg", "gif", "webp", "txt", "csv", "log", "md", "json", "docx", "xlsx", "odt", "ods", "zip"], accept_multiple_files=True, max_upload_size=20, key=f"ticket_note_files_{tid}", help="Os arquivos ficam no chamado e na linha do tempo, marcados como 'Interno'; nunca vão no e-mail.")
                            note_cols = st.columns([2.3, 3], vertical_alignment="center")
                            save_ticket_comment = note_cols[0].button("Salvar nota (não envia ao cliente)", type="primary", key=f"ticket_comment_save_{tid}", width="stretch", disabled=not ticket_lock_owned)
                            note_cols[1].caption("A equipe recebe um aviso interno no Telegram, quando configurado.")
                            if save_ticket_comment:
                                clean_comment = (ticket_comment or "").strip()
                                if not can_manage_tickets() or not ticket_lock_owned:
                                    st.error("Sua permissão ou bloqueio para atualizar chamados expirou.")
                                elif not clean_comment and not note_files:
                                    st.error("Digite uma nota ou anexe um arquivo antes de salvar.")
                                else:
                                    try:
                                        note_uploads = validate_uploads((uploaded_file.name, uploaded_file.getvalue()) for uploaded_file in (note_files or []))
                                    except ValueError as exc:
                                        note_uploads = None
                                        st.error(f"Nenhum anexo foi salvo: {exc}")
                                    if note_uploads is not None:
                                        stamp = now()
                                        with db() as conn:
                                            exists = conn.execute("SELECT id,client_id,status,is_archived FROM tickets WHERE id=%s", (tid,)).fetchone()
                                            if not exists or not is_client_allowed(conn, current_user(), exists["client_id"]):
                                                st.error("O chamado não está autorizado para esta conta.")
                                                st.stop()
                                            if exists["is_archived"] or ticket_is_read_only(exists["status"]):
                                                st.error("Chamados resolvidos/fechados ou arquivados não aceitam notas.")
                                                st.stop()
                                            if clean_comment:
                                                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Comentário','',%s,%s,%s,'comment')", (tid, clean_comment, current_user()["username"], stamp))
                                            saved_note_files = 0
                                            for item in note_uploads:
                                                linked, attachment_id = persist_attachment(conn, tid, item, current_user()["username"], scope="internal")
                                                if linked:
                                                    saved_note_files += 1
                                                    audit_event("ADD_TICKET_ATTACHMENT", "ticket", tid, {"attachment_id": attachment_id, "sha256": item["sha256"], "size": item["size"], "scope": "internal"}, connection=conn)
                                            conn.execute("UPDATE tickets SET updated_at=%s WHERE id=%s", (stamp, tid))
                                            audit_event("ADD_TICKET_COMMENT", "ticket", tid, {"comment_chars": len(clean_comment), "attachments": saved_note_files}, connection=conn)
                                        if clean_comment:
                                            send_ticket_telegram_notification(tid, "movement", "Nova nota interna registrada no chamado")
                                        touch_ui_record_lock("ticket", tid)
                                        st.session_state[f"ticket_comment_notice_{tid}"] = ("Nota registrada no chamado. Nenhum aviso foi enviado ao cliente." if clean_comment else "Anexo interno salvo no chamado.")
                                        st.rerun(scope="fragment")
                        elif current_write_tab == "activity":
                            if st.session_state.pop(f"ticket_activity_reset_{tid}", False):
                                reset_ticket_activity_form(tid)
                            activity_gen = int(st.session_state.get(f"ticket_activity_gen_{tid}", 0) or 0)
                            if st.session_state.get(f"ticket_activity_notice_{tid}"):
                                st.success(st.session_state.pop(f"ticket_activity_notice_{tid}"))
                            if st.session_state.pop(f"ticket_activity_cancel_notice_{tid}", False):
                                st.info("Formulário limpo. Nada foi registrado.")
                            machine_option_available = bool(ticket["machine_id"]) and not ticket["activity_id"]
                            kind_key = f"ticket_activity_kind_{tid}_{activity_gen}"
                            kind_options = [ACTIVITY_MODE_TICKET, ACTIVITY_MODE_MACHINE] if machine_option_available else [ACTIVITY_MODE_TICKET]
                            if st.session_state.get(kind_key) not in kind_options:
                                st.session_state[kind_key] = kind_options[0]
                            top_cols = st.columns([1.3, 1, 1.1])
                            activity_mode = top_cols[0].selectbox("Tipo", kind_options, key=kind_key,
                                                                  help="A atividade de máquina entra no histórico da máquina associada ao chamado.", format_func=activity_mode_label)
                            activity_day = top_cols[1].date_input("Data da atividade", value=date.today(), key=f"ticket_unified_date_{tid}_{activity_gen}")
                            time_mode_key = f"ticket_time_mode_{tid}_{activity_gen}"
                            if time_mode_code(st.session_state.get(time_mode_key)) != st.session_state.get(time_mode_key):
                                st.session_state[time_mode_key] = time_mode_code(st.session_state.get(time_mode_key))
                            time_mode = time_mode_code(top_cols[2].selectbox("Tempo", list(TIME_MODE_OPTIONS), key=time_mode_key, format_func=label_func(TIME_MODE_LABELS),
                                                              help="Sem tempo, a atividade não soma minutos no relatório de tempo de atendimento."))
                            work_start = work_end = None
                            if time_mode == TIME_MODE_RANGE:
                                time_cols = st.columns(2)
                                work_start = time_cols[0].time_input("Hora de início", value=None, key=f"ticket_unified_start_{tid}_{activity_gen}")
                                work_end = time_cols[1].time_input("Hora de fim", value=None, key=f"ticket_unified_end_{tid}_{activity_gen}")
                            elif time_mode == TIME_MODE_STOPWATCH:
                                _ticket_stopwatch_fragment(tid)
                            activity_description = st.text_area("Descrição da atividade", max_chars=MAX_ACTIVITY_DESCRIPTION, height=100, key=f"ticket_unified_desc_{tid}_{activity_gen}")
                            category_cols = st.columns(3)
                            activity_service_mode = category_cols[0].selectbox("Forma de atendimento", [FILTER_ALL, *SERVICE_MODES], key=f"ticket_work_mode_{tid}_{activity_gen}", format_func=label_func({}, empty_label="Não informado"))
                            activity_cause = category_cols[1].selectbox("Causa", [FILTER_ALL, *WORK_CAUSES], key=f"ticket_work_cause_{tid}_{activity_gen}", format_func=label_func({}, empty_label="Não informada"))
                            result_widget_key = f"ticket_work_result_{tid}_{activity_gen}"
                            result_options = [FILTER_ALL, *WORK_RESULTS]
                            if st.session_state.get(result_widget_key) not in result_options:
                                st.session_state[result_widget_key] = FILTER_ALL
                            activity_result = category_cols[2].selectbox("Resultado do atendimento", result_options, key=result_widget_key, format_func=label_func({}, empty_label="Não informado"), help="Descreve somente o desfecho operacional desta atividade; o status do chamado muda no painel Resumo do chamado.")
                            confirm_executed = True
                            if activity_mode == ACTIVITY_MODE_MACHINE:
                                st.warning("A atividade será registrada no histórico da máquina associada ao chamado.")
                                confirm_executed = st.checkbox("Confirmo que a atividade foi realmente executada", key=f"ticket_unified_confirm_{tid}_{activity_gen}")
                            notify_client = st.checkbox("Notificar o cliente sobre esta atividade", key=f"ticket_activity_notify_client_{tid}_{activity_gen}",
                                                        help="Desmarcada por padrão. Sem esta marcação, nada é enviado ao cliente.")
                            client_channels_selected: list[str] = []
                            client_email_options: dict[str, str] = {}
                            client_email_label = "Não enviar e-mail"
                            if notify_client:
                                try:
                                    client_preferences = json.loads(ticket["ticket_notify_channels"] or "[]")
                                except (TypeError, json.JSONDecodeError):
                                    client_preferences = []
                                client_preferences = [channel for channel in client_preferences if channel in ("E-mail", "Telegram")] if isinstance(client_preferences, list) else []
                                # E-mail é sempre o canal padrão do aviso.
                                client_channels_selected_default = ["E-mail"] + [channel for channel in ("Telegram",) if channel in client_preferences]
                                requester_address = str(ticket["requester_email"] or "").strip()
                                if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", requester_address):
                                    client_email_options[f"{requester_address} · abertura do chamado"] = requester_address
                                if ticket["client_id"]:
                                    with db() as conn:
                                        client_email_rows = conn.execute("SELECT email FROM clients WHERE id=%s AND TRIM(COALESCE(email,''))<>'' UNION ALL SELECT email FROM client_emails WHERE client_id=%s ORDER BY email", (ticket["client_id"], ticket["client_id"])).fetchall()
                                    contact_index = 0
                                    for email_row in client_email_rows:
                                        address = email_row["email"].strip()
                                        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address) or address.lower() == requester_address.lower():
                                            continue
                                        contact_index += 1
                                        client_email_options[f"{address} · contato {contact_index}"] = address
                                client_email_options["Não enviar e-mail"] = ""
                                notify_cols = st.columns([1, 1.2], vertical_alignment="bottom")
                                client_channels_selected = notify_cols[0].multiselect("Canais deste aviso", ["E-mail", "Telegram"], default=client_channels_selected_default, key=f"ticket_activity_client_channels_{tid}_{activity_gen}", placeholder="Selecione os canais")
                                client_email_label = notify_cols[1].selectbox("E-mail de resposta ao cliente", list(client_email_options), index=0, key=f"ticket_activity_client_email_{tid}_{activity_gen}",
                                                                              help="Por padrão, o e-mail usado para abrir o chamado (solicitante).")
                                if ticket["ticket_telegram_chat_id"]:
                                    st.caption("Chat Telegram do cliente configurado.")
                                elif "Telegram" in client_channels_selected:
                                    st.warning("O cliente não tem ID de chat Telegram cadastrado.")
                            submit_cols = st.columns([2.3, 1.3, 3], vertical_alignment="center")
                            submit_activity = submit_cols[0].button("Registrar atividade", type="primary", key=f"ticket_activity_submit_{tid}", width="stretch",
                                                                    disabled=not ticket_lock_owned or ticket["is_archived"] or not activity_entry_allowed)
                            if submit_cols[1].button("Cancelar", key=f"ticket_activity_cancel_{tid}", width="stretch"):
                                st.session_state[f"ticket_activity_reset_{tid}"] = True
                                st.session_state[f"ticket_activity_cancel_notice_{tid}"] = True
                                st.rerun(scope="fragment")
                            submit_cols[2].caption("A atividade não altera o status do chamado.")
                            if submit_activity:
                                if not (can_manage_tickets() or can_log_ticket_activity()):
                                    st.error("Sua permissão para atualizar chamados foi revogada.")
                                    st.stop()
                                if not ticket_lock_owned:
                                    st.error("O bloqueio do chamado expirou. Nenhuma alteração foi salva; abra o chamado novamente.")
                                    st.stop()
                                stopwatch_state = st.session_state.get(f"ticket_stopwatch_{tid}") if time_mode == TIME_MODE_STOPWATCH else None
                                if time_mode == TIME_MODE_STOPWATCH:
                                    stopped = (stopwatch_state or {}).get("stopped") or {}
                                    try:
                                        start_text, end_text = activity_time_fields(time_mode, stopped.get("start"), stopped.get("end"))
                                    except ValueError as exc:
                                        st.error(str(exc))
                                        st.stop()
                                else:
                                    try:
                                        start_text, end_text = activity_time_fields(time_mode, work_start, work_end)
                                    except ValueError as exc:
                                        st.error(str(exc))
                                        st.stop()
                                if not activity_description or not activity_description.strip():
                                    st.error("Informe a descrição da atividade.")
                                    st.stop()
                                if len(activity_description.strip()) > MAX_ACTIVITY_DESCRIPTION:
                                    st.error(f"A descrição deve ter até {MAX_ACTIVITY_DESCRIPTION} caracteres.")
                                    st.stop()
                                if activity_mode == ACTIVITY_MODE_MACHINE and not confirm_executed:
                                    st.error("Confirme que a atividade de máquina foi realmente executada.")
                                    st.stop()
                                if notify_client and (not client_channels_selected or ("E-mail" in client_channels_selected and not client_email_options[client_email_label]) or ("Telegram" in client_channels_selected and not ticket["ticket_telegram_chat_id"])):
                                    st.error("Para notificar o cliente, selecione pelo menos um canal e informe um contato válido.")
                                    st.stop()
                                stamp = now()
                                with db() as conn:
                                    fresh = conn.execute("SELECT client_id,machine_id,status,activity_id,is_archived FROM tickets WHERE id=%s", (tid,)).fetchone()
                                    if not fresh or fresh["is_archived"] or not is_client_allowed(conn, current_user(), fresh["client_id"]):
                                        st.error("O chamado não está autorizado ou foi arquivado.")
                                        st.stop()
                                    if ticket_is_read_only(fresh["status"]):
                                        st.error("Chamados resolvidos/fechados são somente leitura; use a reabertura administrativa.")
                                        st.stop()
                                    if activity_mode == ACTIVITY_MODE_MACHINE:
                                        if not fresh["machine_id"] or fresh["activity_id"]:
                                            st.error("O chamado não tem máquina associada ou já possui atividade de máquina registrada.")
                                            st.stop()
                                        machine_owner = conn.execute("SELECT client_id FROM machines WHERE id=%s", (fresh["machine_id"],)).fetchone()
                                        if not machine_owner or machine_owner["client_id"] != fresh["client_id"]:
                                            st.error("A máquina do chamado não pertence ao cliente associado.")
                                            st.stop()
                                        machine_activity_row = conn.execute("INSERT INTO machine_activities(machine_id,activity_date,start_time,end_time,description,created_at,service_mode,cause,result) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id", (fresh["machine_id"], activity_day.isoformat(), start_text, end_text, activity_description.strip(), stamp, activity_service_mode, activity_cause, activity_result)).fetchone()
                                        conn.execute("UPDATE tickets SET activity_id=%s WHERE id=%s", (machine_activity_row["id"], tid))
                                        conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Atividade registrada','',%s,%s,%s,'activity')", (tid, f"machine_activity_id={machine_activity_row['id']}; atividade executada e confirmada", current_user()["username"], stamp))
                                        audit_event("CREATE_TICKET_MACHINE_ACTIVITY", "ticket", tid, {"machine_id": fresh["machine_id"], "activity_id": machine_activity_row["id"], "description_chars": len(activity_description.strip()), "start_time": start_text, "end_time": end_text}, connection=conn)
                                    else:
                                        activity_row = conn.execute("INSERT INTO ticket_activities(ticket_id,activity_date,start_time,end_time,description,created_by,created_at,service_mode,cause,result) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id", (tid, activity_day.isoformat(), start_text, end_text, activity_description.strip(), current_user()["username"], stamp, activity_service_mode, activity_cause, activity_result)).fetchone()
                                        time_label = activity_time_label({"start_time": start_text, "end_time": end_text})
                                        activity_summary = f"{activity_day.isoformat()} {time_label}: {activity_description.strip()}"
                                        conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Atividade do chamado','',%s,%s,%s,'activity')", (tid, activity_summary, current_user()["username"], stamp))
                                        audit_event("ADD_TICKET_ACTIVITY", "ticket", tid, {"ticket_activity_id": activity_row["id"], "activity_date": activity_day.isoformat(), "start_time": start_text, "end_time": end_text, "description_chars": len(activity_description.strip())}, connection=conn)
                                    conn.execute("UPDATE tickets SET updated_at=%s WHERE id=%s", (stamp, tid))
                                send_ticket_telegram_notification(tid, "movement", "Nova atividade registrada no chamado")
                                notice = "Atividade registrada no histórico do chamado."
                                if notify_client:
                                    selected_email = client_email_options[client_email_label] if "E-mail" in client_channels_selected else ""
                                    selected_chat = ticket["ticket_telegram_chat_id"] if "Telegram" in client_channels_selected else ""
                                    customer_notice = notify_client_ticket_activity(tid, email_address=selected_email, telegram_chat_id=selected_chat, details=activity_description.strip())
                                    notice += " Aviso enviado ao cliente." if not customer_notice.get("failed") else " O aviso ao cliente falhou."
                                    if customer_notice.get("failed"):
                                        st.session_state["ticket_client_notice_failed"] = customer_notice.get("error") or "erro desconhecido"
                                if time_mode == TIME_MODE_STOPWATCH:
                                    st.session_state.pop(f"ticket_stopwatch_{tid}", None)
                                touch_ui_record_lock("ticket", tid)
                                st.session_state[f"ticket_activity_notice_{tid}"] = notice
                                st.session_state[f"ticket_activity_reset_{tid}"] = True
                                st.rerun(scope="fragment")
                ticket_files_by_id = {attached_file["id"]: attached_file for attached_file in ticket_file_rows}
                image_preview_key = f"ticket_attachment_preview_{tid}"
                if ticket_file_rows:
                    with st.expander(f"Anexos do chamado ({len(ticket_file_rows)})"):
                        for attached_file in ticket_file_rows:
                            file_mb = int(attached_file["byte_size"]) / (1024 * 1024)
                            scope_label = attachment_scope_display(attached_file["scope"])
                            st.caption(f"{attached_file['original_filename']} · {file_mb:.2f} MiB · {scope_label} · enviado por {attached_file['uploaded_by']} · {format_server_datetime(attached_file['created_at'])}")
                            preview_shown = st.session_state.get(image_preview_key) == attached_file["id"]
                            attachment_actions = st.columns([1.5, 1.3, 3.2], vertical_alignment="center")
                            if attachment_actions[0].button("Preparar download", key=f"ticket_attachment_prepare_{attached_file['id']}", width="stretch"):
                                try:
                                    file_bytes = read_blob(attached_file["storage_key"], attached_file["sha256"].strip(), int(attached_file["byte_size"]))
                                    st.download_button("Baixar arquivo", data=file_bytes, file_name=attached_file["original_filename"], mime=attached_file["mime_type"], key=f"ticket_attachment_download_{attached_file['id']}")
                                except Exception:
                                    st.error("Não foi possível validar ou ler o anexo. O arquivo pode estar ausente ou ter sido alterado.")
                            if attachment_is_previewable_image(attached_file["mime_type"], attached_file["original_filename"]):
                                if attachment_actions[1].button("Ocultar imagem" if preview_shown else "Exibir imagem", key=f"ticket_attachment_preview_button_{attached_file['id']}", width="stretch"):
                                    st.session_state[image_preview_key] = None if preview_shown else attached_file["id"]
                                    st.rerun(scope="fragment")
                                if preview_shown:
                                    try:
                                        image_bytes = read_blob(attached_file["storage_key"], attached_file["sha256"].strip(), int(attached_file["byte_size"]))
                                        if attachment_is_previewable_image(attached_file["mime_type"], attached_file["original_filename"], image_bytes):
                                            st.image(image_bytes, caption=attached_file["original_filename"], width=640)
                                        else:
                                            st.error("O conteúdo do arquivo não corresponde a uma imagem suportada.")
                                    except Exception:
                                        st.error("Não foi possível ler a imagem. O arquivo pode estar ausente ou ter sido alterado.")
                # ----------------------------------------------------------
                # Linha do tempo
                # ----------------------------------------------------------
                show_complete_ticket_history = is_admin()
                timeline_sources = []
                if ticket["source"] == "E-mail" and ticket["description"]:
                    # O texto de abertura já aparece no topo; a linha do tempo só registra o evento.
                    timeline_sources.append({"created_at": ticket["created_at"], "event_type": "E-mail recebido — abertura do chamado" if show_complete_ticket_history else "Comentário recebido por e-mail — abertura do chamado", "category": "email" if show_complete_ticket_history else "comment", "description": "E-mail de abertura (ver descrição acima).", "actor": ticket["requester_name"] or ticket["requester_email"], "source_id": tid})
                for row in history_rows_for_timeline:
                    if row["entry_kind"] == "activity" and ((row["event_type"] == "Atividade do chamado" and ticket_activities) or (row["event_type"] == "Atividade registrada" and machine_activity)):
                        continue
                    details = str(row["new_value"] or "")
                    if not details and row["old_value"]:
                        details = f"{row['old_value']} → {row['new_value']}"
                    timeline_sources.append({"created_at": row["created_at"], "event_type": row["event_type"], "category": row["entry_kind"], "description": details, "actor": row["actor"], "source_id": 0})
                for row in ticket_activities:
                    labels = [f"Forma: {row.get('service_mode')}" if row.get("service_mode") else "", f"Causa: {row.get('cause')}" if row.get("cause") else "", f"Resultado: {row.get('result')}" if row.get("result") else "", activity_time_label(row)]
                    detail = str(row["description"] or "")
                    detail += "\n" + " · ".join(label for label in labels if label)
                    timeline_sources.append({"created_at": f"{row['activity_date']} {row['start_time']}", "display_at": format_local_activity_datetime(row["activity_date"], row["start_time"]), "event_type": "Atividade do chamado", "category": "activity", "description": detail, "actor": row["created_by"], "source_id": row["id"]})
                if machine_activity:
                    machine_history_event = next((row for row in history_rows_for_timeline if row["event_type"] == "Atividade registrada" and f"machine_activity_id={machine_activity['id']}" in str(row["new_value"] or "")), None)
                    labels = [f"Forma: {machine_activity['service_mode']}" if machine_activity["service_mode"] else "", f"Causa: {machine_activity['cause']}" if machine_activity["cause"] else "", f"Resultado: {machine_activity['result']}" if machine_activity["result"] else "", activity_time_label(machine_activity)]
                    detail = str(machine_activity["description"] or "")
                    detail += "\n" + " · ".join(label for label in labels if label)
                    timeline_sources.append({"created_at": f"{machine_activity['activity_date']} {machine_activity['start_time']}", "display_at": format_local_activity_datetime(machine_activity["activity_date"], machine_activity["start_time"]), "event_type": "Atividade de máquina executada", "category": "machine_activity", "description": detail, "actor": machine_history_event["actor"] if show_complete_ticket_history and machine_history_event else "Equipe de atendimento", "source_id": machine_activity["id"]})
                for attached_file in ticket_file_rows:
                    scope_label = attachment_scope_display(attached_file["scope"])
                    timeline_sources.append({"created_at": attached_file["created_at"], "event_type": attachment_timeline_event_type(attached_file["scope"]), "category": "attachment", "description": f"{attached_file['original_filename']} · {int(attached_file['byte_size']) / (1024 * 1024):.2f} MiB · {scope_label}", "actor": attached_file["uploaded_by"], "source_id": attached_file["id"]})
                visible_sources = visible_timeline_events(timeline_sources, is_admin=show_complete_ticket_history)
                timeline_items = build_timeline(visible_sources, limit=500)
                for item in timeline_items:
                    item["kind"] = timeline_kind(item)
                kinds_key = f"ticket_timeline_kinds_{tid}"
                available_kinds = [kind for kind in ("client", "recv", "internal", "system")
                                   if any(item["kind"] == kind for item in timeline_items)]
                with st.expander(f"Linha do tempo do chamado ({len(timeline_items)} eventos)", expanded=True):
                    if not timeline_items:
                        st.caption("Ainda não há interações registradas na linha do tempo.")
                    else:
                        st.markdown(timeline_filter_styles(tid, available_kinds), unsafe_allow_html=True)
                        try:
                            seeded = kinds_key in st.session_state
                            selected_kinds = st.pills("Mostrar", available_kinds, selection_mode="multi", default=None if seeded else list(available_kinds), key=kinds_key,
                                                      format_func=lambda kind: TIMELINE_KIND_LABELS.get(kind, "Sistema"))
                        except AttributeError:
                            selected_kinds = st.multiselect("Mostrar", available_kinds, default=list(available_kinds), key=kinds_key,
                                                            format_func=lambda kind: TIMELINE_KIND_LABELS.get(kind, "Sistema"), placeholder="Selecione as situações")
                        selected_kinds = selected_kinds if selected_kinds is not None else list(available_kinds)
                        st.markdown(TIMELINE_LEGEND_HTML, unsafe_allow_html=True)
                        shown_events = 0
                        for event_index, event in enumerate(timeline_items):
                            if event["kind"] not in selected_kinds:
                                continue
                            shown_events += 1
                            with st.container(border=True):
                                badge_icon = "🔒 " if event["kind"] == "internal" else ""
                                badge_label = TIMELINE_KIND_LABELS.get(event["kind"], "Sistema")
                                st.markdown(
                                    f"<span class='syn-badge syn-badge-{event['kind']}'>{badge_icon}{html_lib.escape(badge_label)}</span> "
                                    f"<strong>{html_lib.escape(str(event['event_type']))}</strong> · {html_lib.escape(event.get('display_at') or format_server_datetime(event['created_at']))} · {html_lib.escape(str(event['actor'] or 'Usuário'))}",
                                    unsafe_allow_html=True,
                                )
                                description_text = _plain_ticket_text(event["description"])
                                if not description_text:
                                    continue
                                if event["kind"] == "recv":
                                    visible_text, signature_text = split_signature(description_text)
                                else:
                                    visible_text, signature_text = description_text, ""
                                preview_limit = 600
                                if len(visible_text) > preview_limit:
                                    st.write(visible_text[:preview_limit].rstrip() + " …")
                                    with st.expander("Ver mensagem completa"):
                                        st.write(visible_text)
                                else:
                                    st.write(visible_text)
                                if event.get("category") == "attachment":
                                    timeline_file = ticket_files_by_id.get(event.get("source_id"))
                                    if timeline_file and attachment_is_previewable_image(timeline_file["mime_type"], timeline_file["original_filename"]):
                                        timeline_preview_shown = st.session_state.get(image_preview_key) == timeline_file["id"]
                                        if st.button("Ocultar imagem" if timeline_preview_shown else "Exibir imagem", key=f"ticket_timeline_attachment_preview_{tid}_{timeline_file['id']}"):
                                            st.session_state[image_preview_key] = None if timeline_preview_shown else timeline_file["id"]
                                            st.rerun(scope="fragment")
                                        if timeline_preview_shown:
                                            try:
                                                timeline_image = read_blob(timeline_file["storage_key"], timeline_file["sha256"].strip(), int(timeline_file["byte_size"]))
                                                if attachment_is_previewable_image(timeline_file["mime_type"], timeline_file["original_filename"], timeline_image):
                                                    st.image(timeline_image, caption=timeline_file["original_filename"], width=640)
                                            except Exception:
                                                st.error("Não foi possível ler a imagem. O arquivo pode estar ausente ou ter sido alterado.")
                                if signature_text:
                                    if st.toggle("Mostrar assinatura de e-mail", key=f"ticket_sig_show_{tid}_{event_index}", value=False):
                                        st.caption(signature_text.replace("\n", " · "))
                                    else:
                                        st.caption("Assinatura de e-mail recolhida.")
                        if not shown_events:
                            st.caption("Nenhum evento para as situações escolhidas.")
                if show_complete_ticket_history:
                    with st.expander(f"Histórico completo ({len(history_rows_for_timeline)})"):
                        if history_rows_for_timeline:
                            st.dataframe([{"Data e hora do sistema": format_server_datetime(row["created_at"]), "Categoria": row["entry_kind"], "Evento": row["event_type"], "Anterior": row["old_value"], "Novo": row["new_value"], "Responsável": row["actor"]} for row in history_rows_for_timeline], width="stretch", hide_index=True)
                        else:
                            st.caption("Sem eventos de histórico.")
            # ------------------------------------------------------------------
            # Coluna direita: resumo, situação, SLA, cliente/máquina e ações admin
            # ------------------------------------------------------------------
            with right_col:
                with st.container(border=True):
                    st.markdown("**Resumo do chamado**")
                    if st.session_state.get(f"ticket_situation_notice_{tid}"):
                        st.success(st.session_state.pop(f"ticket_situation_notice_{tid}"))
                    status_options = list(TICKET_STATUS_SELECTABLE)
                    terminal_statuses = set(TICKET_STATUS_TERMINAL)
                    if ticket["status"] and ticket["status"] not in status_options:
                        status_options.insert(3, ticket["status"])  # status legado: mantém visível até trocar
                    current_status = ticket["status"] if ticket["status"] in status_options else "Novo"
                    priority_options = ["Baixa", "Normal", "Alta", "Urgente"]
                    current_priority = ticket["priority"] if ticket["priority"] in priority_options else "Normal"
                    assign_options = {"Sem responsável": None, **{f"{row['full_name']} (@{row['username']})": int(row["id"]) for row in active_ticket_users}}
                    if ticket["assigned_to"] is not None and int(ticket["assigned_to"]) not in assign_options.values():
                        assign_options[f"Responsável atual indisponível (#{ticket['assigned_to']})"] = int(ticket["assigned_to"])
                    assigned_label = next((label for label, value in assign_options.items() if value == ticket["assigned_to"]), "Sem responsável")
                    changed_status, changed_priority, changed_assignee_label = current_status, current_priority, assigned_label
                    correction_reason = ""
                    if can_manage_tickets() and not ticket_terminal_read_only:
                        visible_status_options = status_options if current_status not in terminal_statuses or is_admin() else [current_status]
                        status_widget_key = f"ticket_status_{tid}"
                        if st.session_state.get(status_widget_key) not in visible_status_options:
                            st.session_state[status_widget_key] = current_status
                        status_seeded = status_widget_key in st.session_state
                        with st.form(f"ticket_situation_form_{tid}"):
                            changed_status = st.selectbox("Status", visible_status_options, index=None if status_seeded else visible_status_options.index(current_status), key=status_widget_key,
                                                          placeholder="Selecione o status", format_func=ticket_status_label,
                                                          disabled=current_status in terminal_statuses and not is_admin())
                            if changed_status is None:
                                changed_status = st.session_state.get(status_widget_key) or current_status
                            changed_priority = st.selectbox("Prioridade", priority_options, index=priority_options.index(current_priority), key=f"ticket_priority_{tid}")
                            changed_assignee_label = st.selectbox("Responsável", list(assign_options), index=list(assign_options).index(assigned_label), key=f"ticket_assignee_{tid}")
                            if current_status in terminal_statuses and is_admin():
                                correction_reason = st.text_input("Justificativa da correção", max_chars=500, key=f"ticket_status_correction_reason_{tid}", help="Obrigatória quando o administrador reabre ou corrige um chamado resolvido, fechado ou cancelado.")
                            save_situation = st.form_submit_button("Salvar situação", type="primary", width="stretch", disabled=not ticket_lock_owned)
                        st.caption("Mudar status, prioridade ou responsável é registrado no histórico e não envia e-mail ao cliente.")
                    else:
                        save_situation = False
                        st.caption(f"Status: **{current_status}** · Prioridade: **{current_priority}** · Responsável: **{assigned_label}**")
                    if save_situation:
                        new_assignee_value = assign_options[changed_assignee_label]
                        if not can_manage_tickets():
                            st.error("A permissão para alterar chamados foi revogada.")
                        elif not ticket_lock_owned:
                            st.error("O bloqueio global do chamado expirou. Nenhuma alteração foi salva; abra o chamado novamente.")
                        elif current_status in terminal_statuses and is_admin() and changed_status != current_status and not correction_reason.strip():
                            st.error("Informe a justificativa para alterar um status terminal.")
                        else:
                            stamp = now()
                            notification_events = []
                            final_status = changed_status
                            # Leitura e validação em conexão própria: um erro aqui nunca deixa a
                            # transação de gravação pela metade.
                            with db() as conn:
                                fresh = conn.execute("SELECT client_id,machine_id,status,priority,assigned_to,resolved_at,is_archived FROM tickets WHERE id=%s", (tid,)).fetchone()
                                fresh_allowed = bool(fresh) and is_client_allowed(conn, current_user(), fresh["client_id"])
                            correcting_terminal = False
                            situation_error = ""
                            if not fresh or not fresh_allowed:
                                situation_error = "O chamado não está autorizado para esta conta."
                            elif fresh["is_archived"]:
                                situation_error = "O chamado está arquivado; restaure-o antes de alterar a situação."
                            elif ticket_is_read_only(fresh["status"]):
                                situation_error = "Chamados resolvidos/fechados são somente leitura; use a reabertura administrativa."
                            else:
                                correcting_terminal = fresh["status"] in terminal_statuses and final_status != fresh["status"]
                                if correcting_terminal and not is_admin():
                                    situation_error = "Somente um administrador pode corrigir o status terminal."
                                elif correcting_terminal and not correction_reason.strip():
                                    situation_error = "Informe a justificativa para corrigir ou reabrir um chamado em estado terminal."
                                elif new_assignee_value is not None and new_assignee_value != fresh["assigned_to"] and new_assignee_value not in {int(row["id"]) for row in active_ticket_users}:
                                    situation_error = "O responsável precisa ser uma conta ativa que não seja administrador nem visualizador de painéis."
                            if situation_error:
                                st.error(situation_error)
                            else:
                                if final_status != fresh["status"] and not correcting_terminal:
                                    event_type = {"Resolvido": "resolved", "Fechado": "closure", "Cancelado": "cancelled"}.get(final_status)
                                    if event_type:
                                        notification_events.append((event_type, f"Status: {fresh['status']} → {final_status}"))
                                if new_assignee_value is not None and new_assignee_value != fresh["assigned_to"]:
                                    notification_events.append(("assignment", "Responsável designado ou alterado"))
                                resolved_at = stamp if final_status in terminal_statuses and fresh["status"] not in terminal_statuses else "" if final_status not in terminal_statuses else fresh["resolved_at"]
                                try:
                                    with db() as conn:
                                        for field, new_value in (("status", final_status), ("priority", changed_priority), ("assigned_to", new_assignee_value)):
                                            if fresh[field] != new_value:
                                                event_label = "Correção administrativa de status" if field == "status" and correcting_terminal else field
                                                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,%s,%s,%s,%s,%s,'system')", (tid, event_label, str(fresh[field] or ""), str(new_value or ""), current_user()["username"], stamp))
                                        conn.execute("UPDATE tickets SET status=%s,priority=%s,assigned_to=%s,resolved_at=%s,updated_at=%s WHERE id=%s", (final_status, changed_priority, new_assignee_value, resolved_at, stamp, tid))
                                        audit_event("CORRECT_TICKET_STATUS" if correcting_terminal else "UPDATE_TICKET", "ticket", tid, {"previous": {"status": fresh["status"], "priority": fresh["priority"], "assigned_to": fresh["assigned_to"]}, "new": {"status": final_status, "priority": changed_priority, "assigned_to": new_assignee_value}, "activity_mode": "situação", **({"reason": correction_reason.strip()[:500]} if correcting_terminal else {})}, connection=conn)
                                except Exception as situation_failure:  # a falha precisa aparecer ao operador
                                    traceback.print_exc()
                                    st.error(f"A situação não foi salva: {situation_failure}")
                                else:
                                    for event_type, event_details in notification_events:
                                        send_ticket_telegram_notification(tid, event_type, event_details)
                                    touch_ui_record_lock("ticket", tid)
                                    st.session_state[f"ticket_situation_notice_{tid}"] = "Situação salva e registrada no histórico. Nenhum e-mail foi enviado."
                                    st.rerun(scope="fragment")
                    info_cols = st.columns(2)
                    info_cols[0].caption("Cliente")
                    info_cols[0].markdown(f"**{html_lib.escape(client_title)}**")
                    info_cols[1].caption("Máquina")
                    info_cols[1].markdown(f"**{html_lib.escape(ticket['machine_name'] + ' (' + machine_number_label(ticket['client_machine_number']) + ')') if ticket['machine_name'] else '—'}**")
                    if ticket.get("client_sla"):
                        st.caption(f"SLA: **{html_lib.escape(str(ticket['client_sla']))}** · prazo numérico estimado em horas corridas, não em calendário contratual.")
                    st.caption("Solicitante")
                    st.markdown(f"**{html_lib.escape(ticket['requester_name'] or '—')}** <{html_lib.escape(ticket['requester_email'] or '—')}>", unsafe_allow_html=True)
                    st.metric("Tempo de atendimento", format_duration(total_effort_minutes), help="Soma das durações registradas nas atividades deste chamado e na atividade de máquina vinculada. Atividades sem tempo informado não somam minutos.")
                sla_deadline = ticket_sla_deadline(ticket["created_at"], ticket["client_sla"])
                sla_cleared_at = str(ticket["sla_overdue_cleared_at"] or "")
                sla_overdue = bool(ticket["sla_overdue"] or (sla_deadline is not None and sla_now >= sla_deadline and not sla_cleared_at))
                if sla_overdue:
                    deadline_label = format_server_datetime(sla_deadline.isoformat()) if sla_deadline else "prazo calculado pelo SLA"
                    st.error(f"CHAMADO VENCIDO · prazo do SLA: {deadline_label}. O status não é alterado automaticamente.")
                    if is_admin() and not ticket_terminal_read_only:
                        if st.button("Remover marcação de vencido", key=f"clear_ticket_sla_overdue_{ticket['id']}"):
                            with db() as conn:
                                fresh_sla = conn.execute("SELECT client_id,sla_overdue,status FROM tickets WHERE id=%s", (ticket["id"],)).fetchone()
                                if not fresh_sla or not is_client_allowed(conn, current_user(), fresh_sla["client_id"]):
                                    st.error("O chamado não está autorizado para esta conta.")
                                    st.stop()
                                if ticket_is_read_only(fresh_sla["status"]):
                                    st.error("Chamados resolvidos/fechados são somente leitura; reabra antes de alterar a marcação de SLA.")
                                    st.stop()
                                conn.execute("UPDATE tickets SET sla_overdue=0,sla_overdue_cleared_at=%s WHERE id=%s", (now(), ticket["id"]))
                                audit_event("CLEAR_TICKET_SLA_OVERDUE", "ticket", ticket["id"], {"previously_overdue": bool(fresh_sla["sla_overdue"])}, connection=conn)
                            st.rerun(scope="fragment")
                elif sla_deadline is not None and not sla_cleared_at:
                    st.caption(f"Prazo SLA: {format_server_datetime(sla_deadline.isoformat())}")
                if sla_overdue and not is_admin() and ticket["assigned_to"] == current_user()["id"]:
                    st.warning("Este chamado vencido está atribuído a você.")
                if ticket["merged_into_ticket_id"]:
                    st.warning(f"Duplicata mesclada ao chamado principal #{ticket['merged_into_ticket_id']}. O registro e o histórico de origem foram preservados.")
                if lock_conflict:
                    st.caption("Conclua a edição aberta na outra tela antes de editar este chamado.")
                if ticket_terminal_read_only:
                    st.caption("Somente leitura até a reabertura administrativa.")
                if ticket_terminal_read_only:
                    st.warning("Chamado resolvido/fechado em modo somente leitura. Edição, comentários, atividades, resposta, anexos e outras alterações ficam bloqueados até a reabertura.")
                    if administrator_can_reopen_ticket(ticket["status"], is_admin()):
                        if ticket["merged_into_ticket_id"]:
                            st.info("Este chamado foi mesclado a outro; a reabertura não está disponível para preservar o vínculo com o chamado principal.")
                        else:
                            if ticket["is_archived"]:
                                st.caption("Ao reabrir, este chamado arquivado também será restaurado para a fila ativa.")
                            with st.form(f"ticket_reopen_form_{ticket['id']}"):
                                reopen_status = st.selectbox("Novo status", [TICKET_STATUS_IN_PROGRESS, TICKET_STATUS_NEW, TICKET_STATUS_TRIAGE], key=f"ticket_reopen_status_{ticket['id']}",
                                                         format_func=ticket_status_label)
                                reopen_reason = st.text_area("Justificativa da reabertura (obrigatória)", max_chars=500, key=f"ticket_reopen_reason_{ticket['id']}")
                                submit_reopen = st.form_submit_button("Reabrir chamado", type="primary")
                            if submit_reopen:
                                if not administrator_can_reopen_ticket(ticket["status"], is_admin()):
                                    st.error("Somente um administrador pode reabrir um chamado resolvido ou fechado.")
                                elif not reopen_reason.strip():
                                    st.error("Informe a justificativa da reabertura.")
                                else:
                                    reopen_error = None
                                    stamp = now()
                                    with db() as conn:
                                        fresh = conn.execute("SELECT client_id,status,is_archived,merged_into_ticket_id FROM tickets WHERE id=%s FOR UPDATE", (ticket["id"],)).fetchone()
                                        fresh_actor = conn.execute("SELECT role,active FROM users WHERE id=%s", (current_user()["id"],)).fetchone()
                                        if not fresh or not fresh_actor or not fresh_actor["active"] or fresh_actor["role"] != "admin":
                                            reopen_error = "A autorização administrativa foi revogada ou o chamado não está mais disponível."
                                        elif not is_client_allowed(conn, current_user(), fresh["client_id"]):
                                            reopen_error = "O chamado não está autorizado para esta conta."
                                        elif not administrator_can_reopen_ticket(fresh["status"], True):
                                            reopen_error = "O chamado já não está resolvido/fechado; atualize a tela antes de continuar."
                                        elif fresh["merged_into_ticket_id"]:
                                            reopen_error = "Chamados mesclados não podem ser reabertos isoladamente."
                                        else:
                                            conn.execute("UPDATE tickets SET status=%s,resolved_at='',is_archived=0,archived_at='',archived_by='',sla_overdue=0,sla_overdue_cleared_at='',updated_at=%s WHERE id=%s", (reopen_status, stamp, ticket["id"]))
                                            conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Reabertura administrativa',%s,%s,%s,%s,'system')", (ticket["id"], fresh["status"], f"{reopen_status} — Justificativa: {reopen_reason.strip()[:500]}", current_user()["username"], stamp))
                                            audit_event("REOPEN_TICKET", "ticket", ticket["id"], {"previous_status": fresh["status"], "new_status": reopen_status, "was_archived": bool(fresh["is_archived"]), "reason": reopen_reason.strip()[:500]}, connection=conn)
                                    if reopen_error:
                                        st.error(reopen_error)
                                    else:
                                        send_ticket_telegram_notification(ticket["id"], "movement", f"Chamado reaberto pelo administrador · status: {reopen_status}")
                                        st.success("Chamado reaberto e registrado na auditoria.")
                                        st.rerun(scope="fragment")
                if ticket_is_editing and is_admin() and not ticket["merged_into_ticket_id"]:
                    with st.expander("Editar chamado completo (administrador)"):
                        ticket_client_options = {"Sem cliente / sem categorização": None, **client_selector_options(clients)}
                        current_ticket_client = next((label for label, value in ticket_client_options.items() if value == ticket["client_id"]), "Sem cliente / sem categorização")
                        admin_client_key = f"ticket_admin_client_{ticket['id']}"
                        admin_machine_key = f"ticket_admin_machine_{ticket['id']}"
                        admin_client_col, admin_machine_col = st.columns(2)
                        admin_client_label = admin_client_col.selectbox(
                            "Cliente", list(ticket_client_options), index=list(ticket_client_options).index(current_ticket_client),
                            key=admin_client_key, disabled=not ticket_lock_owned,
                            on_change=lambda key=admin_machine_key: st.session_state.__setitem__(key, "Sem máquina"),
                        )
                        selected_admin_client = ticket_client_options[admin_client_label]
                        with db() as conn:
                            admin_machine_rows = conn.execute(
                                "SELECT id,name,client_machine_number FROM machines WHERE client_id=%s ORDER BY name,id",
                                (selected_admin_client,),
                            ).fetchall() if selected_admin_client is not None else []
                        ticket_machine_options = {"Sem máquina": None}
                        for machine_row in admin_machine_rows:
                            ticket_machine_options[f"{machine_row['name']} ({machine_number_label(machine_row['client_machine_number'])})"] = int(machine_row["id"])
                        current_ticket_machine = next((label for label, value in ticket_machine_options.items() if value == ticket["machine_id"]), "Sem máquina")
                        if st.session_state.get(admin_machine_key) not in ticket_machine_options:
                            st.session_state[admin_machine_key] = current_ticket_machine
                        admin_machine_label = admin_machine_col.selectbox(
                            "Máquina", list(ticket_machine_options), index=list(ticket_machine_options).index(current_ticket_machine),
                            key=admin_machine_key, disabled=selected_admin_client is None or not ticket_lock_owned,
                            help="Selecione um cliente primeiro; somente as máquinas dele são exibidas.",
                        )
                        selected_admin_machine = ticket_machine_options[admin_machine_label]
                        ticket_status_options = list(TICKET_STATUS_SELECTABLE)
                        if ticket["status"] and ticket["status"] not in ticket_status_options:
                            ticket_status_options.insert(3, ticket["status"])  # status legado (ex.: Aguardando cliente)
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
                            admin_requester_name = st.text_input("Solicitante", value=ticket["requester_name"] or "", max_chars=200, key=f"ticket_admin_requester_{ticket['id']}")
                            admin_requester_email = st.text_input("E-mail do solicitante", value=ticket["requester_email"] or "", max_chars=320, key=f"ticket_admin_requester_email_{ticket['id']}")
                            admin_priority = st.selectbox("Prioridade", ticket_priority_options, index=ticket_priority_options.index(current_priority_value), key=f"ticket_admin_priority_{ticket['id']}")
                            admin_status = st.selectbox("Estado", ticket_status_options, index=ticket_status_options.index(current_status_value), key=f"ticket_admin_status_{ticket['id']}",
                                                        format_func=ticket_status_label)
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
                            selected_admin_assignee = assign_options[admin_assignee_label]
                            if not clean_subject:
                                st.error("O título é obrigatório.")
                            elif clean_requester_email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", clean_requester_email):
                                st.error("Informe um e-mail válido para o solicitante.")
                            elif admin_status in set(TICKET_STATUS_TERMINAL) and ticket["status"] in set(TICKET_STATUS_TERMINAL) and admin_status != ticket["status"] and not correction_reason.strip():
                                st.error("Informe a justificativa para corrigir ou reabrir um chamado em estado terminal.")
                            else:
                                stamp = now()
                                with db() as conn:
                                    fresh = conn.execute("SELECT subject,description,client_id,machine_id,requester_name,requester_email,priority,status,assigned_to,categorization,categorization_note,resolved_at FROM tickets WHERE id=%s", (ticket["id"],)).fetchone()
                                    if not fresh:
                                        st.error("O chamado foi removido ou não está mais disponível.")
                                        st.stop()
                                    if ticket_is_read_only(fresh["status"]):
                                        st.error("Este chamado tornou-se Resolvido/Fechado. Reabra-o pela ação administrativa antes de editar.")
                                        st.stop()
                                    old_values = {"subject": fresh["subject"], "description": fresh["description"], "client_id": fresh["client_id"], "machine_id": fresh["machine_id"], "requester_name": fresh["requester_name"], "requester_email": fresh["requester_email"], "priority": fresh["priority"], "status": fresh["status"], "assigned_to": fresh["assigned_to"], "categorization": fresh["categorization"], "categorization_note": fresh["categorization_note"]}
                                    new_values = {"subject": clean_subject, "description": admin_description, "client_id": selected_admin_client, "machine_id": selected_admin_machine, "requester_name": admin_requester_name.strip(), "requester_email": clean_requester_email, "priority": admin_priority, "status": admin_status, "assigned_to": selected_admin_assignee, "categorization": admin_categorization, "categorization_note": admin_categorization_note.strip()}
                                    fresh_actor = conn.execute("SELECT role,active FROM users WHERE id=%s", (current_user()["id"],)).fetchone()
                                    if not fresh_actor or not fresh_actor["active"] or fresh_actor["role"] != "admin":
                                        raise PermissionError("Somente um administrador ativo pode editar integralmente o chamado.")
                                    if selected_admin_assignee is not None and not conn.execute("SELECT 1 FROM users WHERE id=%s AND active=1 AND role<>'admin' AND dashboard_viewer=0", (selected_admin_assignee,)).fetchone() and selected_admin_assignee != fresh["assigned_to"]:
                                        raise ValueError("O responsável precisa ser uma conta ativa que não seja administrador nem visualizador de painéis.")
                                    if selected_admin_machine is not None and not conn.execute("SELECT 1 FROM machines WHERE id=%s AND client_id=%s", (selected_admin_machine, selected_admin_client)).fetchone():
                                        raise ValueError("A máquina não pertence ao cliente selecionado.")
                                    terminal_statuses = set(TICKET_STATUS_TERMINAL)
                                    correcting_terminal = fresh["status"] in terminal_statuses and admin_status != fresh["status"]
                                    if correcting_terminal and not correction_reason.strip():
                                        raise ValueError("Informe a justificativa para corrigir ou reabrir um chamado em estado terminal.")
                                    resolved_at = stamp if admin_status in terminal_statuses and fresh["status"] not in terminal_statuses else "" if admin_status not in terminal_statuses else fresh["resolved_at"]
                                    conn.execute("UPDATE tickets SET subject=%s,description=%s,client_id=%s,machine_id=%s,requester_name=%s,requester_email=%s,priority=%s,status=%s,assigned_to=%s,categorization=%s,categorization_note=%s,resolved_at=%s,updated_at=%s WHERE id=%s", (new_values["subject"], new_values["description"], new_values["client_id"], new_values["machine_id"], new_values["requester_name"], new_values["requester_email"], new_values["priority"], new_values["status"], new_values["assigned_to"], new_values["categorization"], new_values["categorization_note"], resolved_at, stamp, ticket["id"]))
                                    changed_fields = [field for field in old_values if old_values[field] != new_values[field]]
                                    for field in changed_fields:
                                        conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Edição administrativa',%s,%s,%s,%s,'system')", (ticket["id"], json.dumps({field: old_values[field]}, ensure_ascii=False), json.dumps({field: new_values[field]}, ensure_ascii=False), current_user()["username"], stamp))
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
                                st.rerun(scope="fragment")
                if ticket_is_editing and is_admin() and not ticket["merged_into_ticket_id"]:
                    with st.expander("Mesclar chamado duplicado (administrador)"):
                        st.caption("O chamado atual será mantido como registro arquivado e rastreável. Histórico fica no chamado de origem; atividades estruturadas e mensagens de e-mail serão associadas também ao chamado principal.")
                        with db() as conn:
                            merge_candidates = conn.execute("SELECT id,subject,status FROM tickets WHERE id<>%s AND merged_into_ticket_id IS NULL AND is_archived=0 ORDER BY updated_at DESC,id DESC LIMIT 500", (ticket["id"],)).fetchall()
                        merge_labels = {f"#{row['id']} · {row['status']} · {row['subject'][:100]}": int(row["id"]) for row in merge_candidates}
                        if not merge_labels:
                            st.info("Não há outro chamado ativo disponível como destino.")
                        else:
                            with st.form(f"merge_ticket_form_{ticket['id']}"):
                                merge_target_label = st.selectbox("Chamado principal (destino)", list(merge_labels), key=f"merge_target_{ticket['id']}")
                                merge_reason = st.text_input("Justificativa (opcional)", max_chars=500, key=f"merge_reason_{ticket['id']}")
                                confirm_merge = st.checkbox("Confirmo mesclar este chamado duplicado ao chamado principal selecionado", key=f"merge_confirm_{ticket['id']}")
                                submit_merge = st.form_submit_button("Mesclar chamados", type="primary", disabled=not ticket_lock_owned)
                            if submit_merge:
                                if not is_admin() or not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                                    st.error("A autorização administrativa ou o bloqueio do chamado não está mais ativo.")
                                elif not confirm_merge:
                                    st.error("Marque a confirmação explícita antes de mesclar.")
                                else:
                                    try:
                                        with db() as conn:
                                            merge_tickets(conn, int(ticket["id"]), merge_labels[merge_target_label], int(current_user()["id"]), current_user()["username"], merge_reason)
                                        release_ui_record_lock("ticket", ticket["id"])
                                        st.session_state.pop("active_record_edit", None)
                                        st.success(f"Chamado #{ticket['id']} mesclado ao chamado #{merge_labels[merge_target_label]}. Nenhum registro foi apagado.")
                                        st.rerun(scope="fragment")
                                    except (ValueError, PermissionError) as exc:
                                        st.error(str(exc))
                if ticket_is_editing and (can_manage_tickets() or can_log_ticket_activity()):
                    # A triagem segue disponível somente enquanto necessária (e para administradores depois de concluída).
                    if ticket["status"] not in (TICKET_STATUS_CLOSED, TICKET_STATUS_CANCELED) and not ticket["activity_id"] and not ticket["is_archived"] and operator_can_triage(ticket["client_id"], ticket["machine_id"], is_admin()):
                        with st.expander("Triagem: associar cliente e máquina"):
                            category_options = {"Sem cliente / sem categorização": None, **client_selector_options(clients)}
                            category_label = next((label for label, value in category_options.items() if value == ticket["client_id"]), "Sem cliente / sem categorização")
                            category_machine_key = f"ticket_machine_{ticket['id']}"
                            new_category_label = st.selectbox(
                                "Cliente do chamado", list(category_options), index=list(category_options).index(category_label),
                                key=f"ticket_client_{ticket['id']}",
                                on_change=lambda key=category_machine_key: st.session_state.__setitem__(key, "Sem máquina"),
                            )
                            selected_category_client = category_options[new_category_label]
                            with db() as conn:
                                category_machines = conn.execute("SELECT id,name,client_machine_number FROM machines WHERE client_id=%s ORDER BY name,id", (selected_category_client,)).fetchall() if selected_category_client else []
                            machine_category_options = {"Sem máquina": None, **{f"{row['name']} ({machine_number_label(row['client_machine_number'])})": int(row["id"]) for row in category_machines}}
                            current_machine_label = next((label for label, value in machine_category_options.items() if value == ticket["machine_id"]), "Sem máquina")
                            if st.session_state.get(category_machine_key) not in machine_category_options:
                                st.session_state[category_machine_key] = current_machine_label
                            new_machine_label = st.selectbox(
                                "Máquina do chamado", list(machine_category_options), index=list(machine_category_options).index(current_machine_label),
                                key=category_machine_key, disabled=selected_category_client is None,
                                help="Selecione um cliente primeiro; somente as máquinas dele são exibidas.",
                            )
                            if st.button("Salvar categorização", key=f"ticket_save_category_{ticket['id']}", disabled=not ticket_lock_owned):
                                if not can_manage_tickets() or not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                                    st.error("A autorização administrativa ou o bloqueio do chamado expirou.")
                                else:
                                    chosen_machine = machine_category_options[new_machine_label]
                                    if chosen_machine and not selected_category_client:
                                        st.error("Selecione um cliente antes de associar uma máquina.")
                                    else:
                                        with db() as conn:
                                            fresh = conn.execute("SELECT client_id,machine_id,status FROM tickets WHERE id=%s", (ticket["id"],)).fetchone()
                                            if fresh and ticket_is_read_only(fresh["status"]):
                                                st.error("Este chamado está Resolvido/Fechado e não aceita triagem. Reabra-o primeiro.")
                                                st.stop()
                                            if not fresh or (not is_admin() and fresh["client_id"] and fresh["machine_id"]):
                                                st.error("A triagem já foi concluída; somente um administrador pode alterá-la.")
                                                st.stop()
                                            if selected_category_client is not None and not is_client_allowed(conn, current_user(), selected_category_client):
                                                st.error("O cliente selecionado não está autorizado para esta conta.")
                                                st.stop()
                                            if chosen_machine:
                                                machine_owner = conn.execute("SELECT client_id FROM machines WHERE id=%s", (chosen_machine,)).fetchone()
                                                if not machine_owner or int(machine_owner["client_id"]) != int(selected_category_client or 0) or not is_client_allowed(conn, current_user(), machine_owner["client_id"]):
                                                    st.error("A máquina selecionada não pertence ao cliente autorizado.")
                                                    st.stop()
                                            stamp = now()
                                            new_category = "Manual" if selected_category_client else "Sem categorização"
                                            if fresh["client_id"] != selected_category_client or fresh["machine_id"] != chosen_machine:
                                                conn.execute("UPDATE tickets SET client_id=%s,machine_id=%s,categorization=%s,categorization_note='',status=CASE WHEN status='Novo' THEN 'Em triagem' ELSE status END,updated_at=%s WHERE id=%s", (selected_category_client, chosen_machine, new_category, stamp, ticket["id"]))
                                                conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Categorização',%s,%s,%s,%s,'system')", (ticket["id"], f"cliente={fresh['client_id']}; máquina={fresh['machine_id']}", f"cliente={selected_category_client}; máquina={chosen_machine}", current_user()["username"], stamp))
                                                audit_event("TRIAGE_TICKET", "ticket", ticket["id"], {"client_id": selected_category_client, "machine_id": chosen_machine}, connection=conn)
                                        st.rerun(scope="fragment")
                if ticket_is_editing and can_delete("tickets"):
                    archive_action_col, delete_request_col = st.columns(2)
                    if ticket["is_archived"]:
                        if ticket["merged_into_ticket_id"]:
                            st.caption("Chamados mesclados permanecem arquivados para manter a relação com o chamado principal.")
                        elif archive_action_col.button("Restaurar chamado", key=f"restore_ticket_{ticket['id']}", disabled=not ticket_lock_owned):
                            if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                                st.error("O bloqueio global do chamado expirou. A restauração não foi executada; encerre e reabra a edição.")
                                st.stop()
                            stamp = now()
                            with db() as conn:
                                fresh = conn.execute("SELECT client_id,is_archived,status FROM tickets WHERE id=%s", (ticket["id"],)).fetchone()
                                if fresh and not is_client_allowed(conn, current_user(), fresh["client_id"]):
                                    st.error("O chamado não está autorizado para esta conta.")
                                    st.stop()
                                if fresh and ticket_is_read_only(fresh["status"]):
                                    st.error("Chamados resolvidos/fechados são somente leitura; reabra antes de restaurar.")
                                    st.stop()
                                if fresh and fresh["is_archived"]:
                                    conn.execute("UPDATE tickets SET is_archived=0,archived_at='',archived_by='',updated_at=%s WHERE id=%s", (stamp, ticket["id"]))
                                    conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Restauração','Arquivado','Ativo',%s,%s,'system')", (ticket["id"], current_user()["username"], stamp))
                                    audit_event("RESTORE_TICKET", "ticket", ticket["id"], {"status": ticket["status"]}, connection=conn)
                            st.rerun(scope="fragment")
                    else:
                        if archive_action_col.button("Arquivar chamado", key=f"archive_ticket_{ticket['id']}", disabled=not ticket_lock_owned):
                            if not ui_record_lock_owned("ticket", ticket["id"], renew=False):
                                st.error("O bloqueio global do chamado expirou. O arquivamento não foi executado; encerre e reabra a edição.")
                                st.stop()
                            stamp = now()
                            with db() as conn:
                                fresh = conn.execute("SELECT client_id,is_archived,status FROM tickets WHERE id=%s", (ticket["id"],)).fetchone()
                                if fresh and not is_client_allowed(conn, current_user(), fresh["client_id"]):
                                    st.error("O chamado não está autorizado para esta conta.")
                                    st.stop()
                                if fresh and ticket_is_read_only(fresh["status"]):
                                    st.error("Chamados resolvidos/fechados são somente leitura; reabra antes de arquivar.")
                                    st.stop()
                                if fresh and not fresh["is_archived"]:
                                    conn.execute("UPDATE tickets SET is_archived=1,archived_at=%s,archived_by=%s,updated_at=%s WHERE id=%s", (stamp, current_user()["username"], stamp, ticket["id"]))
                                    conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Arquivamento','Ativo','Arquivado',%s,%s,'system')", (ticket["id"], current_user()["username"], stamp))
                                    audit_event("ARCHIVE_TICKET", "ticket", ticket["id"], {"status": ticket["status"]}, connection=conn)
                            st.rerun(scope="fragment")
                    if st.session_state.get("pending_ticket_delete_id") == ticket["id"]:
                        st.warning("A exclusão é permanente. O histórico do chamado será removido; o evento de exclusão ficará na auditoria.")
                        with st.form(f"confirm_delete_ticket_{ticket['id']}"):
                            confirm_ticket_delete = st.checkbox("Confirmo a exclusão permanente deste chamado", key=f"confirm_ticket_delete_{ticket['id']}")
                            delete_col, cancel_col = st.columns(2)
                            delete_ticket_submit = delete_col.form_submit_button("Excluir chamado permanentemente", type="primary", disabled=not ticket_lock_owned)
                            cancel_ticket_delete = cancel_col.form_submit_button("Cancelar")
                        if cancel_ticket_delete:
                            st.session_state.pop("pending_ticket_delete_id", None)
                            st.rerun(scope="fragment")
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
                                    fresh = conn.execute("SELECT id,client_id,status,is_archived FROM tickets WHERE id=%s", (ticket["id"],)).fetchone()
                                    if fresh and not is_client_allowed(conn, current_user(), fresh["client_id"]):
                                        st.error("O chamado não está autorizado para esta conta.")
                                        st.stop()
                                    if fresh and ticket_is_read_only(fresh["status"]):
                                        st.error("Chamados resolvidos/fechados são somente leitura; reabra antes de excluir.")
                                        st.stop()
                                    if fresh:
                                        audit_event("DELETE_TICKET", "ticket", ticket["id"], {"status": fresh["status"], "was_archived": bool(fresh["is_archived"])}, connection=conn)
                                        conn.execute("DELETE FROM tickets WHERE id=%s", (ticket["id"],))
                                release_ui_record_lock("ticket", ticket["id"])
                                st.session_state.pop("active_record_edit", None)
                                st.session_state.pop("pending_ticket_delete_id", None)
                                st.success(f"Chamado #{ticket['id']} excluído e registrado na auditoria.")
                                st.rerun(scope="fragment")
                    elif delete_request_col.button("Excluir chamado…", key=f"request_delete_ticket_{ticket['id']}", disabled=not ticket_lock_owned):
                        st.session_state["pending_ticket_delete_id"] = ticket["id"]
                        st.rerun(scope="fragment")
    elif page == NAV_USERS:
        if not is_admin():
            st.error("Acesso restrito a administradores.")
            st.stop()
        st.subheader("Contas e perfis de acesso")
        st.caption("Senhas de login são armazenadas como hashes PBKDF2. Senhas de acesso a serviços permanecem criptografadas e só podem ser reveladas por administradores ou usuários autorizados. Operadores só excluem quando autorizados.")
        lockout_policy = get_login_lockout_policy()
        with st.container(border=True):
            st.markdown("**Bloqueio por erros consecutivos de login**")
            st.caption("Após atingir o limite, a conta fica bloqueada pelo período definido. O padrão é 4 tentativas incorretas e 4 horas. Um administrador pode remover o bloqueio antes do prazo; o sistema não revela se o usuário informado existe.")
            with st.form("login_lockout_policy_form"):
                ll_c1, ll_c2, ll_c3 = st.columns([1.4, 1.4, 1.2])
                lockout_attempts = ll_c1.number_input("Tentativas incorretas consecutivas", min_value=1, max_value=20, value=lockout_policy["max_attempts"], step=1)
                lockout_hours = ll_c2.number_input("Duração do bloqueio (horas)", min_value=1, max_value=720, value=lockout_policy["duration_hours"], step=1)
                ll_c3.markdown("<div style='height: 1.65rem'></div>", unsafe_allow_html=True)
                save_lockout_policy = ll_c3.form_submit_button("Salvar política", type="primary", width="stretch")
            if save_lockout_policy:
                try:
                    saved_policy = save_login_lockout_policy(lockout_attempts, lockout_hours)
                except (ValueError, PermissionError) as exc:
                    st.error(str(exc))
                else:
                    audit_event("UPDATE_LOGIN_LOCKOUT_POLICY", "system_security", "login_lockout", saved_policy)
                    st.success(f"Política atualizada: bloqueio após {saved_policy['max_attempts']} falhas por {saved_policy['duration_hours']} hora(s).")
                    st.rerun(scope="fragment")
        with st.container(border=True):
            st.markdown("**Bloqueios ativos · liberar manualmente**")
            st.caption(
                "Contas e origens com login bloqueado agora. O IP aparece quando consta no log de segurança "
                "(/var/log/synapse-admin/security.log); senão, mostra parte do código interno. "
                "Pelo terminal: `sudo -u synapse .venv/bin/python scripts/unlock_login.py list` "
                "(`unlock --user <usuário>`, `unlock --ip <IP>` ou `unlock --all --yes`). "
                "Ban do firewall (fail2ban) é outra camada: `sudo fail2ban-client status synapse-security` e "
                "`sudo fail2ban-client set synapse-security unbanip <IP>`."
            )
            try:
                _sec_log_path = str(security_log_path())
            except Exception:
                _sec_log_path = None
            with db() as conn:
                active_login_blocks = list_login_blocks(conn, _sec_log_path)
            if not active_login_blocks:
                st.caption("Nenhum bloqueio ativo no momento.")
            else:
                st.caption(f"{len(active_login_blocks)} bloqueio(s) ativo(s).")
                _ub_h1, _ub_h2, _ub_h3, _ub_h4 = st.columns([2.6, 1.3, 1.1, 1.4], vertical_alignment="bottom")
                _ub_h1.caption("Quem")
                _ub_h2.caption("Restante")
                _ub_h3.caption("Falhas")
                _ub_h4.caption("Liberar")
                for _block in active_login_blocks:
                    _ub1, _ub2, _ub3, _ub4 = st.columns([2.6, 1.3, 1.1, 1.4], vertical_alignment="center")
                    _ub1.markdown(("**Conta** " if _block["kind"] == "account" else "**Origem** ") + _block["label"])
                    _ub2.markdown(format_remaining(_block["remaining_seconds"]))
                    _ub3.markdown(str(_block["failures"]))
                    if _ub4.button("Desbloquear", key=f"unlock_block_{_block['key'][:16]}", width="stretch"):
                        with db() as conn:
                            _removed = unlock_login_blocks(conn, [_block["key"]])
                        audit_event(
                            "ADMIN_UNLOCK_LOGIN_BLOCK", "system_security", _block["key"][:9],
                            {"kind": _block["kind"], "label": _block["label"], "removed": _removed},
                        )
                        st.success(f"Bloqueio liberado: {_block['label']}.")
                        st.rerun(scope="fragment")
                _ub_c1, _ub_c2 = st.columns([3.4, 1.4], vertical_alignment="center")
                _ub_confirm = _ub_c1.checkbox("Confirmo liberar todos os bloqueios acima", key="unlock_all_login_blocks_confirm")
                if _ub_c2.button("Desbloquear todos", key="unlock_all_login_blocks", type="primary", width="stretch", disabled=not _ub_confirm):
                    with db() as conn:
                        _removed = unlock_login_blocks(conn, [b["key"] for b in active_login_blocks])
                    audit_event(
                        "ADMIN_UNLOCK_ALL_LOGIN_BLOCKS", "system_security", "login_rate_limits",
                        {"removed": _removed, "accounts": sum(1 for b in active_login_blocks if b["kind"] == "account"),
                         "origins": sum(1 for b in active_login_blocks if b["kind"] == "ip")},
                    )
                    st.session_state.pop("unlock_all_login_blocks_confirm", None)
                    st.success(f"{_removed} bloqueio(s) liberado(s).")
                    st.rerun(scope="fragment")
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
                        st.rerun(scope="fragment")
        role_labels = ROLE_LABELS  # rótulo exibido → código (perfil de edição)
        all_clients_for_scope = get_clients(respect_scope=False)
        scope_client_map = client_selector_options(all_clients_for_scope)
        scope_label_by_id = {cid: lbl for lbl, cid in scope_client_map.items()}
        if st.session_state.pop("_reset_new_user_role", False):
            st.session_state["new_user_role"] = "operator"
        new_user_form_nonce = int(st.session_state.get("new_user_form_nonce", 0) or 0)
        with st.expander("Criar usuário", expanded=True):
            new_role_key = "new_user_role"
            if role_code(st.session_state.get(new_role_key)) != st.session_state.get(new_role_key):
                st.session_state[new_role_key] = role_code(st.session_state.get(new_role_key))
            role_new_code = st.selectbox("Perfil da nova conta", list(ROLE_OPTIONS), key=new_role_key, format_func=label_func(ROLE_LABELS))
            role_new_value = ROLE_VIEWER if role_new_code == ROLE_DASHBOARD_VIEWER else role_new_code
            dashboard_viewer_new = role_new_code == ROLE_DASHBOARD_VIEWER
            with st.form(f"create_user_form_{new_user_form_nonce}"):
                c1, c2 = st.columns(2)
                username_new = c1.text_input("Nome de usuário")
                fullname_new = c2.text_input("Nome completo")
                if dashboard_viewer_new:
                    email_new = ""
                    telegram_chat_id_new = ""
                else:
                    email_new = st.text_input("E-mail do usuário para alertas (opcional)")
                    telegram_chat_id_new = st.text_input("ID numérico do grupo Telegram do usuário (opcional)", help="Usado para avisar o responsável quando um chamado for atribuído a esta conta. O bot precisa estar no grupo e ter permissão para enviar mensagens.")
                password_new = st.text_input("Senha inicial (mínimo 12 caracteres)", type="password")
                module_level_labels = {"Sem acesso": "none", "Visualizar": "view", "Criar/editar": "edit"}
                st.markdown("**Permissões por módulo**")
                module_levels_new = {}
                if role_new_value == "viewer":
                    if dashboard_viewer_new:
                        st.caption("A conta poderá somente visualizar os painéis e dashboards de monitoração; não poderá alterar configurações nem outros dados.")
                        module_levels_new = {module: ("Visualizar" if module == "monitoring" else "Sem acesso") for module in APP_MODULES}
                    else:
                        st.caption("Para o perfil Visualizador, selecione somente quais módulos poderão ser consultados. Não há permissões de cadastro ou edição.")
                        module_cols = st.columns(3)
                        viewer_modules_new = {}
                        for index, (module_key, module_name) in enumerate(APP_MODULES.items()):
                            viewer_modules_new[module_key] = module_cols[index % 3].checkbox(module_name, value=False, key=f"new_view_module_{new_user_form_nonce}_{module_key}")
                            module_levels_new[module_key] = "Visualizar" if viewer_modules_new[module_key] else "Sem acesso"
                elif role_new_value == "admin":
                    st.caption("Administradores têm acesso completo a todos os módulos.")
                    module_levels_new = {module: "Criar/editar" for module in APP_MODULES}
                else:
                    module_cols = st.columns(3)
                    for index, (module_key, module_name) in enumerate(APP_MODULES.items()):
                        module_levels_new[module_key] = module_cols[index % 3].selectbox(
                            module_name, list(module_level_labels), index=0, key=f"new_module_{new_user_form_nonce}_{module_key}",
                        )
                if role_new_value == "operator":
                    st.markdown("**Permissões especiais**")
                    c3, c4 = st.columns(2)
                    allow_delete_clients_new = c3.checkbox("Autorizar exclusão de clientes", value=False)
                    allow_delete_machines_new = c4.checkbox("Autorizar exclusão de máquinas", value=False)
                    c5, c6 = st.columns(2)
                    allow_passwords_new = c5.checkbox("Autorizar revelação de senhas de acesso", value=False)
                    allow_delete_tickets_new = c6.checkbox("Autorizar arquivar/restaurar e excluir chamados", value=False)
                    allow_ticket_activity_new = st.checkbox("Autorizar registro de atividade de máquina a partir de chamado", value=False, key=f"user_ticket_activity_new_{new_user_form_nonce}")
                else:
                    allow_delete_clients_new = allow_delete_machines_new = allow_passwords_new = allow_delete_tickets_new = allow_ticket_activity_new = False
                allow_payment_alerts_new = False if dashboard_viewer_new else st.checkbox("Ser avisado sobre Pagamentos dos Clientes", value=False, key=f"user_payment_alerts_new_{new_user_form_nonce}")
                if role_new_value != "admin":
                    st.markdown("**Escopo de clientes autorizados**")
                    restrict_clients_new = st.checkbox("Restringir acesso somente aos clientes selecionados abaixo", value=False, key=f"new_user_restrict_clients_{new_user_form_nonce}")
                    selected_scope_labels_new = st.multiselect("Clientes autorizados para esta conta", list(scope_client_map.keys()), key=f"new_user_client_scopes_{new_user_form_nonce}")
                else:
                    restrict_clients_new = False
                    selected_scope_labels_new = []
                if dashboard_viewer_new:
                    dashboard_viewer_no_idle_expiration_new = st.checkbox(
                        "Não deslogar por ociosidade", value=True, key=f"new_viewer_no_idle_expiration_{new_user_form_nonce}",
                        help="Quando desmarcado, o limite de inatividade definido para a conta será aplicado.",
                    )
                    idle_timeout_new = 15
                else:
                    dashboard_viewer_no_idle_expiration_new = False
                    idle_timeout_new = st.selectbox("Tempo máximo ocioso antes de sair (minutos)", SESSION_TIMEOUT_OPTIONS, index=2)
                create_user = st.form_submit_button("Criar conta", type="primary")
                cancel_create_user = st.form_submit_button("Cancelar")
                if cancel_create_user:
                    st.session_state["new_user_form_nonce"] = new_user_form_nonce + 1
                    st.session_state["_reset_new_user_role"] = True
                    st.rerun(scope="fragment")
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
                        module_permissions_value = {module: (module_level_labels.get(label, label)) for module, label in module_levels_new.items()}
                        if role_value == "admin":
                            module_permissions_value = {module: "edit" for module in APP_MODULES}
                        elif dashboard_viewer_new:
                            module_permissions_value = {module: ("view" if module == "monitoring" else "none") for module in APP_MODULES}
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
                                user_row = conn.execute("INSERT INTO users(username,full_name,role,password_hash,active,can_delete_clients,can_delete_machines,can_access_reports,can_view_access_passwords,email,telegram_chat_id,can_receive_payment_alerts,can_access_finance,finance_access_level,idle_timeout_minutes,can_access_tickets,can_log_ticket_activity,can_delete_tickets,module_permissions,dashboard_viewer,dashboard_viewer_no_idle_expiration,created_at,created_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id", (username_new.strip(), fullname_new.strip(), role_value, hash_password(password_new), 1, delete_clients_value, delete_machines_value, reports_value, passwords_value, email_new.strip(), telegram_chat_id_new.strip(), alerts_value, finance_value, finance_level_value, idle_timeout_new, tickets_value, ticket_activity_value, delete_tickets_value, module_permissions_json, int(dashboard_viewer_new), int(dashboard_viewer_new and dashboard_viewer_no_idle_expiration_new), now(), current_user()["username"])).fetchone()
                                new_user_id = user_row["id"]
                                eff_restrict_new, eff_scope_ids_new = set_user_client_scope(
                                    conn, new_user_id, bool(restrict_clients_new),
                                    [scope_client_map[lbl] for lbl in selected_scope_labels_new if lbl in scope_client_map],
                                    now(),
                                )
                            audit_event("CREATE_USER", "user", new_user_id, {"username": username_new.strip(), "role": role_value, "dashboard_viewer": dashboard_viewer_new, "dashboard_viewer_no_idle_expiration": bool(dashboard_viewer_new and dashboard_viewer_no_idle_expiration_new), "idle_timeout_minutes": idle_timeout_new, "module_permissions": module_permissions_value, "restrict_clients": eff_restrict_new, "scoped_clients_count": len(eff_scope_ids_new), "telegram_chat_id_configured": bool(telegram_chat_id_new.strip()), "can_delete_clients": bool(delete_clients_value), "can_delete_machines": bool(delete_machines_value), "can_view_access_passwords": bool(passwords_value), "can_delete_tickets": bool(delete_tickets_value), "can_log_ticket_activity": bool(ticket_activity_value), "can_receive_payment_alerts": bool(alerts_value), "finance_access_level": finance_level_value})
                            st.success("Conta criada.")
                            st.session_state["new_user_form_nonce"] = new_user_form_nonce + 1
                            st.session_state["_reset_new_user_role"] = True
                            st.rerun(scope="fragment")
                        except IntegrityError:
                            st.error("Esse nome de usuário já existe.")
        with db() as conn:
            accounts = conn.execute("SELECT * FROM users ORDER BY username").fetchall()
        for account in accounts:
            account = dict(account)
            account_module_permissions = parse_module_permissions(account)
            account_role_label = "Visualizador de painéis" if account.get("dashboard_viewer") else {"admin": "Administrador", "operator": "Usuário", "viewer": "Visualizador"}.get(account["role"], account["role"])
            with db() as conn:
                curr_restrict_clients, curr_scoped_ids = get_user_client_scope(conn, account["id"])
            with st.expander(f"{account['full_name']} (@{account['username']}) · {account_role_label}" + (" · desativada" if not account["active"] else "") + (f" · {len(curr_scoped_ids)} cliente(s)" if curr_restrict_clients else "")):
                account_key = get_login_account_key(account["username"])
                locked_seconds = login_rate_limit_remaining(account_key)
                if locked_seconds:
                    st.warning(f"Conta bloqueada por falhas de autenticação. Tempo restante aproximado: {locked_seconds // 3600}h {(locked_seconds % 3600) // 60}min.")
                    if st.button("Desbloquear conta", key=f"unlock_login_{account['id']}", type="primary"):
                        clear_login_failures(account_key)
                        audit_event("ADMIN_UNLOCK_USER_LOGIN", "user", account["id"], {"username": account["username"]})
                        st.success("Bloqueio de login removido.")
                        st.rerun(scope="fragment")
                role_current_code = ROLE_DASHBOARD_VIEWER if account_role_label == ROLE_LABELS[ROLE_DASHBOARD_VIEWER] else role_code(account_role_label)
                edit_role_key = f"edit_user_role_{account['id']}"
                if role_code(st.session_state.get(edit_role_key)) != st.session_state.get(edit_role_key):
                    st.session_state[edit_role_key] = role_current_code
                role_edit_code = st.selectbox("Perfil", list(ROLE_OPTIONS), key=edit_role_key, format_func=label_func(ROLE_LABELS))
                role_edit_value = ROLE_VIEWER if role_edit_code == ROLE_DASHBOARD_VIEWER else role_edit_code
                dashboard_viewer_edit = role_edit_code == ROLE_DASHBOARD_VIEWER
                with st.form(f"edit_user_{account['id']}"):
                    fullname_edit = st.text_input("Nome completo", account["full_name"])
                    if dashboard_viewer_edit:
                        email_edit = account.get("email", "") or ""
                        telegram_chat_id_edit = account.get("telegram_chat_id", "") or ""
                    else:
                        email_edit = st.text_input("E-mail do usuário para alertas (opcional)", account.get("email", "") or "")
                        telegram_chat_id_edit = st.text_input("ID numérico do grupo Telegram do usuário (opcional)", value=account.get("telegram_chat_id", "") or "", help="Usado para avisar o responsável quando um chamado for atribuído a esta conta.")
                    active_edit = st.checkbox("Conta ativa", value=bool(account["active"]))
                    st.markdown("**Permissões por módulo**")
                    module_levels_edit = {}
                    module_level_options = {"Sem acesso": "none", "Visualizar": "view", "Criar/editar": "edit"}
                    if role_edit_value == "viewer":
                        if dashboard_viewer_edit:
                            st.caption("Acesso somente de leitura a painéis e dashboards de monitoração; demais módulos e ações permanecem bloqueados.")
                            module_levels_edit = {module: ("Visualizar" if module == "monitoring" else "Sem acesso") for module in APP_MODULES}
                        else:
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
                    alerts_edit = False if dashboard_viewer_edit else st.checkbox("Ser avisado sobre Pagamentos dos Clientes", value=bool(account.get("can_receive_payment_alerts")), key=f"user_payment_alerts_edit_{account['id']}")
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
                    if dashboard_viewer_edit:
                        dashboard_viewer_no_idle_expiration_edit = st.checkbox(
                            "Não deslogar por ociosidade", value=bool(account.get("dashboard_viewer_no_idle_expiration", 1)),
                            key=f"edit_viewer_no_idle_expiration_{account['id']}",
                            help="Quando desmarcado, o limite de inatividade definido para a conta será aplicado.",
                        )
                        idle_edit = idle_current if idle_current in idle_options else 15
                    else:
                        dashboard_viewer_no_idle_expiration_edit = False
                        idle_edit = st.selectbox("Tempo máximo ocioso antes de sair (minutos)", idle_options, index=idle_options.index(idle_current) if idle_current in idle_options else 2)
                    password_reset = st.text_input("Nova senha (vazio mantém a atual)", type="password")
                    reset_mfa = st.checkbox("Redefinir MFA deste usuário (revoga sessões e exige novo cadastro)", value=False, key=f"reset_mfa_{account['id']}")
                    mfa_exempt_edit = st.checkbox("Isentar esta conta da exigência de MFA", value=bool(account.get("mfa_exempt", 0)), key=f"mfa_exempt_{account['id']}", help="Por padrão, todas as contas precisam cadastrar e usar MFA. A exceção fica registrada em auditoria e revoga as sessões existentes.")
                    save_user = st.form_submit_button("Salvar usuário", type="primary")
                    if save_user:
                        role_value = role_edit_value
                        with db() as conn:
                            admins_left = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND id<>%s", (account["id"],)).fetchone()[0]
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
                            module_permissions_value = {module: (module_level_options.get(label, label)) for module, label in module_levels_edit.items()}
                            if role_value == "admin":
                                module_permissions_value = {module: "edit" for module in APP_MODULES}
                            elif dashboard_viewer_edit:
                                module_permissions_value = {module: ("view" if module == "monitoring" else "none") for module in APP_MODULES}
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
                                bool(dashboard_viewer_edit) != bool(account.get("dashboard_viewer", 0)),
                                bool(dashboard_viewer_edit and dashboard_viewer_no_idle_expiration_edit) != bool(account.get("dashboard_viewer_no_idle_expiration", 1)),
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
                                    conn.execute("UPDATE users SET full_name=%s,email=%s,telegram_chat_id=%s,role=%s,dashboard_viewer=%s,dashboard_viewer_no_idle_expiration=%s,active=%s,can_delete_clients=%s,can_delete_machines=%s,can_access_reports=%s,can_view_access_passwords=%s,can_receive_payment_alerts=%s,can_access_finance=%s,finance_access_level=%s,idle_timeout_minutes=%s,can_access_tickets=%s,can_log_ticket_activity=%s,can_delete_tickets=%s,module_permissions=%s,password_hash=%s WHERE id=%s", (fullname_edit.strip(), email_edit.strip(), telegram_chat_id_edit.strip(), role_value, int(dashboard_viewer_edit), int(dashboard_viewer_edit and dashboard_viewer_no_idle_expiration_edit), int(active_edit), delete_clients_value, delete_machines_value, reports_value, passwords_value, alerts_value, finance_value, finance_level_value, idle_edit, tickets_value, ticket_activity_value, delete_tickets_value, module_permissions_json, hash_password(password_reset), account["id"]))
                                else:
                                    conn.execute("UPDATE users SET full_name=%s,email=%s,telegram_chat_id=%s,role=%s,dashboard_viewer=%s,dashboard_viewer_no_idle_expiration=%s,active=%s,can_delete_clients=%s,can_delete_machines=%s,can_access_reports=%s,can_view_access_passwords=%s,can_receive_payment_alerts=%s,can_access_finance=%s,finance_access_level=%s,idle_timeout_minutes=%s,can_access_tickets=%s,can_log_ticket_activity=%s,can_delete_tickets=%s,module_permissions=%s WHERE id=%s", (fullname_edit.strip(), email_edit.strip(), telegram_chat_id_edit.strip(), role_value, int(dashboard_viewer_edit), int(dashboard_viewer_edit and dashboard_viewer_no_idle_expiration_edit), int(active_edit), delete_clients_value, delete_machines_value, reports_value, passwords_value, alerts_value, finance_value, finance_level_value, idle_edit, tickets_value, ticket_activity_value, delete_tickets_value, module_permissions_json, account["id"]))
                                eff_restrict_edit, eff_scope_ids_edit = set_user_client_scope(
                                    conn, account["id"], bool(restrict_clients_edit), new_scope_ids_edit, now()
                                )
                                mfa_exemption_changed = bool(mfa_exempt_edit) != bool(account.get("mfa_exempt", 0))
                                conn.execute("UPDATE users SET mfa_exempt=%s WHERE id=%s", (int(mfa_exempt_edit), account["id"]))
                                if reset_mfa:
                                    conn.execute("UPDATE users SET mfa_enabled=0,mfa_secret_encrypted=NULL,mfa_recovery_hashes='[]',mfa_last_counter=-1 WHERE id=%s", (account["id"],))
                                if password_reset:
                                    conn.execute("DELETE FROM login_rate_limits WHERE client_key=%s", (get_login_account_key(account["username"]),))
                                if not active_edit or password_reset or reset_mfa or authorization_changed or mfa_exemption_changed:
                                    conn.execute("DELETE FROM auth_sessions WHERE user_id=%s", (account["id"],))
                            audit_event("UPDATE_USER", "user", account["id"], {"username": account["username"], "role": role_value, "dashboard_viewer": dashboard_viewer_edit, "dashboard_viewer_no_idle_expiration": bool(dashboard_viewer_edit and dashboard_viewer_no_idle_expiration_edit), "active": bool(active_edit), "idle_timeout_minutes": idle_edit, "password_reset": bool(password_reset), "mfa_reset": bool(reset_mfa), "mfa_exempt": bool(mfa_exempt_edit), "module_permissions": module_permissions_value, "restrict_clients": eff_restrict_edit, "scoped_clients_count": len(eff_scope_ids_edit), "telegram_chat_id_configured": bool(telegram_chat_id_edit.strip()), "can_log_ticket_activity": bool(ticket_activity_value), "can_delete_clients": bool(delete_clients_value), "can_delete_machines": bool(delete_machines_value), "can_view_access_passwords": bool(passwords_value), "can_delete_tickets": bool(delete_tickets_value), "can_receive_payment_alerts": bool(alerts_value), "finance_access_level": finance_level_value})
                            st.success("Conta atualizada.")
                            st.rerun(scope="fragment")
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
                            st.rerun(scope="fragment")
                        if delete_user_submit:
                            if not confirm_user_delete:
                                st.error("Marque a confirmação antes de excluir a conta.")
                            else:
                                delete_error = None
                                deleted_account = None
                                revoked_sessions = 0
                                with db() as conn:
                                    target = conn.execute("SELECT id,username,full_name,role,active FROM users WHERE id=%s", (account["id"],)).fetchone()
                                    if not target:
                                        delete_error = "A conta não existe mais. Atualize a página."
                                    elif target["id"] == current_user()["id"]:
                                        delete_error = "Não é possível excluir a conta usada nesta sessão."
                                    else:
                                        active_admins = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND id<>%s", (target["id"],)).fetchone()[0]
                                        if target["role"] == "admin" and target["active"] and active_admins == 0:
                                            delete_error = "Não é possível excluir o último administrador ativo. Crie ou ative outro administrador primeiro."
                                        else:
                                            deleted_account = dict(target)
                                            revoked_sessions = conn.execute("DELETE FROM auth_sessions WHERE user_id=%s", (target["id"],)).rowcount
                                            conn.execute("DELETE FROM users WHERE id=%s", (target["id"],))
                                if delete_error:
                                    st.error(delete_error)
                                else:
                                    audit_event("DELETE_USER", "user", account["id"], {"username": deleted_account["username"], "full_name": deleted_account["full_name"], "role": deleted_account["role"], "active": bool(deleted_account["active"]), "sessions_revoked": revoked_sessions})
                                    st.session_state.pop("pending_user_delete_id", None)
                                    st.success(f"A conta @{deleted_account['username']} foi excluída. A auditoria histórica foi mantida.")
                                    st.rerun(scope="fragment")
                elif st.button("Excluir conta", key=f"request_delete_user_{account['id']}"):
                    st.session_state["pending_user_delete_id"] = account["id"]
                    st.rerun(scope="fragment")

    elif page == NAV_AUDIT:
        if not is_admin():
            st.error("Auditoria disponível somente para administradores.")
            st.stop()
        st.subheader("Auditoria do sistema")
        st.caption("Registro cronológico de logins, navegação e operações. Senhas e chaves não são armazenadas no log.")
        with st.expander("Autoauditoria de segurança", expanded=False):
            st.caption("Executa verificações somente leitura no banco, permissões locais, chave de criptografia e certificado. Nenhum segredo é exibido ou incluído no evento de auditoria.")
            full_integrity_check = st.checkbox("Executar também verificação completa de integridade PostgreSQL (pode levar tempo em bancos grandes)", key="self_audit_full_integrity")
            if st.button("Auditar segurança do sistema", type="primary", key="run_security_self_audit"):
                security_results = run_security_self_audit(full_integrity=full_integrity_check)
                st.session_state["security_self_audit_results"] = security_results
                error_count = sum(item["Resultado"] == AUDIT_RESULT_ERROR for item in security_results)
                warning_count = sum(item["Resultado"] == AUDIT_RESULT_WARN for item in security_results)
                problems = [item for item in security_results if item["Resultado"] in (AUDIT_RESULT_ERROR, AUDIT_RESULT_WARN)]
                if problems:
                    digest = hashlib.sha256(json.dumps(problems, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()[:20]
                    create_admin_alert(f"manual-audit:{now()}:{digest}", "Problemas detectados na auditoria do sistema", f"Auditoria manual: {error_count} erro(s), {warning_count} atenção(ões). Abra Auditoria para consultar os resultados.")
                audit_event("SECURITY_SELF_AUDIT", "system_security", details={"checks": len(security_results), "errors": error_count, "warnings": warning_count, "full_integrity_check": full_integrity_check})
            if st.session_state.get("security_self_audit_results"):
                current_results = st.session_state["security_self_audit_results"]
                error_count = sum(item["Resultado"] == AUDIT_RESULT_ERROR for item in current_results)
                warning_count = sum(item["Resultado"] == AUDIT_RESULT_WARN for item in current_results)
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
                events = conn.execute("SELECT id,created_at,username,action,entity_type,entity_id,details FROM audit_logs WHERE username LIKE %s ORDER BY id DESC LIMIT 5000", (f"%{username_filter.strip()}%",)).fetchall()
            else:
                events = conn.execute("SELECT id,created_at,username,action,entity_type,entity_id,details FROM audit_logs ORDER BY id DESC LIMIT 5000").fetchall()
        st.caption(f"Exibindo {len(events)} eventos mais recentes (máximo 5.000).")
        event_dicts = [dict(event) for event in events]
        for event in event_dicts:
            event["created_at"] = format_server_datetime(event.get("created_at"))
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

    elif page == NAV_HTTPS_CERT:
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
            remaining_days = (valid_until - datetime.now(UTC)).days
            self_signed = active_cert.issuer == active_cert.subject
            st.write(f"**Emissor:** {'Autoassinado' if self_signed else active_cert.issuer.rfc4514_string()}")
            st.write(f"**Nome do certificado:** {active_cert.subject.rfc4514_string()}")
            st.write(f"**Validade:** {valid_from.strftime('%d/%m/%Y %H:%M UTC')} até {valid_until.strftime('%d/%m/%Y %H:%M UTC')}")
            st.write(f"**Dias restantes:** {max(remaining_days, 0)}")
            try:
                active_san = active_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                has_san = bool(active_san.get_values_for_type(x509.DNSName) or active_san.get_values_for_type(x509.IPAddress))
            except x509.ExtensionNotFound:
                has_san = False
            if not has_san:
                st.error("Este certificado não contém Subject Alternative Name (SAN). Agentes modernos recusam certificados que dependem apenas do Common Name. Gere um novo certificado incluindo o hostname/IP usado pelos agentes e reinicie o serviço.")
            if self_signed:
                st.download_button(
                    "Baixar certificado público para confiar no agente",
                    data=active_cert.public_bytes(serialization.Encoding.PEM),
                    file_name="synapse-server-ca.crt",
                    mime="application/x-pem-file",
                    help="Copie este certificado público para cada agente e use --ca-cert no pareamento. Nunca distribua a chave privada.",
                )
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
                        st.rerun(scope="fragment")
                    except Exception as exc:
                        st.error(f"Não foi possível renovar o certificado: {exc}")
            elif not self_signed and remaining_days <= 30:
                st.info("Certificado assinado por uma autoridade: solicite a renovação ao emissor e envie o novo certificado e a chave abaixo.")
        else:
            st.warning("Nenhum certificado HTTPS válido está instalado. Envie um certificado existente ou gere um autoassinado abaixo.")

        suggested_host = certificate_host_hint(active_cert) if active_cert else ""
        if active_cert and not suggested_host:
            legacy_cn = active_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            suggested_host = str(legacy_cn[0].value) if legacy_cn else ""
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
                        st.rerun(scope="fragment")
                    except Exception as exc:
                        st.error(f"Não foi possível instalar o certificado: {exc}")

        st.divider()
        st.markdown("**Não possui certificado? Gere um autoassinado válido por 1 ano.**")
        st.warning("Certificados autoassinados criptografam a conexão, mas navegadores e agentes precisam confiar explicitamente neles. Para agentes, baixe o certificado público acima e use `--ca-cert /caminho/synapse-server-ca.crt`; nunca desative a verificação TLS. Para uso público, prefira certificado de autoridade confiável.")
        if st.button("Gerar certificado autoassinado por 1 ano", type="primary"):
            try:
                generated = generate_self_signed_certificate(cert_hostname)
                audit_event("GENERATE_TLS_CERTIFICATE", "tls_certificate", details={"subject": generated.subject.rfc4514_string(), "expires": certificate_dates(generated)[1].isoformat()})
                st.success("Certificado criado. Reinicie o aplicativo com run_https.sh para habilitar HTTPS.")
                st.rerun(scope="fragment")
            except Exception as exc:
                st.error(f"Não foi possível gerar o certificado: {exc}")

    elif page == NAV_BACKUP:
        if not is_admin():
            st.error("Backup e restauração disponíveis somente para administradores.")
            st.stop()
        st.subheader("Backup criptografado e restauração")
        st.warning("A senha deste backup não é armazenada. Você precisará da mesma senha para restaurar. Os novos backups incluem o banco principal e o banco de telemetria; restaurar substitui os dois e preserva/mescla a auditoria atual. Antes da restauração, mantenha o modo de manutenção ativo e interrompa temporariamente a coleta dos agentes para evitar gravações concorrentes.")
        control = get_system_control()
        with st.expander("Modo de manutenção", expanded=bool(control["maintenance_enabled"])):
            if control["maintenance_enabled"]:
                st.error(f"Manutenção ATIVA desde {format_server_datetime(control.get('updated_at'))} (por {control['updated_by'] or 'não informado'}). Usuários não administradores estão bloqueados.")
                st.caption("A ativação revoga as demais sessões. A barreira impede novas interações autenticadas; ela não interrompe uma execução que já estava em andamento nem outros processos que acessem diretamente o banco.")
                with st.form("disable_maintenance_form"):
                    disable_phrase = st.text_input("Digite DESATIVAR para confirmar", key="disable_maintenance_phrase")
                    disable_maintenance = st.form_submit_button("Desativar modo de manutenção")
                    if disable_maintenance:
                        if disable_phrase.strip() != "DESATIVAR":
                            st.error("Digite exatamente DESATIVAR para confirmar.")
                        else:
                            set_maintenance_mode(False)
                            st.success("Modo de manutenção desativado.")
                            st.rerun(scope="fragment")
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
                            st.rerun(scope="fragment")
        if st.button("Recriar banco de dados", key="open_recreate_database_from_backup", type="secondary"):
            st.session_state.current_page = NAV_RECREATE_DB
            st.rerun(scope="app")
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
                        backup_path = _manual_backup_destination()
                        create_encrypted_backup_to_path(backup_password, backup_path)
                        st.session_state.encrypted_backup_path = str(backup_path)
                        st.session_state.encrypted_backup_name = f"backup_synapse_{datetime.now().strftime('%Y%m%d_%H%M%S')}.enc"
                        audit_event("CREATE_ENCRYPTED_BACKUP", "database", details={"format": "CLIENTESDB-ENC-v3", "includes_telemetry": True})
                        st.success("Backup criado com os bancos principal e de telemetria. Baixe o arquivo e guarde a senha em local seguro.")
                    except Exception as exc:
                        st.error(f"Não foi possível criar o backup: {exc}")
        backup_download_path = Path(st.session_state.get("encrypted_backup_path") or "")
        if backup_download_path.is_file() and not backup_download_path.is_symlink():
            with backup_download_path.open("rb") as backup_stream:
                st.download_button("Baixar backup criptografado", data=backup_stream, file_name=st.session_state.encrypted_backup_name, mime="application/octet-stream")

        st.divider()
        st.markdown("**Backup automático e política de retenção**")
        st.caption(
            "Novos backups manuais e automáticos usam o formato criptografado em streaming CLIENTESDB-ENC-v3; backups antigos v1/v2 continuam aceitos. "
            "A senha configurada é armazenada cifrada junto às configurações; deixá-la em branco mantém a senha atual. A alteração vale apenas para novos arquivos e não altera backups já criados. "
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
            auto_password_new = st.text_input("Senha de criptografia dos novos backups (mínimo 12 caracteres; vazio mantém a atual)", type="password", key="auto_backup_encryption_password")
            auto_password_confirm = st.text_input("Confirme a senha de criptografia", type="password", key="auto_backup_encryption_password_confirm")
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
                "encryption_password": str(auto_cfg.get("encryption_password") or ""),
            }
            if auto_password_new or auto_password_confirm:
                if len(auto_password_new) < 12:
                    st.error("A senha de criptografia deve conter pelo menos 12 caracteres.")
                elif auto_password_new != auto_password_confirm:
                    st.error("A confirmação da senha de criptografia não corresponde.")
                else:
                    new_auto_cfg["encryption_password"] = auto_password_new
            if not (auto_password_new or auto_password_confirm) or (len(auto_password_new) >= 12 and auto_password_new == auto_password_confirm):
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
                        "encryption_password_changed": bool(auto_password_new),
                    })
                    st.success("Configuração de backup automático salva cifrada.")
                    st.rerun(scope="fragment")
        auto_action_cols = st.columns(2)
        if auto_action_cols[0].button("Executar backup automático agora", key="run_auto_backup_now", disabled=not bool(saved_auto_cfg.get("enabled"))):
            try:
                executed = run_auto_backup_once(str(DB_PATH), os.getenv("APP_ENCRYPTION_KEY", ""), dedicated_key=os.getenv("SYNAPSE_AUTO_BACKUP_KEY", "") or None)
                audit_event("RUN_AUTO_BACKUP_MANUAL", "backup", "automatic_backup", {"executed": bool(executed)})
                if executed:
                    st.success("Backup automático criptografado gerado na pasta configurada.")
                else:
                    st.info("Backup automático está desabilitado.")
                st.rerun(scope="fragment")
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
                max_upload_bytes = 2 * backup_database_limit_bytes() + 16 * 1024 * 1024
                with tempfile.TemporaryDirectory(prefix="synapse-backup-upload-") as upload_dir:
                    upload_path = Path(upload_dir) / "uploaded.enc"
                    fd = os.open(upload_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    total = 0
                    uploaded_backup.seek(0)
                    with os.fdopen(fd, "wb") as destination:
                        while True:
                            block = uploaded_backup.read(1024 * 1024)
                            if not block:
                                break
                            total += len(block)
                            if total > max_upload_bytes:
                                raise ValueError("O arquivo de backup excede o limite operacional configurado.")
                            destination.write(block)
                        destination.flush()
                        os.fsync(destination.fileno())
                    restore_encrypted_backup(upload_path, restore_password)
                st.session_state.clear()
                st.session_state.flash_message = "Backup restaurado. Entre novamente usando uma conta presente no backup restaurado."
                st.rerun(scope="fragment")
            except Exception as exc:
                audit_event("RESTORE_FAILED", "database", details={"error": str(exc)[:300]})
                st.error(f"Falha ao restaurar: {exc}")

    if page == NAV_RECREATE_DB:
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

    elif page == NAV_COMPANY:
        if not is_admin():
            st.error("Acesso restrito a administradores.")
            st.stop()
        st.subheader("Dados da empresa prestadora de serviços")
        st.caption("Cadastre aqui os dados da sua empresa, que atua como prestadora. Este cadastro é único e separado dos clientes atendidos.")
        with db() as conn:
            provider = conn.execute("SELECT * FROM provider_company WHERE id=1").fetchone()
        p = dict(provider) if provider else {}
        provider_form_nonce = int(st.session_state.get("provider_form_nonce", 0) or 0)
        with st.form(f"provider_company_form_{provider_form_nonce}"):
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
            cancel_provider = st.form_submit_button("Cancelar")
            if cancel_provider:
                st.session_state["provider_form_nonce"] = provider_form_nonce + 1
                st.rerun(scope="fragment")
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
                                VALUES(1,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                                ON CONFLICT(id) DO UPDATE SET trade_name=excluded.trade_name,legal_name=excluded.legal_name,cnpj=excluded.cnpj,state_registration=excluded.state_registration,municipal_registration=excluded.municipal_registration,tax_regime=excluded.tax_regime,service_description=excluded.service_description,contact_name=excluded.contact_name,email=excluded.email,phone=excluded.phone,whatsapp=excluded.whatsapp,website=excluded.website,zip_code=excluded.zip_code,street=excluded.street,address_number=excluded.address_number,address_complement=excluded.address_complement,neighborhood=excluded.neighborhood,city=excluded.city,state=excluded.state,country=excluded.country,notes=excluded.notes,updated_at=excluded.updated_at""", values)
                        audit_event("UPDATE", "provider_company", 1, {"trade_name": trade_name.strip()})
                        st.success("Dados da empresa prestadora salvos.")
                        st.session_state["provider_form_nonce"] = provider_form_nonce + 1
                        st.rerun(scope="fragment")

    elif page == NAV_OVERVIEW:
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
                ORDER BY quantidade DESC, acesso""", ov_m_params).fetchall()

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


    elif page == NAV_REPORTS:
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
                        conn.execute("UPDATE report_settings SET report_title=%s,company_name=%s,logo_png=%s,updated_at=%s WHERE id=1", (custom_report_title.strip(), custom_company_name.strip(), report_logo_to_save, now()))
                    audit_event("UPDATE", "report_settings", 1, {"company_name": custom_company_name.strip(), "custom_title": bool(custom_report_title.strip()), "logo_saved": bool(report_logo_to_save)})
                    st.success("Personalização dos relatórios salva.")
                    st.rerun(scope="fragment")
        custom_report_title = report_settings.get("report_title", "") or ""
        report_company_name = report_settings.get("company_name", "") or provider_name
        report_logo_bytes = saved_report_logo
        report_scope_labels = {"general": "Geral — todos os clientes", "individual": "Individual — um cliente", "monitoring": "Monitoramento — relatórios personalizados"}
        report_scope_options = ["general", "individual"]
        if can_access_module("monitoring"):
            report_scope_options.append("monitoring")
        report_scope = st.selectbox("Escopo", report_scope_options, format_func=label_func(report_scope_labels))
        with st.expander("Tempo de atendimento e classificação das atividades", expanded=False):
            period_cols = st.columns(2)
            work_period_start = period_cols[0].date_input("Início do período", value=date.today().replace(day=1), key="ticket_work_report_start")
            work_period_end = period_cols[1].date_input("Fim do período", value=date.today(), key="ticket_work_report_end")
            if work_period_end < work_period_start:
                st.error("O fim do período não pode ser anterior ao início.")
            else:
                allowed_ids = current_user_allowed_client_ids()
                ticket_scope, ticket_scope_params = sql_client_filter("t.client_id", allowed_ids)
                work_rows = []
                with db() as conn:
                    for table_alias, table_name, actor_expr, activity_label in (("a", "ticket_activities", "a.created_by", "Chamado"), ("ma", "machine_activities", "''", "Máquina")):
                        relation = "JOIN tickets t ON t.id=a.ticket_id" if table_name == "ticket_activities" else "JOIN tickets t ON t.activity_id=ma.id"
                        work_rows.extend(conn.execute(f"SELECT t.id AS ticket_id,t.subject,COALESCE(NULLIF(c.company,''),c.name,'Sem cliente') AS client_name,%s AS activity_type,{table_alias}.activity_date,{table_alias}.start_time,{table_alias}.end_time,{table_alias}.service_mode,{table_alias}.cause,{table_alias}.result,{actor_expr} AS actor,{relation and 't.client_id'} AS client_id FROM {table_name} {table_alias} {relation} LEFT JOIN clients c ON c.id=t.client_id WHERE {table_alias}.activity_date>=%s AND {table_alias}.activity_date<=%s" + (f" AND ({ticket_scope})" if ticket_scope else "") + " ORDER BY activity_date,start_time,t.id", [activity_label, work_period_start.isoformat(), work_period_end.isoformat(), *ticket_scope_params]).fetchall())
                report_work_rows = [dict(row) for row in work_rows]
                work_total = total_activity_minutes(report_work_rows)
                st.metric("Tempo de atendimento no período", format_duration(work_total), help="Soma das durações das atividades do chamado e das atividades de máquina associadas.")
                if report_work_rows:
                    st.dataframe([{"Chamado": row["ticket_id"], "Cliente": row["client_name"], "Assunto": row["subject"], "Tipo": row["activity_type"], "Data": display_date(row["activity_date"]), "Início": row["start_time"] or "—", "Fim": row["end_time"] or "—", "Duração": format_duration(total_activity_minutes([row])), "Forma": row["service_mode"] or "—", "Causa": row["cause"] or "—", "Resultado": row["result"] or "—", "Responsável": row["actor"] or "—"} for row in report_work_rows], width="stretch", hide_index=True)
                    report_work_df = pd.DataFrame([{ "Chamado": row["ticket_id"], "Cliente": row["client_name"], "Assunto": row["subject"], "Tipo": row["activity_type"], "Data": row["activity_date"], "Início": row["start_time"] or "—", "Fim": row["end_time"] or "—", "Duração (min)": total_activity_minutes([row]), "Forma": row["service_mode"], "Causa": row["cause"], "Resultado": row["result"], "Responsável": row["actor"]} for row in report_work_rows])
                    st.download_button("Baixar CSV de atividades", report_work_df.to_csv(index=False).encode("utf-8-sig"), file_name=f"relatorio-tempo-atendimento-{work_period_start.isoformat()}-{work_period_end.isoformat()}.csv", mime="text/csv", key="download_ticket_work_report")
                else:
                    st.info("Não há atividades classificadas no período selecionado.")
        if report_scope == "monitoring":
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
                db_ctx=db,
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
        currency = lambda value: _format_brl_locale(value)
        include_activities = False
        include_machine_accesses = False
        period_valid = True
        activities_newest_first = False
        activity_date_from = ""
        activity_date_to = ""

        def show_activity_period(key_prefix):
            st.caption("Informe o período das atividades que serão incluídas. Deixe os dois campos vazios para incluir todas as datas.")
            p1, p2 = st.columns(2)
            raw_from = p1.text_input("Data inicial (DD/MM/AAAA)", key=f"{key_prefix}_activity_from", placeholder="Sem limite inicial")
            raw_to = p2.text_input("Data final (DD/MM/AAAA)", key=f"{key_prefix}_activity_to", placeholder="Sem limite final")
            order_choice = st.radio(
                "Ordem das atividades",
                list(ACTIVITY_ORDER_OPTIONS),
                index=0,
                horizontal=True,
                key=f"{key_prefix}_activity_order",
                help="Por padrão o relatório segue a ordem cronológica, da atividade mais antiga para a mais nova.",
            )
            newest_first = order_choice == ACTIVITY_ORDER_NEWEST_FIRST
            try:
                parsed_from = normalize_date(raw_from) if raw_from.strip() else ""
                parsed_to = normalize_date(raw_to) if raw_to.strip() else ""
                if parsed_from and parsed_to and parsed_from > parsed_to:
                    raise ValueError("A data inicial deve ser anterior ou igual à data final.")
                return parsed_from, parsed_to, True, newest_first
            except ValueError as exc:
                st.error(str(exc))
                return "", "", False, newest_first

        if report_scope == "general":
            report_category = st.selectbox("Tipo de relatório geral", ["general", "overview_stats", "machines", "contracts", "values"],
                                           format_func=label_func({"general": "Geral", "overview_stats": "Estatísticas da visão geral", "machines": "Máquinas", "contracts": "Contratos", "values": "Valores"}))
            if report_category in ("overview_stats", "machines") and report_machine_total > MAX_REPORT_MACHINE_ROWS:
                report_limit_exceeded = True
            include_activities = st.checkbox("Incluir atividades no relatório", value=True, key="general_report_include_activities") if report_category == "machines" else False
            if include_activities:
                activity_date_from, activity_date_to, period_valid, activities_newest_first = show_activity_period("general")
            with db() as conn:
                machine_counts = {row["client_id"]: row["machine_count"] for row in conn.execute("SELECT client_id,COUNT(*) AS machine_count FROM machines GROUP BY client_id")}
            monthly_total = sum(float(client["monthly_fee"] or 0) for client in clients)
            report_summary = [f"Clientes cadastrados: {len(clients)}", f"Máquinas cadastradas: {report_machine_total}"]
            if report_category == "overview_stats":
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
                        ORDER BY quantity DESC, label""", rep_m_params).fetchall()
                    overview_access_counts = conn.execute(f"""SELECT COALESCE(NULLIF(TRIM(a.service_name),''),'Não informado') AS label,
                        COUNT(*) AS quantity FROM accesses a JOIN machines m ON m.id=a.machine_id{rep_m_where} GROUP BY COALESCE(NULLIF(TRIM(a.service_name),''),'Não informado')
                        ORDER BY quantity DESC, label""", rep_m_params).fetchall()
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
            elif report_category == "general":
                report_title = "Relatório geral de clientes"
                rows = [[company_label(client), client["name"], client["contract_type"] or "—", display_date(client["contract_expiration"]) or "—", client["sla"] or "—", str(machine_counts.get(client["id"], 0)), currency(client["monthly_fee"])] for client in clients]
                report_summary.append(f"Valor mensal contratado: {currency(monthly_total)}")
                report_sections = [{"title": "Resumo por cliente", "headers": ["Empresa", "Contato", "Contrato", "Vencimento", "SLA", "Máquinas", "Valor mensal"], "rows": rows}]
            elif report_category == "machines":
                report_title = "Relatório geral de máquinas"
                machine_rows = [[f"{machine['client_company'] or machine['client_name']}", f"{machine_number_label(machine['client_machine_number'])}", machine["name"], machine["ip_address"] or "—", machine["operating_system"] or "—", machine["services"] or "—", machine_virtualization_summary(machine), machine["notes"] or "—"] for machine in all_report_machines]
                report_sections = [{"title": "Máquinas de todos os clientes", "headers": ["Empresa", "ID", "Nome", "IP", "Sistema", "Serviços", "Virtualização", "Observações"], "rows": machine_rows}]
                if include_activities:
                    activity_rows = []
                    activities_by_machine = get_machine_activities_bulk(all_report_machines, activity_date_from, activity_date_to)
                    machines_by_id = {int(machine["id"]): machine for machine in all_report_machines}
                    activity_records = [activity for machine_activities in activities_by_machine.values() for activity in machine_activities]
                    for activity in sort_activities_for_report(activity_records, newest_first=activities_newest_first):
                        machine = machines_by_id.get(int(activity["machine_id"]))
                        if machine is None:
                            continue
                        activity_rows.append([f"{machine['client_company'] or machine['client_name']}", f"{machine_number_label(machine['client_machine_number'])}", machine["name"], display_date(activity["activity_date"]), activity["start_time"] or "—", activity["end_time"] or "—", activity["description"]])
                    report_sections.append({"title": "Atividades das máquinas no período", "headers": ["Empresa", "ID", "Máquina", "Data", "Início", "Fim", "Descrição da Atividade"], "rows": activity_rows})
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
            report_signature = json.dumps([report_scope, report_category, include_activities, activity_date_from, activity_date_to, include_activities and activities_newest_first], ensure_ascii=False)
        else:
            if not clients:
                st.info("Cadastre ao menos um cliente para emitir um relatório individual.")
                report_signature = "individual-sem-clientes"
            else:
                client_labels = client_selector_options(clients)
                selected_client_label = st.selectbox("Cliente", list(client_labels))
                client_for_report = next(client for client in clients if int(client["id"]) == client_labels[selected_client_label])
                individual_type = st.selectbox("Conteúdo", ["contract_values", "all_machines", "specific_machines", "complete", "os_stats", "activities_only"],
                    format_func=label_func({"contract_values": "Contrato e valores", "all_machines": "Todas as máquinas", "specific_machines": "Máquinas específicas",
                                            "complete": "Completo (contrato, valores e máquinas)", "os_stats": "Estatísticas de sistemas operacionais e serviços", "activities_only": "Somente atividades"}))
                machine_content_types = ("all_machines", "specific_machines", "complete")
                include_activities = individual_type == "activities_only"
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
                machine_related_report = individual_type in machine_content_types or individual_type in ("os_stats", "activities_only")
                if machine_related_report:
                    client_machine_total = get_machine_count(client_id=client_for_report["id"])
                    client_machines = get_machines(limit=MAX_REPORT_MACHINE_ROWS + 1, client_id=client_for_report["id"])
                    if client_machine_total > MAX_REPORT_MACHINE_ROWS:
                        report_limit_exceeded = True
                        st.warning(f"Este cliente possui {client_machine_total} máquinas; relatórios individuais com dados de máquinas são limitados a {MAX_REPORT_MACHINE_ROWS} registros por PDF.")
                if individual_type == "specific_machines":
                    machine_options = {f"{machine_number_label(machine['client_machine_number'])} · {machine['name']} · {machine['operating_system'] or machine['category'] or 'Sistema não informado'}": machine["id"] for machine in client_machines}
                    selected_labels = st.multiselect("Selecione uma ou mais máquinas", list(machine_options))
                    selected_machine_ids = [machine_options[label] for label in selected_labels]
                    client_machines = [machine for machine in client_machines if machine["id"] in selected_machine_ids]
                if include_activities:
                    activity_date_from, activity_date_to, period_valid, activities_newest_first = show_activity_period("individual")
                report_title = f"Relatório de {company_label(client_for_report)} — {label_func({"contract_values": "Contrato e valores", "all_machines": "Todas as máquinas", "specific_machines": "Máquinas específicas", "complete": "Completo (contrato, valores e máquinas)", "os_stats": "Estatísticas de sistemas operacionais e serviços", "activities_only": "Somente atividades"})(individual_type)}"
                report_summary = [f"Cliente: {company_label(client_for_report)}", f"Contato: {client_for_report['name']}"]
                if individual_type in ("contract_values", "complete"):
                    st.caption("A projeção considera os dias restantes até o vencimento do contrato; sem vencimento, vai até 31/12 do ano corrente. Meses parciais são proporcionais aos dias e contratos vencidos têm projeção zero.")
                    report_sections.append({"title": "Contrato", "headers": ["Tipo", "Vencimento", "SLA"], "rows": [[client_for_report["contract_type"] or "—", display_date(client_for_report["contract_expiration"]) or "—", client_for_report["sla"] or "—"]]})
                    projected, _, cutoff_label = project_contract_value(client_for_report["monthly_fee"], client_for_report["contract_expiration"])
                    report_sections.append({"title": "Valores", "headers": ["Valor mensal", "Projeção estimada", "Projetado até", "Forma de pagamento"], "rows": [[currency(client_for_report["monthly_fee"]), currency(projected), cutoff_label, client_for_report["payment_type"] or "—"]], "description": "Estimativa proporcional aos dias, do dia de emissão até o limite indicado; contratos vencidos têm projeção zero."})
                if individual_type in machine_content_types:
                    machine_rows = [[f"{machine_number_label(machine['client_machine_number'])}", machine["name"], machine["hostname"] or "—", machine["ip_address"] or "—", machine["operating_system"] or "—", machine["category"] or "—", machine["services"] or "—", machine_virtualization_summary(machine), machine["serial_number"] or "—", machine["notes"] or "—"] for machine in client_machines]
                    report_sections.append({"title": "Máquinas selecionadas" if individual_type == "specific_machines" else "Máquinas do cliente", "headers": ["ID", "Nome", "Hostname", "IP", "Sistema", "Tipo", "Serviços", "Virtualização", "Nº de série", "Observações"], "rows": machine_rows})
                    if include_machine_accesses:
                        access_rows = build_machine_access_report_rows(client_machines)
                        report_sections.append({
                            "title": "Acessos cadastrados por máquina (senhas omitidas)",
                            "headers": ["ID", "Máquina", "Sistema / serviço", "Usuário", "Endereço / URL", "Observações"],
                            "rows": access_rows,
                            "description": "As senhas não são consultadas nem incluídas neste relatório.",
                        })
                elif individual_type == "os_stats":
                    report_summary.append(f"Máquinas analisadas: {len(client_machines)}")
                    report_sections.extend(build_client_statistics_sections(client_machines))
                if include_activities:
                    activity_rows = []
                    activities_by_machine = get_machine_activities_bulk(client_machines, activity_date_from, activity_date_to)
                    machines_by_id = {int(machine["id"]): machine for machine in client_machines}
                    activity_records = [activity for machine_activities in activities_by_machine.values() for activity in machine_activities]
                    for activity in sort_activities_for_report(activity_records, newest_first=activities_newest_first):
                        machine = machines_by_id.get(int(activity["machine_id"]))
                        if machine is None:
                            continue
                        activity_rows.append([f"{machine_number_label(machine['client_machine_number'])}", machine["name"], display_date(activity["activity_date"]), activity["start_time"] or "—", activity["end_time"] or "—", activity["description"]])
                    section_title = "Atividades do cliente no período" if individual_type == "Somente atividades" else "Atividades das máquinas no período"
                    report_sections.append({"title": section_title, "headers": ["ID", "Máquina", "Data", "Início", "Fim", "Descrição da Atividade"], "rows": activity_rows})
                report_signature = json.dumps([report_scope, client_for_report["id"], individual_type, selected_machine_ids, include_activities, include_machine_accesses, activity_date_from, activity_date_to, include_activities and activities_newest_first], ensure_ascii=False)

        if include_activities:
            period_label = "Todas as datas" if not activity_date_from and not activity_date_to else f"{display_date(activity_date_from) or '...'} a {display_date(activity_date_to) or '...'}"
            report_summary.append(f"Período das atividades incluídas: {period_label} · {activity_order_label(activities_newest_first)}")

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
                details = {"scope": "general" if report_scope == "general" else "individual", "title": effective_report_title, "client_id": client_for_report["id"] if client_for_report else None, "machine_count": sum(len(section["rows"]) for section in report_sections if "Máquinas" in section["title"]), "activity_count": sum(len(section["rows"]) for section in report_sections if "Atividades" in section["title"]), "access_count": sum(len(section["rows"]) for section in report_sections if section["title"].startswith("Acessos cadastrados por máquina")), "accesses_included": include_machine_accesses, "activity_date_from": activity_date_from, "activity_date_to": activity_date_to}
                audit_event("GENERATE_REPORT", "report", effective_report_title, details)
            except Exception as exc:
                st.error(f"Não foi possível gerar o relatório: {exc}")
        if st.session_state.get("report_pdf"):
            st.download_button("Baixar relatório PDF", data=st.session_state.report_pdf, file_name=st.session_state.report_filename, mime="application/pdf", key="download_report_pdf")

    elif page == NAV_CLIENTS_VIEW:
        if not can_access_module("clients"):
            st.error("Você não tem permissão para visualizar clientes.")
            st.stop()
        selected_client_id = st.session_state.get("selected_client_view_id")
        selected_client = next((item for item in clients if selected_client_id is not None and int(item["id"]) == int(selected_client_id)), None)
        if selected_client_id is not None and selected_client is None:
            st.session_state.pop("selected_client_view_id", None)
            st.info("Este cliente não está mais disponível para esta conta. Selecione outro registro na lista.")
            selected_client_id = None
        st.subheader("Cliente · detalhes" if selected_client is not None else "Clientes")
        if selected_client is None and can_edit_module("clients") and st.button("Cadastrar cliente", key="client_tiles_create", type="primary"):
            if acquire_ui_record_lock("client", "__new__"):
                st.session_state["active_record_edit"] = ("new_client", 0)
                st.session_state["client_return_to_tiles"] = True
                st.session_state.current_page = NAV_CLIENTS_CREATE
                st.rerun(scope="fragment")
            else:
                st.error("Não foi possível abrir o cadastro agora. Tente novamente.")
        if selected_client is not None:
            if st.button("← Voltar aos clientes", key="close_client_detail"):
                st.session_state.pop("selected_client_view_id", None)
                st.rerun(scope="fragment")
            st.title(company_label(selected_client))
            if selected_client["company"]:
                st.write(f"**Empresa:** {selected_client['company']}")
            st.write(f"**Contato:** {selected_client['name']} · {selected_client['email'] or '—'} · {selected_client['phone'] or '—'}")
            if selected_client["document_number"]:
                st.write(f"**Documento:** {selected_client['document_type']} {format_document(selected_client['document_number'], selected_client['document_type'])}")
            st.write(f"**Contrato:** {selected_client['contract_type'] or '—'} · cliente de contrato: {'Sim' if selected_client['is_contract_client'] else 'Não'} · vencimento {display_date(selected_client['contract_expiration']) or '—'}")
            st.write(f"**Atendimento:** {selected_client['service_type'] or 'NORMAL'} · **SLA:** {selected_client['sla'] or '—'}")
            due_day_label = f"dia {int(selected_client['invoice_due_day']):02d}" if selected_client["invoice_due_day"] else "não configurado"
            st.write(f"**Vencimento mensal da fatura:** {due_day_label}")
            emails = get_client_emails(selected_client["id"])
            if emails:
                st.write("**E-mails adicionais:** " + " · ".join(f"{item['description']}: {item['email']}" for item in emails))
            try:
                shown_domains = json.loads(selected_client["client_domains"] or "[]")
            except (TypeError, json.JSONDecodeError):
                shown_domains = []
            st.write("**Domínios para triagem de chamados:** " + (", ".join(shown_domains) if shown_domains else "—"))
            invoice_key = f"view_client_invoice_{selected_client['id']}"
            invoice_shown = bool(st.session_state.get(invoice_key, False))
            if st.button("Ocultar dados para emissão de notas" if invoice_shown else "Visualizar dados para emissão de notas", key=f"toggle_invoice_{selected_client['id']}"):
                st.session_state[invoice_key] = not invoice_shown
                st.rerun(scope="fragment")
            if st.session_state.get(invoice_key, False):
                st.markdown("**Dados para emissão de notas fiscais**")
                st.write(f"**Nome / razão social:** {selected_client['invoice_name'] or '—'}")
                invoice_doc = format_document(selected_client["invoice_document"] or "")
                st.write(f"**CPF/CNPJ:** {invoice_doc or '—'} · **E-mail:** {selected_client['invoice_email'] or '—'}")
                st.write(f"**Inscrição municipal:** {selected_client['invoice_municipal_registration'] or '—'} · **Código do serviço:** {selected_client['invoice_service_code'] or '—'}")
                st.write(f"**Instruções complementares:** {selected_client['invoice_notes'] or '—'}")
            notes_key = f"view_client_notes_{selected_client['id']}"
            notes_shown = bool(st.session_state.get(notes_key, False))
            if st.button("Ocultar observações" if notes_shown else "Visualizar observações", key=f"toggle_client_notes_{selected_client['id']}"):
                st.session_state[notes_key] = not notes_shown
                st.rerun(scope="fragment")
            if st.session_state.get(notes_key, False):
                st.caption(f"Observações ({len(selected_client['notes'] or '')}/{MAX_NOTES})")
                st.write(selected_client["notes"] or "Nenhuma observação cadastrada.")
        else:
            if not clients:
                st.info("Nenhum cliente cadastrado.")
            search_value = st.text_input("Filtrar por cliente", key="client_tile_filter", placeholder="Digite o nome do cliente")
            normalized_search = search_value.strip().casefold()
            visible_clients = [item for item in clients if not normalized_search or normalized_search in company_label(item).casefold()]
            for tile_start in range(0, len(visible_clients), 3):
                tile_cols = st.columns(3)
                for tile_col, client in zip(tile_cols, visible_clients[tile_start:tile_start + 3]):
                    with tile_col:
                        with st.container(border=True):
                            st.markdown(f"**{company_label(client)}**")
                            st.caption(f"Atendimento {client['service_type'] or 'NORMAL'} · SLA {client['sla'] or '—'}")
                            actions = st.columns(2 if can_edit_module("clients") else 1)
                            if actions[0].button("Visualizar", key=f"tile_view_client_{client['id']}", width="stretch"):
                                st.session_state["selected_client_view_id"] = int(client["id"])
                                st.rerun(scope="fragment")
                            if can_edit_module("clients") and actions[1].button("Editar", key=f"tile_edit_client_{client['id']}", width="stretch"):
                                if acquire_ui_record_lock("client", client["id"]):
                                    st.session_state["active_record_edit"] = ("client", client["id"])
                                    st.session_state["client_return_to_tiles"] = True
                                    st.session_state.current_page = NAV_CLIENTS_CREATE
                                    st.rerun(scope="fragment")
                                else:
                                    st.error("Este cliente está sendo editado em outra sessão. Tente novamente mais tarde.")

    elif page == NAV_CLIENTS_CREATE:
        active_edit = st.session_state.get("active_record_edit")
        if st.session_state.get("client_return_to_tiles") and active_edit is None:
            st.session_state.pop("client_return_to_tiles", None)
            st.session_state.current_page = NAV_CLIENTS_VIEW
            st.rerun(scope="fragment")
        if not can_edit_module("clients"):
            st.error("Você não tem permissão para cadastrar ou editar clientes.")
            st.stop()
        if not isinstance(active_edit, (tuple, list)) or active_edit[0] not in ("new_client", "client"):
            st.session_state.current_page = NAV_CLIENTS_VIEW
            st.rerun(scope="fragment")
        new_target = ("new_client", 0)
        st.subheader("Cliente · edição" if active_edit[0] == "client" else "Cadastrar cliente")
        if active_edit == new_target:
            st.caption("Novo cadastro de cliente")
        if active_edit == new_target:
            new_client_lock_owned = ui_record_lock_owned("client", "__new__")
            new_client_form_nonce = int(st.session_state.get("new_client_form_nonce", 0) or 0)
            if not new_client_lock_owned:
                st.error("O bloqueio global do cadastro expirou ou foi perdido. Cancele e abra o formulário novamente.")
            with st.form(f"new_client_{new_client_form_nonce}"):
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
                extra_emails = st.data_editor(pd.DataFrame([{"Descrição": "", "E-mail": ""}]), num_rows="dynamic", width="stretch", hide_index=True, key=f"new_client_emails_{new_client_form_nonce}", column_config={"Descrição": st.column_config.TextColumn("Descrição", help="Ex.: Financeiro, Técnico, Gerência"), "E-mail": st.column_config.TextColumn("E-mail")})
                client_domains_input = st.text_area("Domínios do cliente para triagem automática de chamados", height=75, placeholder="exemplo.com.br\nsubsidiaria.exemplo.com.br", help="Separe por linha, vírgula ou ponto e vírgula. Um remetente só será associado quando corresponder a um único cliente.")
                st.markdown("**Preferências de aviso ao cliente sobre chamados**")
                client_ticket_channels = st.multiselect("Canais preferidos para avisos opcionais", ["E-mail", "Telegram"], default=[], key=f"new_client_ticket_channels_{new_client_form_nonce}")
                client_ticket_telegram_id = st.text_input("ID numérico do chat Telegram do cliente", help="Pode ser um chat individual ou grupo autorizado do cliente.")

                st.markdown("**Contrato, SLA e cobrança**")
                c1, c2, c3 = st.columns(3)
                contract_type = c1.selectbox("Tipo de contrato", ["", "Mensal", "Anual", "Por demanda", "Prazo determinado", "Outro"], format_func=lambda x: x or "Selecione")
                contract_expiration = c2.text_input("Vencimento do contrato", placeholder="DD/MM/AAAA", help="Data válida será salva no banco como AAAA-MM-DD.")
                monthly_fee = c3.number_input("Valor mensal (R$)", min_value=0.0, value=0.0, step=50.0, format="%.2f")
                c4, c5, c6 = st.columns(3)
                sla = c4.text_input("SLA", placeholder="Ex.: atendimento em até 4 horas úteis")
                service_type = c5.selectbox("Tipo de atendimento", CLIENT_SERVICE_TYPE_OPTIONS, index=1, key=f"new_client_service_type_{new_client_form_nonce}", help="Classificação do atendimento: VIP, NORMAL ou AVULSO.")
                is_contract_client = c6.checkbox("Cliente de contrato", value=False, key=f"new_client_is_contract_client_{new_client_form_nonce}", help="Marque se este cliente possui contrato de atendimento.")
                due_day_options = [None, *range(1, 32)]
                payment_col, due_day_col = st.columns(2)
                payment_type = payment_col.selectbox("Tipo de pagamento", ["", *get_financial_payment_methods()], format_func=lambda x: x or "Selecione")
                invoice_due_day = due_day_col.selectbox("Dia fixo mensal de vencimento da fatura", due_day_options, index=0, format_func=lambda x: "Não configurado" if x is None else f"Dia {x:02d}", help="Os alertas para emitir fatura/nota começam sete dias antes do vencimento.")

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
                    st.session_state["new_client_form_nonce"] = new_client_form_nonce + 1
                    release_ui_record_lock("client", "__new__")
                    st.session_state.pop("active_record_edit", None)
                    st.session_state["client_return_to_tiles"] = True
                    st.rerun(scope="fragment")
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
                                client_row = conn.execute("""INSERT INTO clients(name,company,email,phone,document_type,document_number,contract_type,contract_expiration,sla,service_type,is_contract_client,monthly_fee,payment_type,invoice_name,invoice_document,invoice_email,invoice_municipal_registration,invoice_service_code,invoice_notes,invoice_due_day,client_domains,ticket_notify_channels,ticket_telegram_chat_id,notes,created_at)
                                    VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""", (name.strip(), company.strip(), email.strip(), phone.strip(), doc_type if document_normalized else "", document_normalized, contract_type, expiration_normalized, sla.strip(), service_type, int(is_contract_client), monthly_fee, payment_type, invoice_name.strip(), invoice_document_normalized, invoice_email.strip(), invoice_municipal_registration.strip(), invoice_service_code.strip(), clean_notes(invoice_notes), invoice_due_day, client_domains_json, json.dumps(client_ticket_channels, ensure_ascii=False), client_ticket_telegram_id.strip(), clean_notes(notes), now())).fetchone()
                                new_client_id = client_row["id"]
                                save_client_emails(conn, new_client_id, extra_emails.to_dict("records"))
                            create_permission_alert("clients", f"client-created:{new_client_id}", "Novo cliente cadastrado", "Um novo cadastro de cliente está disponível para conferência.", "Visualizar clientes")
                            audit_event("CREATE", "client", new_client_id, {"company": company.strip(), "contact": name.strip(), "service_type": service_type, "is_contract_client": bool(is_contract_client)})
                            st.session_state.pop("active_record_edit", None)
                            st.session_state["client_return_to_tiles"] = True
                            st.success("Cliente cadastrado.")
                            st.session_state["new_client_form_nonce"] = new_client_form_nonce + 1
                            release_ui_record_lock("client", "__new__")
                            st.rerun(scope="fragment")
                elif submitted:
                    st.error("O bloqueio global do cadastro expirou. Nenhuma alteração foi salva; cancele e abra o formulário novamente.")
        active_edit = st.session_state.get("active_record_edit")
        edit_client_id = int(active_edit[1]) if isinstance(active_edit, (tuple, list)) and active_edit[0] == "client" else None
        edit_clients = [item for item in clients if int(item["id"]) == edit_client_id]
        for client in edit_clients:
            with st.container(border=True):
                client_edit_target = ("client", client["id"])
                if active_edit != client_edit_target:
                    if st.button("Editar cliente", key=f"open_edit_client_{client['id']}", disabled=active_edit is not None):
                        if acquire_ui_record_lock("client", client["id"]):
                            st.session_state["active_record_edit"] = client_edit_target
                            st.rerun(scope="fragment")
                    if active_edit is not None:
                        st.caption("Finalize ou cancele a edição atual antes de editar outro registro.")
                    continue
                if st.button("Cancelar edição do cliente", key=f"cancel_edit_client_{client['id']}"):
                    release_ui_record_lock("client", client["id"])
                    st.session_state.pop("active_record_edit", None)
                    st.session_state["client_return_to_tiles"] = True
                    st.rerun(scope="fragment")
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
                    c4, c5, c6 = st.columns(3)
                    sl = c4.text_input("SLA", client["sla"] or "")
                    current_service_type = client["service_type"] or "NORMAL"
                    service_type_index = CLIENT_SERVICE_TYPE_OPTIONS.index(current_service_type) if current_service_type in CLIENT_SERVICE_TYPE_OPTIONS else 1
                    service_type = c5.selectbox("Tipo de atendimento", CLIENT_SERVICE_TYPE_OPTIONS, index=service_type_index, key=f"client_service_type_{client['id']}", help="Classificação do atendimento: VIP, NORMAL ou AVULSO.")
                    is_contract_client = c6.checkbox("Cliente de contrato", value=bool(client["is_contract_client"]), key=f"client_is_contract_client_{client['id']}", help="Marque se este cliente possui contrato de atendimento.")
                    payment_options = ["", *get_financial_payment_methods()]
                    if client["payment_type"] and client["payment_type"] not in payment_options:
                        payment_options.append(client["payment_type"])
                    due_day_options = [None, *range(1, 32)]
                    current_due_day = client["invoice_due_day"]
                    due_day_index = due_day_options.index(int(current_due_day)) if current_due_day and int(current_due_day) in due_day_options else 0
                    payment_col, due_day_col = st.columns(2)
                    pt = payment_col.selectbox("Tipo de pagamento", payment_options, index=payment_options.index(client["payment_type"] or "") if (client["payment_type"] or "") in payment_options else 0)
                    dday = due_day_col.selectbox("Dia fixo mensal de vencimento da fatura", due_day_options, index=due_day_index, format_func=lambda x: "Não configurado" if x is None else f"Dia {x:02d}", help="Os alertas para emitir fatura/nota começam sete dias antes do vencimento.")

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
                    confirm_client_delete = d.checkbox("Confirmo a exclusão permanente deste cliente e dos registros vinculados", key=f"confirm_delete_client_{client['id']}") if can_delete("clients") else False
                    # A confirmation checkbox inside a Streamlit form does not
                    # rerun the form to update disabled state. Keep submission
                    # reachable under the lock and validate the checkbox below.
                    delete = d.form_submit_button("Excluir cliente", help="Exige marcar a confirmação ao lado. A exclusão também remove máquinas e acessos vinculados.") if can_delete("clients") else False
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
                                    if not is_client_allowed(conn, current_user(), client["id"]):
                                        st.error("Este cliente não está autorizado para esta conta.")
                                        st.stop()
                                    conn.execute("""UPDATE clients SET name=%s,company=%s,email=%s,phone=%s,document_type=%s,document_number=%s,contract_type=%s,contract_expiration=%s,sla=%s,service_type=%s,is_contract_client=%s,monthly_fee=%s,payment_type=%s,invoice_name=%s,invoice_document=%s,invoice_email=%s,invoice_municipal_registration=%s,invoice_service_code=%s,invoice_notes=%s,invoice_due_day=%s,client_domains=%s,ticket_notify_channels=%s,ticket_telegram_chat_id=%s,notes=%s WHERE id=%s""", (n.strip(), co.strip(), em.strip(), ph.strip(), dt if document_normalized else "", document_normalized, ct, expiration_normalized, sl.strip(), service_type, int(is_contract_client), mf, pt, iname.strip(), invoice_document_normalized, iemail.strip(), imr.strip(), isc.strip(), clean_notes(ino), dday, client_domains_json, json.dumps(ticket_channels_edit, ensure_ascii=False), ticket_telegram_id_edit.strip(), clean_notes(no), client["id"]))
                                    save_client_emails(conn, client["id"], emails_edit.to_dict("records"))
                                audit_event("UPDATE", "client", client["id"], {"company": co.strip(), "contact": n.strip(), "service_type": service_type, "is_contract_client": bool(is_contract_client)})
                                st.session_state.pop("active_record_edit", None)
                                st.session_state["client_return_to_tiles"] = True
                                st.success("Cliente atualizado.")
                                release_ui_record_lock("client", client["id"])
                                st.rerun(scope="fragment")
                    elif save:
                        st.error("O bloqueio global expirou. Nenhuma alteração foi salva; cancele e reabra o registro.")
                    if delete and not confirm_client_delete:
                        st.error("Marque a confirmação de exclusão permanente antes de continuar.")
                    elif delete and ui_record_lock_owned("client", client["id"], renew=False):
                        try:
                            with db() as conn:
                                conn.execute("BEGIN")
                                if not is_client_allowed(conn, current_user(), client["id"]):
                                    raise PermissionError("Este cliente não está autorizado para esta conta.")
                                deleted = conn.execute("DELETE FROM clients WHERE id=%s", (client["id"],))
                                if deleted.rowcount != 1:
                                    raise ValueError("O cliente não existe mais; atualize a lista antes de tentar novamente.")
                            audit_event("DELETE", "client", client["id"], {"company": client["company"], "contact": client["name"]})
                            st.session_state.pop("active_record_edit", None)
                            st.session_state["client_return_to_tiles"] = True
                            st.success("Cliente e registros vinculados excluídos.")
                            release_ui_record_lock("client", client["id"])
                            st.rerun(scope="fragment")
                        except (ValueError, PermissionError) as exc:
                            st.error(str(exc))
                        except IntegrityError:
                            st.error("O banco recusou a exclusão por causa de vínculos ainda ativos. Nenhum cliente foi removido.")
                        except OperationalError as exc:
                            message = "O banco está ocupado por outra gravação. Aguarde alguns segundos e tente novamente." if "locked" in str(exc).lower() or "busy" in str(exc).lower() or "deadlock" in str(exc).lower() else "Não foi possível excluir o cliente. Consulte o log do servidor."
                            st.error(message)
                    elif delete:
                        st.error("O bloqueio global expirou. Nenhuma exclusão foi feita; cancele e reabra o registro.")
                if client["notes"]:
                    st.caption(f"Observações ({len(client['notes'])}/{MAX_NOTES})")

    elif page == NAV_MACHINES_VIEW:
        if not can_access_module("machines"):
            st.error("Você não tem permissão para visualizar máquinas.")
            st.stop()
        selected_machine_id = st.session_state.get("selected_machine_view_id")
        st.subheader("Máquinas" if selected_machine_id is None else "Máquina · detalhes")
        fresh_machine_token = st.session_state.pop("machine_fresh_agent_token", None)
        if fresh_machine_token:
            st.success(f"Token inicial do agente gerado para **{fresh_machine_token['machine_name']}** (válido até `{fresh_machine_token['enrollment_expires_at']}`). Copie agora — também pode ser gerenciado em Monitoração → Agentes, Chaves e SNMP.")
            st.code(fresh_machine_token["enrollment_token"], language="text")
        if selected_machine_id is None and can_edit_module("machines") and st.button("Cadastrar máquina", key="machine_tiles_create", type="primary"):
            if acquire_ui_record_lock("machine", "__new__"):
                st.session_state["active_record_edit"] = ("new_machine", 0)
                st.session_state["machine_return_to_tiles"] = True
                st.session_state.current_page = NAV_MACHINES_CREATE
                st.rerun(scope="fragment")
            else:
                st.error("Não foi possível abrir o cadastro agora. Tente novamente.")
        if selected_machine_id is None:
            companies = get_companies()
            company_col, size_col, page_col = st.columns([2.2, 1, 1])
            selected_company = company_col.selectbox("Filtrar por empresa", [FILTER_ALL, *companies], key="machine_view_company_filter", format_func=label_func({}, empty_label=COMPANY_ALL_LABEL)) if companies else FILTER_ALL
            total_view_machines = get_machine_count(selected_company)
            view_page_size = size_col.selectbox("Máquinas por página", [25, 50, 100], index=1, key="machine_view_page_size")
            page_count = max(1, (int(total_view_machines) + int(view_page_size) - 1) // int(view_page_size))
            page_key = f"machine_view_page_{total_view_machines}_{view_page_size}"
            view_page_number = page_col.number_input("Página", min_value=1, max_value=page_count, value=min(int(st.session_state.get(page_key, 1)), page_count), step=1, key=page_key)
            first_item = (int(view_page_number) - 1) * int(view_page_size) + 1 if total_view_machines else 0
            last_item = min(int(total_view_machines), int(view_page_number) * int(view_page_size))
            st.caption(f"Exibindo {first_item}–{last_item} de {total_view_machines} máquinas.")
            view_machines = get_machines(selected_company, limit=view_page_size, offset=(view_page_number - 1) * view_page_size)
        else:
            view_machines = get_machines(machine_id=int(selected_machine_id))
        if selected_machine_id is not None:
            selected_machine = next((m for m in view_machines if int(m["id"]) == int(selected_machine_id)), None)
            if selected_machine is None:
                st.session_state.pop("selected_machine_view_id", None)
                st.info("A máquina não está nesta página ou não está mais disponível; selecione-a novamente na lista.")
            else:
                if st.button("← Voltar às máquinas", key="close_machine_detail"):
                    st.session_state.pop("selected_machine_view_id", None)
                    st.rerun(scope="fragment")
                st.title(selected_machine["name"])
                st.caption(f"{selected_machine['client_company'] or selected_machine['client_name']} · {machine_number_label(selected_machine['client_machine_number'])}")
                st.write(f"**Hostname:** {selected_machine['hostname'] or '—'} · **Tipo:** {selected_machine['category'] or '—'}")
                st.write(f"**Sistema:** {selected_machine['operating_system'] or '—'} · **IP:** {selected_machine['ip_address'] or '—'} · **Série:** {selected_machine['serial_number'] or '—'}")
                if selected_machine["virtualization_role"] == "Virtualizador":
                    st.write(f"**Virtualização:** Virtualizador · {selected_machine['virtualization_platform'] or 'Plataforma não informada'}")
                    hosted_vms = selected_machine.get("hosted_vms", [])
                    st.write("**VMs hospedadas:** " + (", ".join(f"{vm['name']} ({machine_number_label(vm['client_machine_number'])})" for vm in hosted_vms) if hosted_vms else "Nenhuma VM vinculada"))
                elif selected_machine["virtualization_role"] == "VM":
                    host_label = f"{selected_machine['virtualization_host_name']} (ID{selected_machine['virtualization_host_number']:04d})" if selected_machine["virtualization_host_name"] else "Não selecionado"
                    st.write(f"**Virtualização:** VM · **Virtualizador:** {host_label}")
                st.write(f"**Serviços:** {selected_machine['services'] or '—'}")
                st.caption(f"Observações ({len(selected_machine['notes'] or '')}/{MAX_NOTES})")
                st.write(selected_machine["notes"] or "Nenhuma observação cadastrada.")
                selected_activities = get_machine_activities_bulk([selected_machine]).get(selected_machine["id"], [])
                st.markdown(f"**Atividades registradas ({len(selected_activities)})**")
                if selected_activities:
                    st.dataframe([{"Data": display_date(row["activity_date"]), "Início": row["start_time"] or "—", "Fim": row["end_time"] or "—", "Descrição": row["description"]} for row in selected_activities], width="stretch", hide_index=True)
                else:
                    st.caption("Nenhuma atividade cadastrada.")
        else:
            pass
        if selected_machine_id is None and not view_machines:
            st.info("Nenhuma máquina cadastrada para esta empresa.")
        if selected_machine_id is None:
          for tile_start in range(0, len(view_machines), 3):
            tile_cols = st.columns(3)
            for tile_col, machine in zip(tile_cols, view_machines[tile_start:tile_start + 3]):
                with tile_col:
                    with st.container(border=True):
                        company = machine["client_company"] or machine["client_name"]
                        st.markdown(f"**{machine['name']}**")
                        st.caption(f"{company} · {machine_number_label(machine['client_machine_number'])}")
                        st.write(f"{machine['operating_system'] or machine['category'] or 'Sistema não informado'}")
                        action_cols = st.columns(2 if can_edit_module("machines") else 1)
                        if action_cols[0].button("Visualizar", key=f"tile_view_machine_{machine['id']}", width="stretch"):
                            st.session_state["selected_machine_view_id"] = int(machine["id"])
                            st.rerun(scope="fragment")
                        if can_edit_module("machines") and action_cols[1].button("Editar", key=f"tile_edit_machine_{machine['id']}", width="stretch"):
                            if acquire_ui_record_lock("machine", machine["id"]):
                                st.session_state["active_record_edit"] = ("machine", machine["id"])
                                st.session_state["machine_return_to_tiles"] = True
                                st.session_state.current_page = NAV_MACHINES_CREATE
                                st.rerun(scope="fragment")
                            else:
                                st.error("Este registro está sendo editado em outra sessão. Tente novamente mais tarde.")


    elif page == NAV_MACHINES_CREATE:
        if st.session_state.get("machine_return_to_tiles") and st.session_state.get("active_record_edit") is None:
            st.session_state.pop("machine_return_to_tiles", None)
            st.session_state.current_page = NAV_MACHINES_VIEW
            st.rerun(scope="fragment")
        if not can_edit_module("machines"):
            st.error("Você não tem permissão para cadastrar ou editar máquinas.")
            st.stop()
        active_edit = st.session_state.get("active_record_edit")
        st.subheader("Máquina · edição" if active_edit and isinstance(active_edit, (tuple, list)) and active_edit[0] == "machine" else "Cadastrar máquina")
        new_target = ("new_machine", 0)
        if active_edit == new_target:
            st.caption("Novo cadastro de máquina")
        elif st.button("Cadastrar", key="open_new_machine", type="primary", disabled=active_edit is not None or not clients):
            if acquire_ui_record_lock("machine", "__new__"):
                st.session_state["active_record_edit"] = new_target
                st.rerun(scope="fragment")
        elif active_edit is not None:
            st.caption("Finalize ou cancele a edição atual antes de iniciar outro cadastro.")
        if not clients:
            st.info("Cadastre um cliente antes de adicionar máquinas.")
        elif active_edit == new_target:
                new_machine_lock_owned = ui_record_lock_owned("machine", "__new__")
                new_machine_form_nonce = int(st.session_state.get("new_machine_form_nonce", 0) or 0)
                if not new_machine_lock_owned:
                    st.error("O bloqueio global do cadastro expirou ou foi perdido. Cancele e abra o formulário novamente.")
                owner_label = st.selectbox("Empresa / cliente *", list(client_map), key=f"new_machine_owner_{new_machine_form_nonce}")
                new_client_id = client_map[owner_label]
                category_options = ["Servidor", "Desktop", "Notebook", "Firewall", "Roteador", "NAS/Storage", "Máquina virtual", "Outro"]
                category = st.selectbox("Tipo", category_options, key=f"new_machine_category_{new_machine_form_nonce}")
                virtualization_role_choice = st.selectbox("Classificação de virtualização", list(MACHINE_VIRT_OPTIONS), format_func=ui_label_func(MACHINE_VIRT_LABELS, "Nenhuma"), disabled=category != "Servidor", help="Disponível quando o tipo da máquina é Servidor.", key=f"new_machine_virtualization_role_{new_machine_form_nonce}")
                virtualization_role = VIRTUALIZATION_ROLE_STORED[virtualization_role_choice] if category == "Servidor" else ""
                virtualization_platform = ""
                virtualization_host_id = None
                selected_vm_ids = []
                if virtualization_role == "Virtualizador":
                    virtualization_platform = st.selectbox("Software de virtualização *", ["Hyper-V", "ProxMoX", "VMWare", "Xen", "VirtuaBox", "KVM", "Nutanix"], key=f"new_machine_virtualization_platform_{new_machine_form_nonce}")
                    vm_candidates = get_virtualization_candidates(new_client_id, "VM")
                    vm_labels = {f"{machine_number_label(vm['client_machine_number'])} · {vm['name']}": vm["id"] for vm in vm_candidates}
                    selected_vm_labels = st.multiselect("VMs deste cliente hospedadas neste virtualizador", list(vm_labels), help="Selecione máquinas do mesmo cliente já classificadas como VM.", key=f"new_machine_hosted_vms_{new_machine_form_nonce}_{new_client_id}")
                    selected_vm_ids = [vm_labels[label] for label in selected_vm_labels]
                elif virtualization_role == "VM":
                    host_candidates = get_virtualization_candidates(new_client_id, "Virtualizador")
                    host_labels = {f"{machine_number_label(host['client_machine_number'])} · {host['name']}": host["id"] for host in host_candidates}
                    selected_host_label = st.selectbox("Servidor de virtualização *", ["Selecione um virtualizador", *host_labels], key=f"new_machine_vm_host_{new_machine_form_nonce}_{new_client_id}")
                    virtualization_host_id = host_labels.get(selected_host_label)
                    if not host_candidates:
                        st.info("Cadastre primeiro um servidor do mesmo cliente como Virtualizador para poder associar esta VM.")
                new_mon_mode = st.selectbox(
                    "Monitoramento da máquina",
                    list(MONITORING_MODES),
                    format_func=lambda m: MONITORING_MODE_LABELS[m],
                    key=f"new_machine_mon_mode_{new_machine_form_nonce}_{new_client_id}",
                )
                if new_mon_mode == "snmp":
                    st.caption("Esta máquina será um alvo SNMP e não precisa de token nem agente instalado; somente o agente coletor selecionado precisa estar pareado.")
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
                        key=f"new_machine_mon_int_{new_machine_form_nonce}_{new_client_id}",
                    )
                    new_mon_is_collector = mc2.checkbox(
                        "Este agente também atua como coletor SNMP (pode coletar várias máquinas)",
                        value=False,
                        key=f"new_machine_mon_coll_{new_machine_form_nonce}_{new_client_id}",
                    )
                elif new_mon_mode == "snmp":
                    with db() as conn:
                        collectors_new = list_snmp_collector_agents(conn, client_id=new_client_id)
                        mib_list_new = list_mib_profiles(conn)
                    if not collectors_new:
                        st.warning("Nenhum agente coletor SNMP ativo encontrado para este cliente. Habilite primeiro uma máquina como Agente + Coletor SNMP.")
                    else:
                        coll_map_new = {
                            f"{machine_number_label(c['client_machine_number'])} · {c['machine_name']} ({c['snmp_machines_count']} máq. SNMP)": int(c["machine_id"])
                            for c in collectors_new
                        }
                        sc1, sc2 = st.columns([2.2, 1.2])
                        new_mon_collector_id = coll_map_new[sc1.selectbox("Agente coletor SNMP responsável *", list(coll_map_new), key=f"new_machine_snmp_coll_{new_machine_form_nonce}_{new_client_id}")]
                        new_mon_snmp_ver = sc2.selectbox("Versão SNMP", list(SNMP_VERSIONS), index=1, key=f"new_machine_snmp_ver_{new_machine_form_nonce}_{new_client_id}")
                        if mib_list_new:
                            mib_map_new = {f"{p['name']} ({p['vendor'] or 'Genérico'})": int(p["id"]) for p in mib_list_new}
                            sel_mibs_new = st.multiselect("Perfis de MIB específicos (opcionais)", list(mib_map_new), key=f"new_machine_snmp_mibs_{new_machine_form_nonce}_{new_client_id}")
                            new_mon_mib_ids = [mib_map_new[l] for l in sel_mibs_new]
                with st.form(f"new_machine_{new_machine_form_nonce}"):
                    c1, c2 = st.columns(2)
                    name = c1.text_input("Nome/apelido da máquina *")
                    hostname = c2.text_input("Hostname")
                    operating_system = st.text_input("Sistema operacional / versão")
                    c5, c6 = st.columns(2)
                    ip = c5.text_input("Endereço IP", placeholder="IPv4 ou IPv6", help="Aceita IPv4 e IPv6. Nomes de host e redes CIDR não são aceitos neste campo.")
                    serial = c6.text_input("Número de série")
                    services = st.text_input("Serviços instalados (separados por vírgula)", help="Ex.: banco de dados, VPN, ERP, backup")
                    host_tags_raw = st.text_input("Tags de classificação (separadas por vírgula)", placeholder="os:linux, tipo:server", help="As tags podem ser usadas em regras Host e também se aplicam a hosts cadastrados futuramente com as mesmas tags.")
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
                        st.session_state["new_machine_form_nonce"] = new_machine_form_nonce + 1
                        release_ui_record_lock("machine", "__new__")
                        st.session_state.pop("active_record_edit", None)
                        st.rerun(scope="fragment")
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
                                        conn.execute("BEGIN")
                                        client_id = new_client_id
                                        if virtualization_role == "VM" and not conn.execute("SELECT 1 FROM machines WHERE id=%s AND client_id=%s AND virtualization_role='Virtualizador'", (virtualization_host_id, client_id)).fetchone():
                                            raise ValueError("O virtualizador selecionado não pertence mais a este cliente ou não está marcado como Virtualizador.")
                                        machine_number = next_machine_number(conn, client_id)
                                        machine_row = conn.execute("INSERT INTO machines(client_id,client_machine_number,name,hostname,category,operating_system,ip_address,serial_number,services,notes,virtualization_role,virtualization_platform,virtualization_host_id,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id", (client_id, machine_number, name.strip(), hostname.strip(), category, operating_system.strip(), ip_normalized, serial.strip(), services.strip(), clean_notes(notes), virtualization_role, virtualization_platform, virtualization_host_id, now())).fetchone()
                                        machine_id = machine_row["id"]
                                        replace_monitoring_host_tags(conn, machine_id, normalize_monitoring_host_tags(host_tags_raw))
                                        if virtualization_role == "Virtualizador":
                                            for vm_id in selected_vm_ids:
                                                updated = conn.execute("UPDATE machines SET virtualization_host_id=%s WHERE id=%s AND client_id=%s AND virtualization_role='VM'", (machine_id, vm_id, client_id))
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
                                    st.session_state["new_machine_form_nonce"] = new_machine_form_nonce + 1
                                    release_ui_record_lock("machine", "__new__")
                                    st.rerun(scope="fragment")
                                except ValueError as exc:
                                    st.error(str(exc))
                                except IntegrityError:
                                    st.error("Outro cadastro usou o mesmo identificador de máquina simultaneamente. Atualize a tela e tente novamente.")
                                except OperationalError as exc:
                                    message = "O banco está ocupado por outra gravação. Aguarde alguns segundos e tente novamente." if "locked" in str(exc).lower() or "busy" in str(exc).lower() else "Não foi possível concluir a gravação no PostgreSQL. Verifique o estado do banco e tente novamente."
                                    st.error(message)
                    elif submitted:
                        st.error("O bloqueio global do cadastro expirou. Nenhuma máquina foi salva; cancele e abra o formulário novamente.")
        if active_edit == new_target:
            return
        st.divider()
        st.subheader("Máquinas cadastradas")
        active_edit = st.session_state.get("active_record_edit")
        if active_edit and isinstance(active_edit, (tuple, list)) and active_edit[0] == "machine":
            machines = get_machines(machine_id=int(active_edit[1]))
            st.caption("Edição da máquina selecionada")
        else:
            companies = get_companies()
            selected_company = st.selectbox("Filtrar por empresa", [FILTER_ALL, *companies], key="machine_company_filter", format_func=label_func({}, empty_label=COMPANY_ALL_LABEL)) if companies else FILTER_ALL
            total_machines = get_machine_count(selected_company)
            edit_page_size, edit_page_number = machine_pagination_controls(total_machines, "machine_edit_list")
            machines = get_machines(selected_company, limit=edit_page_size, offset=(edit_page_number - 1) * edit_page_size)
        if not machines:
            st.info("Nenhuma máquina cadastrada para esta empresa.")
        for machine in machines:
            mon_mode_row = str(machine["monitoring_mode"] or "none")
            mon_tag = " · [Agente]" if mon_mode_row == "agent" else " · [SNMP]" if mon_mode_row == "snmp" else ""
            machine_edit_target = ("machine", machine["id"])
            with st.expander(f"{machine['client_company'] or machine['client_name']} · {machine['name']} — {machine['operating_system'] or machine['category']} · {machine_number_label(machine['client_machine_number'])}{mon_tag}", expanded=active_edit == machine_edit_target):
                machine_edit_target = ("machine", machine["id"])
                if active_edit != machine_edit_target:
                    if st.button("Editar máquina e atividades", key=f"open_edit_machine_{machine['id']}", disabled=active_edit is not None):
                        if acquire_ui_record_lock("machine", machine["id"]):
                            st.session_state["active_record_edit"] = machine_edit_target
                            st.rerun(scope="fragment")
                    if active_edit is not None:
                        st.caption("Finalize ou cancele a edição atual antes de editar outro registro.")
                    continue
                if st.button("Cancelar edição da máquina", key=f"cancel_edit_machine_{machine['id']}"):
                    release_ui_record_lock("machine", machine["id"])
                    st.session_state.pop("active_record_edit", None)
                    st.session_state.pop("active_machine_activity_edit_id", None)
                    st.rerun(scope="fragment")
                machine_lock_owned = ui_record_lock_owned("machine", machine["id"])
                if not machine_lock_owned:
                    st.error("Seu bloqueio global da máquina expirou ou pertence a outra sessão. Nenhuma gravação será aceita; cancele e reabra o registro.")
                client_labels = list(client_map)
                current_client_label = next((label for label, cid in client_map.items() if cid == machine["client_id"]), client_labels[0] if client_labels else "")
                owner = st.selectbox("Cliente", client_labels, index=client_labels.index(current_client_label) if current_client_label in client_labels else 0, key=f"edit_machine_owner_{machine['id']}")
                owner_id = client_map[owner]
                category_options = ["Servidor", "Desktop", "Notebook", "Firewall", "Roteador", "NAS/Storage", "Máquina virtual", "Outro"]
                cat = st.selectbox("Tipo", category_options, index=category_options.index(machine["category"]) if machine["category"] in category_options else 7, key=f"edit_machine_category_{machine['id']}")
                stored_to_code = {v: k for k, v in VIRTUALIZATION_ROLE_STORED.items()}
                initial_role = stored_to_code.get(str(machine["virtualization_role"] or ""), MACHINE_VIRT_OPTIONS[0])
                virtualization_role_choice = st.selectbox("Classificação de virtualização", list(MACHINE_VIRT_OPTIONS), index=MACHINE_VIRT_OPTIONS.index(initial_role), format_func=ui_label_func(MACHINE_VIRT_LABELS, "Nenhuma"), disabled=cat != "Servidor", help="Disponível quando o tipo da máquina é Servidor.", key=f"edit_machine_virtualization_role_{machine['id']}")
                virtualization_role = VIRTUALIZATION_ROLE_STORED[virtualization_role_choice] if cat == "Servidor" else ""
                virtualization_platform = ""
                virtualization_host_id = None
                selected_vm_ids = []
                if virtualization_role == "Virtualizador":
                    platform_options = ["Hyper-V", "ProxMoX", "VMWare", "Xen", "VirtuaBox", "KVM", "Nutanix"]
                    initial_platform = machine["virtualization_platform"] if machine["virtualization_platform"] in platform_options else platform_options[0]
                    virtualization_platform = st.selectbox("Software de virtualização *", platform_options, index=platform_options.index(initial_platform), key=f"edit_machine_virtualization_platform_{machine['id']}")
                    vm_candidates = get_virtualization_candidates(owner_id, "VM", exclude_id=machine["id"])
                    vm_labels = {f"{machine_number_label(vm['client_machine_number'])} · {vm['name']}": vm["id"] for vm in vm_candidates}
                    current_vm_ids = [vm["id"] for vm in vm_candidates if vm["virtualization_host_id"] == machine["id"]]
                    default_vm_labels = [label for label, vm_id in vm_labels.items() if vm_id in current_vm_ids]
                    selection_version = "-".join(str(vm_id) for vm_id in current_vm_ids) or "none"
                    selected_vm_labels = st.multiselect("VMs deste cliente hospedadas neste virtualizador", list(vm_labels), default=default_vm_labels, help="Selecione máquinas do mesmo cliente já classificadas como VM.", key=f"edit_machine_hosted_vms_{machine['id']}_{owner_id}_{selection_version}")
                    selected_vm_ids = [vm_labels[label] for label in selected_vm_labels]
                elif virtualization_role == "VM":
                    host_candidates = get_virtualization_candidates(owner_id, "Virtualizador", exclude_id=machine["id"])
                    host_labels = {f"{machine_number_label(host['client_machine_number'])} · {host['name']}": host["id"] for host in host_candidates}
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
                        "SELECT monitoring_mode, snmp_collector_machine_id, snmp_config_encrypted FROM machines WHERE id=%s",
                        (machine["id"],),
                    ).fetchone()
                    ar_row = conn.execute(
                        "SELECT interval_seconds, snmp_enabled FROM agent_registrations WHERE machine_id=%s",
                        (machine["id"],),
                    ).fetchone()
                    collectors_ed = list_snmp_collector_agents(conn, client_id=owner_id, exclude_machine_id=machine["id"])
                    mib_list_ed = list_mib_profiles(conn)
                    linked_snmp_cnt = conn.execute(
                        "SELECT COUNT(*) FROM machines WHERE monitoring_mode='snmp' AND snmp_collector_machine_id=%s",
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
                    st.caption("Esta máquina é coletada via SNMP pelo agente coletor selecionado; ela não precisa de token próprio.")
                    if not collectors_ed:
                        st.warning("Nenhum agente coletor SNMP disponível para este cliente. Habilite uma máquina do cliente como Agente + Coletor SNMP.")
                        ed_mon_collector_id = None
                    else:
                        coll_map_ed = {
                            f"{machine_number_label(c['client_machine_number'])} · {c['machine_name']} ({c['snmp_machines_count']} máq. SNMP)": int(c["machine_id"])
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
                    with db() as tag_conn:
                        current_host_tags = [str(r["tag"]) for r in tag_conn.execute("SELECT tag FROM monitoring_host_tags WHERE machine_id=%s ORDER BY tag", (machine["id"],)).fetchall()]
                    host_tags_raw = st.text_input("Tags de classificação (separadas por vírgula)", value=", ".join(current_host_tags), placeholder="os:linux, tipo:server", help="Essas tags podem direcionar regras Host atuais e futuras.")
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
                    confirm_machine_delete = d.checkbox("Confirmo a exclusão permanente desta máquina e dos acessos vinculados", key=f"confirm_delete_machine_{machine['id']}") if can_delete("machines") else False
                    # Form widgets do not rerun independently, so disabling the
                    # submit button from a checkbox in the same form makes it
                    # impossible to enable. Always allow submission when the lock
                    # is held, then enforce the checkbox value after submission.
                    delete = d.form_submit_button("Excluir máquina", help="Exige marcar a confirmação ao lado. A exclusão também remove os acessos associados.") if can_delete("machines") else False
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
                                        conn.execute("BEGIN")
                                        if not is_client_allowed(conn, current_user(), machine["client_id"]) or not is_client_allowed(conn, current_user(), owner_id):
                                            raise ValueError("O cliente atual ou o cliente de destino não está autorizado para esta conta.")
                                        if virtualization_role == "VM" and not conn.execute("SELECT 1 FROM machines WHERE id=%s AND client_id=%s AND virtualization_role='Virtualizador'", (virtualization_host_id, owner_id)).fetchone():
                                            raise ValueError("O virtualizador selecionado não pertence mais a este cliente ou não está marcado como Virtualizador.")
                                        machine_number = machine["client_machine_number"] if owner_id == machine["client_id"] else next_machine_number(conn, owner_id)
                                        conn.execute("UPDATE machines SET client_id=%s,client_machine_number=%s,name=%s,hostname=%s,category=%s,operating_system=%s,ip_address=%s,serial_number=%s,services=%s,notes=%s,virtualization_role=%s,virtualization_platform=%s,virtualization_host_id=%s WHERE id=%s", (owner_id, machine_number, n.strip(), hn.strip(), cat, osys.strip(), ip_normalized, sn.strip(), svc.strip(), clean_notes(no), virtualization_role, virtualization_platform, virtualization_host_id, machine["id"]))
                                        replace_monitoring_host_tags(conn, machine["id"], normalize_monitoring_host_tags(host_tags_raw))
                                        current_children = conn.execute("SELECT id FROM machines WHERE virtualization_host_id=%s", (machine["id"],)).fetchall()
                                        selected_child_ids = set(selected_vm_ids) if virtualization_role == "Virtualizador" else set()
                                        for child in current_children:
                                            if child["id"] not in selected_child_ids:
                                                conn.execute("UPDATE machines SET virtualization_host_id=NULL WHERE id=%s", (child["id"],))
                                        if virtualization_role == "Virtualizador":
                                            for vm_id in selected_vm_ids:
                                                updated = conn.execute("UPDATE machines SET virtualization_host_id=%s WHERE id=%s AND client_id=%s AND virtualization_role='VM'", (machine["id"], vm_id, owner_id))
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
                                    st.rerun(scope="fragment")
                                except ValueError as exc:
                                    st.error(str(exc))
                                except IntegrityError:
                                    st.error("O cliente de destino já possui uma máquina com esse identificador. Atualize e tente novamente.")
                                except OperationalError as exc:
                                    message = "O banco está ocupado por outra gravação. Aguarde alguns segundos e tente novamente." if "locked" in str(exc).lower() or "busy" in str(exc).lower() else "Não foi possível concluir a gravação no PostgreSQL. Verifique o estado do banco e tente novamente."
                                    st.error(message)
                    elif save:
                        st.error("O bloqueio global da máquina expirou. Nenhuma alteração foi salva; cancele e reabra o registro.")
                    if delete and not confirm_machine_delete:
                        st.error("Marque a confirmação de exclusão permanente antes de continuar.")
                    elif delete and ui_record_lock_owned("machine", machine["id"], renew=False):
                        try:
                            with db() as conn:
                                conn.execute("BEGIN")
                                if not is_client_allowed(conn, current_user(), machine["client_id"]):
                                    raise PermissionError("Esta máquina não está autorizada para esta conta.")
                                deleted = conn.execute("DELETE FROM machines WHERE id=%s", (machine["id"],))
                                if deleted.rowcount != 1:
                                    raise ValueError("A máquina não existe mais; atualize a lista antes de tentar novamente.")
                            audit_event("DELETE", "machine", f"{machine['client_id']}:{machine_number_label(machine['client_machine_number'])}", {"machine_name": machine["name"]})
                            st.session_state.pop("active_record_edit", None)
                            st.session_state.pop("active_machine_activity_edit_id", None)
                            st.success("Máquina e acessos vinculados excluídos.")
                            release_ui_record_lock("machine", machine["id"])
                            st.rerun(scope="fragment")
                        except ValueError as exc:
                            st.error(str(exc))
                        except IntegrityError:
                            st.error("O banco bloqueou a exclusão porque ainda há registros vinculados à máquina. Preserve ou desvincule esses registros antes de tentar novamente.")
                        except Error as exc:
                            if "locked" in str(exc).lower() or "busy" in str(exc).lower() or "deadlock" in str(exc).lower():
                                st.error("O banco está ocupado por outra gravação. Aguarde alguns segundos e tente novamente.")
                            else:
                                st.error("Não foi possível excluir a máquina devido a uma falha no banco. Nenhum registro foi removido; verifique os vínculos e tente novamente.")
                    elif delete:
                        st.error("O bloqueio global da máquina expirou. Nenhuma exclusão foi realizada; cancele e reabra o registro.")
                st.markdown("**Atividades da máquina**")
                with st.form(f"new_machine_activity_{machine['id']}", clear_on_submit=True):
                    activity_date = st.date_input("Data", value=date.today(), key=f"activity_date_{machine['id']}")
                    c1, c2 = st.columns(2)
                    activity_start = c1.time_input("Hora de início (opcional)", value=None, key=f"activity_start_{machine['id']}")
                    activity_end = c2.time_input("Hora de fim (opcional)", value=None, key=f"activity_end_{machine['id']}")
                    activity_description = st.text_area("Descrição das atividades (até 5.000 caracteres)", max_chars=MAX_ACTIVITY_DESCRIPTION, height=100, key=f"activity_description_{machine['id']}")
                    add_activity = st.form_submit_button("Adicionar atividade", disabled=not machine_lock_owned)
                    if add_activity and ui_record_lock_owned("machine", machine["id"], renew=False):
                        start_text = activity_start.strftime("%H:%M") if activity_start else ""
                        end_text = activity_end.strftime("%H:%M") if activity_end else ""
                        description = activity_description.strip()
                        if not description:
                            st.error("Informe a descrição da atividade.")
                        elif bool(start_text) != bool(end_text):
                            st.error("Informe as duas horas ou deixe as duas em branco (atividade sem tempo informado).")
                        elif end_text and end_text <= start_text:
                            st.error("A hora de fim deve ser posterior à hora de início no mesmo dia.")
                        elif len(description) > MAX_ACTIVITY_DESCRIPTION:
                            st.error(f"A descrição pode ter até {MAX_ACTIVITY_DESCRIPTION} caracteres.")
                        else:
                            with db() as conn:
                                activity_row = conn.execute("INSERT INTO machine_activities(machine_id,activity_date,start_time,end_time,description,created_at) VALUES(%s,%s,%s,%s,%s,%s) RETURNING id", (machine["id"], activity_date.isoformat(), start_text, end_text, description, now())).fetchone()
                            audit_event("CREATE", "machine_activity", activity_row["id"], {"machine_id": machine["id"], "activity_date": activity_date.isoformat(), "start_time": start_text, "end_time": end_text, "description": description})
                            touch_ui_record_lock("machine", machine["id"])
                            st.success("Atividade registrada.")
                            st.rerun(scope="fragment")
                    elif add_activity:
                        st.error("O bloqueio global da máquina expirou. A atividade não foi salva; cancele e reabra a edição da máquina.")
                activities = get_machine_activities(machine["id"])
                for activity in activities:
                    with st.container(border=True):
                        st.markdown(f"**{display_date(activity['activity_date'])} · {html_lib.escape(activity_time_label(activity))}**")
                        st.write(activity["description"])
                        edit_activity_id = st.session_state.get("active_machine_activity_edit_id")
                        if is_admin() and edit_activity_id == activity["id"]:
                            with st.form(f"edit_machine_activity_{activity['id']}"):
                                try:
                                    initial_activity_date = date.fromisoformat(activity["activity_date"])
                                    initial_activity_start = datetime.strptime(activity["start_time"], "%H:%M").time()
                                    initial_activity_end = datetime.strptime(activity["end_time"], "%H:%M").time()
                                except ValueError:
                                    initial_activity_date, initial_activity_start, initial_activity_end = date.today(), None, None
                                updated_activity_date = st.date_input("Data da atividade", value=initial_activity_date, key=f"edit_activity_date_{activity['id']}")
                                c1, c2 = st.columns(2)
                                updated_activity_start = c1.time_input("Hora de início", value=initial_activity_start, key=f"edit_activity_start_{activity['id']}")
                                updated_activity_end = c2.time_input("Hora de fim", value=initial_activity_end, key=f"edit_activity_end_{activity['id']}")
                                updated_activity_description = st.text_area("Descrição das atividades (até 5.000 caracteres)", value=activity["description"], max_chars=MAX_ACTIVITY_DESCRIPTION, height=100, key=f"edit_activity_description_{activity['id']}")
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
                                        st.rerun(scope="fragment")
                                elif save_activity:
                                    st.error("O bloqueio global da máquina expirou. A atividade não foi atualizada; cancele e reabra a máquina.")
                                if cancel_activity:
                                    st.session_state.pop("active_machine_activity_edit_id", None)
                                    st.rerun(scope="fragment")
                        elif is_admin() and st.button("Editar atividade", key=f"edit_activity_button_{activity['id']}", disabled=not machine_lock_owned):
                            st.session_state["active_machine_activity_edit_id"] = activity["id"]
                            st.rerun(scope="fragment")
                        if can_delete("machines") and st.button("Excluir atividade", key=f"delete_activity_{activity['id']}", disabled=not machine_lock_owned):
                            if not ui_record_lock_owned("machine", machine["id"], renew=False):
                                st.error("O bloqueio global da máquina expirou. A atividade não foi excluída; cancele e reabra a máquina.")
                            else:
                                with db() as conn:
                                    conn.execute("DELETE FROM machine_activities WHERE id=%s", (activity["id"],))
                                audit_event("DELETE", "machine_activity", activity["id"], {"machine_id": machine["id"], "activity_date": activity["activity_date"], "start_time": activity["start_time"], "end_time": activity["end_time"], "description": activity["description"]})
                                touch_ui_record_lock("machine", machine["id"])
                                if st.session_state.get("active_machine_activity_edit_id") == activity["id"]:
                                    st.session_state.pop("active_machine_activity_edit_id", None)
                                st.rerun(scope="fragment")

    elif page == NAV_ACCESSES_VIEW:
        if not can_access_module("accesses"):
            st.error("Você não tem permissão para visualizar acessos.")
            st.stop()
        selected_access_id = st.session_state.get("selected_access_view_id")
        st.subheader("Acessos" if selected_access_id is None else "Acesso · detalhes")
        if selected_access_id is None and can_edit_module("accesses") and st.button("Cadastrar acesso", key="access_tiles_create", type="primary"):
            if acquire_ui_record_lock("access", "__new__"):
                st.session_state["active_record_edit"] = ("new_access", 0)
                st.session_state["access_return_to_tiles"] = True
                st.session_state.current_page = NAV_ACCESSES_CREATE
                st.rerun(scope="fragment")
            else:
                st.error("Não foi possível abrir o cadastro agora. Tente novamente.")
        if selected_access_id is None:
            companies = get_companies()
            access_company_col, access_size_col, access_page_col = st.columns([2.2, 1, 1])
            selected_company = access_company_col.selectbox("Filtrar por empresa", [FILTER_ALL, *companies], key="view_access_company_filter", format_func=label_func({}, empty_label=COMPANY_ALL_LABEL)) if companies else FILTER_ALL
            access_page_size = access_size_col.selectbox("Acessos por página", [25, 50, 100], index=1, key="view_access_page_size")
        else:
            selected_company = FILTER_ALL
            access_page_size, access_page_number = 1, 1
        access_query = "SELECT a.id,a.machine_id,a.service_name,a.username,a.url,a.notes,m.id AS machine_pk,m.name AS machine_name,m.client_machine_number AS machine_id_display,c.name AS client_name,c.company AS client_company FROM accesses a JOIN machines m ON m.id=a.machine_id JOIN clients c ON c.id=m.client_id"
        with db() as conn:
            va_conds, va_params = [], []
            if selected_access_id is not None:
                va_conds.append("a.id=%s")
                va_params.append(int(selected_access_id))
            if not is_company_all(selected_company):
                va_conds.append("COALESCE(NULLIF(c.company,''),c.name)=%s")
                va_params.append(selected_company)
            va_scope, va_scope_params = sql_client_filter("m.client_id", current_user_allowed_client_ids(conn))
            if va_scope:
                va_conds.append(va_scope)
                va_params.extend(va_scope_params)
            va_where = (" WHERE " + " AND ".join(va_conds)) if va_conds else ""
            total_access_rows = int(conn.execute(
                "SELECT COUNT(*) FROM accesses a JOIN machines m ON m.id=a.machine_id JOIN clients c ON c.id=m.client_id" + va_where,
                va_params,
            ).fetchone()[0])
            if selected_access_id is None:
                access_page_count = max(1, (total_access_rows + int(access_page_size) - 1) // int(access_page_size))
                access_page_number = reset_page_on_signature_change(
                    st.session_state,
                    page_key="view_access_page_number",
                    signature_key="_view_access_page_signature",
                    signature=(selected_company, int(access_page_size)),
                    max_page=access_page_count,
                )
                access_page_number = access_page_col.number_input(
                    "Página", min_value=1, max_value=access_page_count, step=1, key="view_access_page_number",
                    **page_input_value(st.session_state, "view_access_page_number", access_page_number),
                )
                st.caption(f"{total_access_rows} acesso(s) · página {int(access_page_number)} de {access_page_count} · até {int(access_page_size)} por página.")
            accesses = conn.execute(
                access_query + va_where + " ORDER BY COALESCE(NULLIF(c.company,''),c.name),m.name,a.service_name LIMIT %s OFFSET %s",
                [*va_params, int(access_page_size), (int(access_page_number) - 1) * int(access_page_size)],
            ).fetchall()
        if not accesses:
            st.info("Nenhum acesso cadastrado." if total_access_rows == 0 else "Não há acessos nesta página para os filtros atuais.")
        grouped_accesses = {}
        for access in accesses:
            group_key = (access["machine_pk"], access["client_company"] or access["client_name"], access["machine_name"], access["machine_id_display"])
            grouped_accesses.setdefault(group_key, []).append(access)
        access_rows = [a for rows in grouped_accesses.values() for a in rows]
        selected_access_id = st.session_state.get("selected_access_view_id")
        if selected_access_id is not None:
            selected_access = next((a for a in access_rows if int(a["id"]) == int(selected_access_id)), None)
            if selected_access is None:
                st.session_state.pop("selected_access_view_id", None)
                st.info("O acesso não está disponível nesta seleção; volte à lista e tente novamente.")
            else:
                if st.button("← Voltar aos acessos", key="close_access_detail"):
                    st.session_state.pop("selected_access_view_id", None)
                    st.rerun(scope="fragment")
                st.title(selected_access["service_name"])
                st.caption(f"{selected_access['client_company'] or selected_access['client_name']} · {selected_access['machine_name']} · ID{selected_access['machine_id_display']:04d}")
                st.write(f"**Usuário:** {selected_access['username'] or '—'}")
                st.write(f"**Endereço:** {selected_access['url'] or '—'}")
                st.write(f"**Observações:** {selected_access['notes'] or '—'}")
                reveal_key = f"reveal_access_password_{selected_access['id']}"
                if not can_view_access_passwords():
                    st.session_state.pop(reveal_key, None)
                    st.caption("Senha: ••••••••")
                else:
                    revealed = bool(st.session_state.get(reveal_key, False))
                    if st.button("Ocultar senha" if revealed else "Mostrar senha", key=f"toggle_access_password_{selected_access['id']}"):
                        st.session_state[reveal_key] = not revealed
                        if not revealed:
                            audit_event("REVEAL_ACCESS_PASSWORD", "access", selected_access["id"], {"machine_id": selected_access["machine_pk"], "service": selected_access["service_name"]})
                        st.rerun(scope="fragment")
                    if st.session_state.get(reveal_key, False):
                        with db() as conn:
                            encrypted_row = conn.execute("SELECT a.password_encrypted,m.client_id FROM accesses a JOIN machines m ON m.id=a.machine_id WHERE a.id=%s AND a.machine_id=%s", (selected_access["id"], selected_access["machine_pk"])).fetchone()
                            if encrypted_row and not is_client_allowed(conn, current_user(), encrypted_row["client_id"]):
                                encrypted_row = None
                        if encrypted_row:
                            try:
                                st.code(get_fernet().decrypt(encrypted_row["password_encrypted"]).decode("utf-8"), language=None)
                            except (InvalidToken, UnicodeDecodeError):
                                st.error("Não foi possível descriptografar esta senha com a chave APP_ENCRYPTION_KEY atual.")
                        else:
                            st.error("A credencial não está disponível para esta conta.")
        else:
            if not access_rows:
                st.info("Nenhum acesso cadastrado.")
            for tile_start in range(0, len(access_rows), 3):
                tile_cols = st.columns(3)
                for tile_col, access in zip(tile_cols, access_rows[tile_start:tile_start + 3]):
                    with tile_col:
                        with st.container(border=True):
                            st.markdown(f"**{access['service_name']}**")
                            st.caption(f"{access['client_company'] or access['client_name']} · {access['machine_name']} (ID{access['machine_id_display']:04d})")
                            st.write(f"Usuário: {access['username'] or '—'}")
                            actions = st.columns(2 if can_edit_module("accesses") else 1)
                            if actions[0].button("Visualizar", key=f"tile_view_access_{access['id']}", width="stretch"):
                                st.session_state["selected_access_view_id"] = int(access["id"])
                                st.rerun(scope="fragment")
                            if can_edit_module("accesses") and actions[1].button("Editar", key=f"tile_edit_access_{access['id']}", width="stretch"):
                                if acquire_ui_record_lock("access", access["id"]):
                                    st.session_state["active_record_edit"] = ("access", access["id"])
                                    st.session_state["access_return_to_tiles"] = True
                                    st.session_state.current_page = NAV_ACCESSES_CREATE
                                    st.rerun(scope="fragment")
                                else:
                                    st.error("Este acesso está sendo editado em outra sessão. Tente novamente mais tarde.")

    elif page == NAV_ACCESSES_CREATE:
        if st.session_state.get("access_return_to_tiles") and st.session_state.get("active_record_edit") is None:
            st.session_state.pop("access_return_to_tiles", None)
            st.session_state.current_page = NAV_ACCESSES_VIEW
            st.rerun(scope="fragment")
        if not can_edit_module("accesses"):
            st.error("Você não tem permissão para cadastrar ou editar acessos.")
            st.stop()
        active_edit = st.session_state.get("active_record_edit")
        st.subheader("Acesso · edição" if active_edit and isinstance(active_edit, (tuple, list)) and active_edit[0] == "access" else "Acessos")
        new_target = ("new_access", 0)
        is_editing_access = bool(active_edit and isinstance(active_edit, (tuple, list)) and active_edit[0] == "access")
        machines = [] if is_editing_access else get_machines()
        if active_edit == new_target:
            st.caption("Novo cadastro de acesso")
        elif is_editing_access:
            st.caption("Editando apenas o acesso selecionado")
        elif st.button("Cadastrar", key="open_new_access", type="primary", disabled=active_edit is not None or not machines):
            if acquire_ui_record_lock("access", "__new__"):
                st.session_state["active_record_edit"] = new_target
                st.session_state.pop("new_access_client", None)
                st.rerun(scope="fragment")
        elif active_edit is not None:
            st.caption("Finalize ou cancele a edição atual antes de iniciar outro cadastro.")
        if not machines and not is_editing_access:
            st.info("Cadastre ao menos uma máquina antes de adicionar acessos.")
        elif active_edit == new_target:
            new_access_lock_owned = ui_record_lock_owned("access", "__new__")
            new_access_form_nonce = int(st.session_state.get("new_access_form_nonce", 0) or 0)
            if not new_access_lock_owned:
                st.error("O bloqueio global do cadastro expirou ou foi perdido. Cancele e abra o formulário novamente.")
            clients_with_machines = {m["client_id"] for m in machines}
            access_client_options = {label: client_id for label, client_id in client_map.items() if client_id in clients_with_machines}
            client_labels_with_prompt = ["Selecione um cliente", *access_client_options]
            selected_access_client_label = st.selectbox("Cliente *", client_labels_with_prompt, key=f"new_access_client_{new_access_form_nonce}")
            selected_access_client_id = access_client_options.get(selected_access_client_label)
            if selected_access_client_id:
                client_machines = [m for m in machines if m["client_id"] == selected_access_client_id]
                machine_labels = {f"{m['name']} ({machine_number_label(m['client_machine_number'])})": m["id"] for m in client_machines}
                machine_labels_with_prompt = ["Selecione uma máquina", *machine_labels]
                selected_access_machine_label = st.selectbox("Máquina *", machine_labels_with_prompt, key=f"new_access_machine_{new_access_form_nonce}_{selected_access_client_id}")
                selected_access_machine_id = machine_labels.get(selected_access_machine_label)
            else:
                selected_access_machine_id = None
                st.caption("Selecione um cliente para carregar as máquinas vinculadas a ele.")
            if selected_access_machine_id:
                with st.form(f"new_access_{new_access_form_nonce}"):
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
                        st.session_state["new_access_form_nonce"] = new_access_form_nonce + 1
                        release_ui_record_lock("access", "__new__")
                        st.session_state.pop("active_record_edit", None)
                        st.rerun(scope="fragment")
                    if submitted and ui_record_lock_owned("access", "__new__", renew=False):
                        if not service.strip() or not password:
                            st.error("Informe o sistema/serviço e a senha.")
                        else:
                            cipher = get_fernet().encrypt(password.encode("utf-8"))
                            with db() as conn:
                                machine_owner = conn.execute("SELECT client_id FROM machines WHERE id=%s", (selected_access_machine_id,)).fetchone()
                                if not machine_owner or not is_client_allowed(conn, current_user(), machine_owner["client_id"]):
                                    st.error("A máquina selecionada não está autorizada para esta conta.")
                                    st.stop()
                                access_row = conn.execute("INSERT INTO accesses(machine_id,service_name,username,password_encrypted,url,notes,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id", (selected_access_machine_id, service.strip(), username.strip(), cipher, url.strip(), clean_notes(notes), now())).fetchone()
                            access_id = access_row["id"]
                            create_permission_alert("accesses", f"access-created:{access_id}", "Novo acesso cadastrado", "Um novo acesso foi adicionado ao cadastro; nenhum dado de credencial foi incluído neste alerta.", "Visualizar acessos")
                            audit_event("CREATE", "access", selected_access_machine_id, {"client_id": selected_access_client_id, "service": service.strip(), "username": username.strip()})
                            st.session_state.pop("active_record_edit", None)
                            st.success("Acesso salvo com senha criptografada.")
                            st.session_state["new_access_form_nonce"] = new_access_form_nonce + 1
                            release_ui_record_lock("access", "__new__")
                            st.rerun(scope="fragment")
                    elif submitted:
                        st.error("O bloqueio global do cadastro expirou. Nenhum acesso foi salvo; cancele e abra o formulário novamente.")
            elif st.button("Cancelar cadastro de acesso", key="cancel_new_access_before_machine"):
                release_ui_record_lock("access", "__new__")
                st.session_state.pop("active_record_edit", None)
                st.rerun(scope="fragment")
        if active_edit == new_target:
            return
        if not (active_edit and isinstance(active_edit, (tuple, list)) and active_edit[0] == "access"):
            st.divider()
            st.subheader("Acessos registrados")
            companies = get_companies()
            selected_company = st.selectbox("Filtrar acessos por empresa", [FILTER_ALL, *companies], key="access_company_filter", format_func=label_func({}, empty_label=COMPANY_ALL_LABEL)) if companies else FILTER_ALL
        else:
            selected_company = FILTER_ALL
        with db() as conn:
            access_query = "SELECT a.id,a.service_name,a.username,a.url,a.notes,m.id AS machine_pk,m.name AS machine_name,m.client_machine_number AS machine_id_display,c.name AS client_name,c.company AS client_company FROM accesses a JOIN machines m ON m.id=a.machine_id JOIN clients c ON c.id=m.client_id"
            ca_conds, ca_params = [], []
            if not is_company_all(selected_company):
                ca_conds.append("COALESCE(NULLIF(c.company,''),c.name)=%s")
                ca_params.append(selected_company)
            current_access_edit = st.session_state.get("active_record_edit")
            if current_access_edit and isinstance(current_access_edit, (tuple, list)) and current_access_edit[0] == "access":
                ca_conds.append("a.id=%s")
                ca_params.append(int(current_access_edit[1]))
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
        for (_machine_pk, company_name, machine_name, machine_number), machine_accesses in grouped_accesses.items():
            with st.expander(f"{company_name} · {machine_name} (ID{machine_number:04d})", expanded=bool(active_edit)):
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
                                st.rerun(scope="fragment")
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
                                confirm_access_delete = b.checkbox("Confirmo a exclusão permanente deste acesso", key=f"confirm_delete_access_{access['id']}")
                                # In-form checkbox state is only delivered when the
                                # form is submitted; do not gate the button on it.
                                delete = b.form_submit_button("Excluir acesso", help="Marque a confirmação antes de excluir.")
                                if save and ui_record_lock_owned("access", access["id"], renew=False):
                                    with db() as conn:
                                        if password_edit:
                                            encrypted = get_fernet().encrypt(password_edit.encode("utf-8"))
                                            conn.execute("UPDATE accesses SET service_name=%s,username=%s,password_encrypted=%s,url=%s,notes=%s WHERE id=%s", (service_edit.strip(), username_edit.strip(), encrypted, url_edit.strip(), clean_notes(notes_edit), access["id"]))
                                        else:
                                            conn.execute("UPDATE accesses SET service_name=%s,username=%s,url=%s,notes=%s WHERE id=%s", (service_edit.strip(), username_edit.strip(), url_edit.strip(), clean_notes(notes_edit), access["id"]))
                                    audit_event("UPDATE", "access", access["id"], {"service": service_edit.strip(), "password_changed": bool(password_edit)})
                                    st.session_state.pop("active_record_edit", None)
                                    st.success("Acesso atualizado.")
                                    release_ui_record_lock("access", access["id"])
                                    st.rerun(scope="fragment")
                                elif save:
                                    st.error("O bloqueio global do acesso expirou. Nenhuma alteração foi salva; cancele e reabra o registro.")
                                if delete and not confirm_access_delete:
                                    st.error("Marque a confirmação de exclusão permanente antes de continuar.")
                                elif delete and ui_record_lock_owned("access", access["id"], renew=False):
                                    try:
                                        with db() as conn:
                                            conn.execute("BEGIN")
                                            deleted = conn.execute("DELETE FROM accesses WHERE id=%s", (access["id"],))
                                            if deleted.rowcount != 1:
                                                raise ValueError("O acesso não existe mais; atualize a lista antes de tentar novamente.")
                                        audit_event("DELETE", "access", access["id"], {"service": access["service_name"]})
                                        st.session_state.pop("active_record_edit", None)
                                        st.success("Acesso excluído.")
                                        release_ui_record_lock("access", access["id"])
                                        st.rerun(scope="fragment")
                                    except ValueError as exc:
                                        st.error(str(exc))
                                    except IntegrityError:
                                        st.error("O banco recusou a exclusão por causa de vínculos ainda ativos. Nenhum acesso foi removido.")
                                    except OperationalError as exc:
                                        message = "O banco está ocupado por outra gravação. Aguarde alguns segundos e tente novamente." if "locked" in str(exc).lower() or "busy" in str(exc).lower() or "deadlock" in str(exc).lower() else "Não foi possível excluir o acesso. Consulte o log do servidor."
                                        st.error(message)
                                elif delete:
                                    st.error("O bloqueio global do acesso expirou. Nenhuma exclusão foi realizada; cancele e reabra o registro.")
                        else:
                            if st.button("Editar acesso", key=f"open_edit_access_{access['id']}", disabled=active_edit is not None):
                                if acquire_ui_record_lock("access", access["id"]):
                                    st.session_state["active_record_edit"] = access_edit_target
                                    st.rerun(scope="fragment")
                            if active_edit is not None:
                                st.caption("Finalize ou cancele a edição atual antes de editar outro registro.")


_render_main_page_content()

if is_admin():
    st.divider()
    st.caption("Proteja o computador e os backups do banco. O acesso administrativo é um controle básico de aplicação; use HTTPS e controle de rede ao publicar o painel.")
