# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Formatação por idioma (datas, números, moeda) e fontes de PDF com suporte a CJK.

Preparação da tradução do sistema (1.6.41). O idioma padrão continua ``pt_BR``; a
configuração por empresa pode passar ``locale=`` ou definir ``SYNAPSE_LOCALE``.
``SUPPORTED_LOCALES`` lista os idiomas previstos (en_US, es_419, zh_CN além do padrão).
Sem dependências novas: os formatos são fixos por idioma, sem CLDR completo.

Para PDFs (reportlab), ``pdf_fonts()`` registra uma fonte TrueType com glifos CJK
quando disponível (Noto Sans CJK, DejaVu Sans) e devolve (normal, negrito); sem
fonte disponível volta a Helvetica, como antes.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
from datetime import date, datetime
from typing import Any

DEFAULT_LOCALE = "pt_BR"
SUPPORTED_LOCALES: tuple[str, ...] = ("pt_BR", "en_US", "es_419", "zh_CN")
LOCALE_LABELS = {"pt_BR": "Português (Brasil)", "en_US": "English (United States)",
                 "es_419": "Español (Latinoamérica)", "zh_CN": "简体中文"}

_SPECS: dict[str, dict[str, Any]] = {
    "pt_BR": {"date": "%d/%m/%Y", "time": "%H:%M", "datetime": "%d/%m/%Y %H:%M", "month": "%m/%Y",
              "decimal": ",", "thousands": ".", "currency_symbol": "R$", "currency_fmt": "symbol first",
              "months": ("jan", "fev", "mar", "abr", "mai", "jun", "jul", "ago", "set", "out", "nov", "dez")},
    "en_US": {"date": "%m/%d/%Y", "time": "%I:%M %p", "datetime": "%m/%d/%Y %I:%M %p", "month": "%m/%Y",
              "decimal": ".", "thousands": ",", "currency_symbol": "US$", "currency_fmt": "symbol first",
              "months": ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")},
    "es_419": {"date": "%d/%m/%Y", "time": "%H:%M", "datetime": "%d/%m/%Y %H:%M", "month": "%m/%Y",
               "decimal": ",", "thousands": ".", "currency_symbol": "$", "currency_fmt": "symbol first",
               "months": ("ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic")},
    "zh_CN": {"date": "%Y-%m-%d", "time": "%H:%M", "datetime": "%Y-%m-%d %H:%M", "month": "%Y-%m",
              "decimal": ".", "thousands": ",", "currency_symbol": "¥", "currency_fmt": "symbol first",
              "months": ("1月", "2月", "3月", "4月", "5月", "6月", "7月", "8月", "9月", "10月", "11月", "12月")},
}


def normalize_locale(value: Any) -> str:
    """Normaliza ``pt-br``/``pt_BR.UTF-8``/``en`` para uma entrada de SUPPORTED_LOCALES."""
    text = str(value or "").replace("-", "_").split(".")[0].strip()
    if text in _SPECS:
        return text
    base = text.split("_")[0].lower()
    return {"pt": "pt_BR", "en": "en_US", "es": "es_419", "zh": "zh_CN"}.get(base, DEFAULT_LOCALE)


def current_locale(value: Any = None) -> str:
    return normalize_locale(value or os.environ.get("SYNAPSE_LOCALE") or DEFAULT_LOCALE)


def _spec(locale: Any = None) -> dict[str, Any]:
    return _SPECS[current_locale(locale)]


def format_date(value: datetime | date | None, locale: Any = None) -> str:
    if value is None:
        return ""
    return value.strftime(_spec(locale)["date"])


def format_time(value: datetime | date | None, locale: Any = None) -> str:
    if value is None:
        return ""
    return value.strftime(_spec(locale)["time"])


def format_datetime(value: datetime | date | None, locale: Any = None) -> str:
    if value is None:
        return ""
    return value.strftime(_spec(locale)["datetime"])


def format_month(value: datetime | date | None, locale: Any = None) -> str:
    if value is None:
        return ""
    spec = _spec(locale)
    if current_locale(locale) == "zh_CN":
        return f"{value.year}年{value.month}月"
    return value.strftime(spec["month"])


def parse_date_input(text: str) -> date | None:
    """Data digitada no formato do idioma, ISO (AAAA-MM-DD) ou DD/MM/AAAA; None se inválida."""
    raw = str(text or "").strip()
    if not raw:
        return None
    # ordem fixa: formato do idioma, depois ISO e as duas convenções barra; o primeiro válido vence
    orders = list(dict.fromkeys([_spec()["date"], "%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y"]))
    for fmt in orders:
        try:
            parsed = datetime.strptime(raw, fmt).date()
        except ValueError:
            continue
        if parsed.strftime(fmt) == raw:
            return parsed
    return None


def date_input_placeholder(locale: Any = None) -> str:
    return {"pt_BR": "DD/MM/AAAA", "es_419": "DD/MM/AAAA", "en_US": "MM/DD/AAAA", "zh_CN": "AAAA-MM-DD"}[current_locale(locale)]


def format_number(value: float | int, decimals: int = 2, locale: Any = None) -> str:
    spec = _spec(locale)
    text = f"{float(value):,.{decimals}f}"
    if spec["decimal"] != "." or spec["thousands"] != ",":
        text = text.replace(",", "\x00").replace(".", spec["decimal"]).replace("\x00", spec["thousands"])
    return text


def currency_symbol(locale: Any = None) -> str:
    """Símbolo da moeda do idioma (pt-BR ``R$``; en-US ``US$``; es-419 ``$``; zh-CN ``¥``)."""
    return _spec(locale)["currency_symbol"]


def format_currency(value: float | int, locale: Any = None, symbol: str | None = None) -> str:
    spec = _spec(locale)
    text = format_number(value, 2, locale)
    return f"{symbol or spec['currency_symbol']} {text}"


def format_brl(value: float | int, locale: Any = None) -> str:
    """Compatibilidade: valor monetário no formato do idioma (padrão pt-BR: ``R$ 1.234,56``)."""
    return format_currency(value, locale)


# ---------------------------------------------------------------------------
# Fontes para PDF (reportlab) com glifos CJK
# ---------------------------------------------------------------------------
_FONT_LOCK = threading.Lock()
_FONTS: tuple[str, str] | None = None
_CANDIDATES: tuple[tuple[str, int], ...] = (
    ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 2),   # índice 2 = SC
    ("/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc", 2),
    ("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", 2),
    ("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", 0),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
    ("C:/Windows/Fonts/msyh.ttc", 0),
)


def _find(path_glob: str) -> str | None:
    if os.path.exists(path_glob):
        return path_glob
    try:
        found = shutil.which("fc-match")
        if found:
            out = subprocess.run([found, "-f", "%{file}", os.path.basename(path_glob).split("-")[0]],
                                 capture_output=True, text=True, timeout=5).stdout.strip()
            return out if out and os.path.exists(out) else None
    except Exception:
        return None
    return None


def pdf_fonts() -> tuple[str, str]:
    """(fonte normal, fonte negrito) registradas no reportlab; Helvetica se não houver TTF."""
    global _FONTS
    if _FONTS is not None:
        return _FONTS
    with _FONT_LOCK:
        if _FONTS is not None:
            return _FONTS
        try:
            from reportlab.lib.fonts import addMapping
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
        except Exception:  # pragma: no cover - reportlab ausente
            _FONTS = ("Helvetica", "Helvetica-Bold")
            return _FONTS
        for path, index in _CANDIDATES:
            real = _find(path)
            if not real:
                continue
            try:
                if "Helvetica" not in pdfmetrics.getRegisteredFontNames():
                    pass
                if "SynapseSans" not in pdfmetrics.getRegisteredFontNames():
                    pdfmetrics.registerFont(TTFont("SynapseSans", real, subfontIndex=index))
                addMapping("SynapseSans", 0, 0, "SynapseSans")
                addMapping("SynapseSans", 0, 1, "SynapseSans")
                addMapping("SynapseSans", 1, 0, "SynapseSans")
                addMapping("SynapseSans", 1, 1, "SynapseSans")
                _FONTS = ("SynapseSans", "SynapseSans")
                return _FONTS
            except Exception:
                continue
        _FONTS = ("Helvetica", "Helvetica-Bold")
        return _FONTS


def pdf_string_width(text: str, size: float = 8.5, bold: bool = False) -> float:
    from reportlab.pdfbase.pdfmetrics import stringWidth
    normal, heavy = pdf_fonts()
    try:
        return stringWidth(text, heavy if bold else normal, size)
    except Exception:
        return stringWidth(text, "Helvetica-Bold" if bold else "Helvetica", size)
