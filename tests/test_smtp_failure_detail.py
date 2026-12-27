# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
import smtplib

from finance_integrations import smtp_failure_detail


def test_recipient_refused_shows_code_only():
    exc = smtplib.SMTPRecipientsRefused({"cliente@exemplo.com": (550, b"5.1.10 RESOLVER.ADR.RecipientNotFound")})
    detail = smtp_failure_detail(exc)
    assert "destinatário" in detail and "550" in detail and "cliente@exemplo.com" not in detail


def test_password_is_masked_and_newlines_removed():
    detail = smtp_failure_detail(RuntimeError("falhou\npassword=segredo123"))
    assert "\n" not in detail and "segredo123" not in detail


def test_empty_error_falls_back():
    assert smtp_failure_detail(RuntimeError("")) == "erro desconhecido"
