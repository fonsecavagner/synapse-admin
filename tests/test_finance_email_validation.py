# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from unittest.mock import Mock, patch

import base64
from io import BytesIO
from PIL import Image
from finance_integrations import render_signature_html, send_configured_email, validate_configured_email, validate_signature_image
import pytest


def test_password_smtp_validation_authenticates_without_sending():
    client = Mock()
    client.noop.return_value = (250, b"ok")
    config = {
        "smtp_host": "smtp.example.test",
        "smtp_port": "587",
        "smtp_security": "starttls",
        "smtp_username": "sender@example.test",
        "from_email": "sender@example.test",
        "smtp_auth_mode": "password",
        "smtp_password": "test-token",
    }
    with patch("finance_integrations.smtplib.SMTP", return_value=client) as smtp:
        validate_configured_email(config)
    smtp.assert_called_once()
    client.starttls.assert_called_once()
    client.login.assert_called_once_with("sender@example.test", "test-token")
    client.noop.assert_called_once()
    client.send_message.assert_not_called()


def test_oauth_smtp_validation_uses_xoauth2_without_sending():
    client = Mock()
    client.noop.return_value = (250, b"ok")
    client.docmd.return_value = (235, b"authenticated")
    config = {
        "smtp_host": "smtp.example.test",
        "smtp_port": "465",
        "smtp_security": "ssl",
        "smtp_username": "sender@example.test",
        "from_email": "sender@example.test",
        "smtp_auth_mode": "oauth2",
        "oauth_token_url": "https://id.example.test/token",
        "oauth_client_id": "id",
        "oauth_client_secret": "secret",
        "oauth_refresh_token": "refresh",
    }
    with patch("finance_integrations.smtplib.SMTP_SSL", return_value=client), patch(
        "finance_integrations._fetch_oauth_access_token", return_value="access-token"
    ):
        validate_configured_email(config)
    assert client.docmd.call_args.args[0] == "AUTH"
    assert "XOAUTH2" in client.docmd.call_args.args[1]
    client.login.assert_not_called()
    client.send_message.assert_not_called()


def test_validation_rejects_missing_password_without_connecting():
    config = {
        "smtp_host": "smtp.example.test",
        "smtp_port": "587",
        "smtp_username": "sender@example.test",
        "from_email": "sender@example.test",
        "smtp_auth_mode": "password",
    }
    with patch("finance_integrations.smtplib.SMTP") as smtp:
        try:
            validate_configured_email(config)
        except ValueError as exc:
            assert "senha ou token" in str(exc)
        else:
            raise AssertionError("esperava erro por senha ausente")
    smtp.assert_not_called()


def test_outgoing_message_uses_sender_display_name_and_account_email():
    client = Mock()
    config = {
        "smtp_host": "smtp.example.test",
        "smtp_port": "587",
        "smtp_security": "starttls",
        "smtp_username": "sender@example.test",
        "from_email": "sender@example.test",
        "sender_name": "Equipe Synapse",
        "smtp_auth_mode": "password",
        "smtp_password": "test-token",
    }
    with patch("finance_integrations.smtplib.SMTP", return_value=client):
        send_configured_email(config, "dest@example.test", "Assunto", "Corpo")
    message = client.send_message.call_args.args[0]
    assert str(message["From"]) == "Equipe Synapse <sender@example.test>"
    client.login.assert_called_once_with("sender@example.test", "test-token")


def test_signature_html_escapes_text_and_validates_real_image():
    stream = BytesIO()
    Image.new("RGB", (1, 1), "white").save(stream, format="PNG")
    png = stream.getvalue()
    rendered, inline = render_signature_html({"name": "<script>x</script>", "image_data": base64.b64encode(png).decode(), "image_mime": "image/png"})
    assert "&lt;script&gt;" in rendered and "<script>" not in rendered
    assert inline == ("image/png", png)
    assert validate_signature_image(png, "image/png")[0] == "image/png"


@pytest.mark.parametrize("payload,mime", [(b"<svg/>", "image/svg+xml"), (b"<html>bad</html>", "text/html"), (b"not image", "image/png")])
def test_signature_image_rejects_non_image_payloads(payload, mime):
    with pytest.raises(ValueError):
        validate_signature_image(payload, mime)


def test_signature_image_size_is_limited_to_four_mib():
    with pytest.raises(ValueError):
        validate_signature_image(b"x" * (4 * 1024 * 1024 + 1), "image/png")


def test_send_has_text_and_safe_html_alternative():
    client = Mock()
    config = {"smtp_host": "smtp.example.test", "smtp_port": "587", "smtp_security": "starttls", "smtp_username": "sender@example.test", "from_email": "sender@example.test", "smtp_password": "token"}
    with patch("finance_integrations.smtplib.SMTP", return_value=client):
        send_configured_email(config, "dest@example.test", "Assunto", "<script>x</script>", signature={"name": "<b>Alice</b>"})
    message = client.send_message.call_args.args[0]
    assert message.get_content_type() == "multipart/alternative"
    assert "&lt;script&gt;" in message.as_string()
    assert "&lt;b&gt;Alice&lt;/b&gt;" in message.as_string()
