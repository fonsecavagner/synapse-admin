# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import json
import sys
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from finance_integrations import _fetch_oauth_access_token
from ticket_email import test_mailbox_connection, validate_mailbox_settings


class FakeResponse:
    def __init__(self, content):
        self.content = content

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit):
        return self.content


class TicketOAuthTests(unittest.TestCase):
    def test_provider_specific_google_microsoft_and_generic_settings(self):
        google = {"provider": "Google", "auth_mode": "oauth2", "host": "imap.gmail.com", "port": 993, "username": "help@gmail.com", "token_url": "https://oauth2.googleapis.com/token", "client_id": "fake-client", "client_secret": "fake-secret", "refresh_token": "fake-refresh", "oauth_scope": "https://mail.google.com/"}
        microsoft = {"provider": "Microsoft 365", "auth_mode": "oauth2", "host": "outlook.office365.com", "port": 993, "username": "help@example.com", "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token", "client_id": "fake-client", "client_secret": "fake-secret", "refresh_token": "fake-refresh", "oauth_scope": "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"}
        generic = {"provider": "OAuth2 genérico", "auth_mode": "oauth2", "host": "imap.example.test", "port": 993, "username": "help@example.test", "token_url": "https://id.example.test/oauth/token", "client_id": "fake-client", "client_secret": "fake-secret", "refresh_token": "fake-refresh", "oauth_scope": "mail.read offline_access"}
        for config in (google, microsoft, generic):
            with self.subTest(provider=config["provider"]):
                validate_mailbox_settings(config, require_credentials=True)
        invalid = (
            ({**google, "host": "imap.wrong.test"}, "Google"),
            ({**google, "token_url": "https://attacker.example/token"}, "Google"),
            ({**google, "oauth_scope": "openid"}, "Google"),
            ({**microsoft, "host": "imap.gmail.com"}, "Microsoft 365"),
            ({**microsoft, "token_url": "https://login.microsoftonline.com/common/token"}, "Microsoft"),
            ({**microsoft, "oauth_scope": "offline_access"}, "Microsoft"),
        )
        for config, message in invalid:
            with self.subTest(provider=config["provider"], field=message), self.assertRaisesRegex(ValueError, message):
                validate_mailbox_settings(config, require_credentials=True)
        incomplete = {**google, "refresh_token": ""}
        with self.assertRaisesRegex(ValueError, "refresh token"):
            validate_mailbox_settings(incomplete, require_credentials=True)

    def test_refresh_token_request_posts_expected_oauth_fields_over_https(self):
        config = {
            "oauth_token_url": "https://oauth.example.test/token",
            "oauth_client_id": "fake-client-id",
            "oauth_client_secret": "fake-client-secret",
            "oauth_refresh_token": "fake-refresh-token",
            "oauth_scope": "imap.read offline_access",
        }
        requests = []

        def fake_urlopen(request, timeout, context):
            requests.append((request, timeout, context))
            return FakeResponse(json.dumps({"access_token": "fake-access-token", "expires_in": 3600}).encode())

        with patch("finance_integrations.urllib.request.urlopen", side_effect=fake_urlopen):
            token = _fetch_oauth_access_token(config, timeout=7)

        self.assertEqual(token, "fake-access-token")
        request, timeout, context = requests[0]
        self.assertEqual(request.full_url, config["oauth_token_url"])
        self.assertEqual(request.get_method(), "POST")
        self.assertTrue(context)
        self.assertEqual(timeout, 7)
        fields = parse_qs(request.data.decode())
        self.assertEqual(fields["grant_type"], ["refresh_token"])
        self.assertEqual(fields["client_id"], ["fake-client-id"])
        self.assertEqual(fields["client_secret"], ["fake-client-secret"])
        self.assertEqual(fields["refresh_token"], ["fake-refresh-token"])
        self.assertEqual(fields["scope"], ["imap.read offline_access"])

    def test_non_https_token_url_is_rejected_before_network(self):
        config = {
            "oauth_token_url": "http://oauth.example.test/token",
            "oauth_client_id": "fake-client-id",
            "oauth_client_secret": "fake-client-secret",
            "oauth_refresh_token": "fake-refresh-token",
        }
        with patch("finance_integrations.urllib.request.urlopen") as open_url:
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                _fetch_oauth_access_token(config)
        open_url.assert_not_called()

    def test_oauth_errors_are_generic_and_missing_access_token_is_rejected(self):
        config = {
            "oauth_token_url": "https://oauth.example.test/token",
            "oauth_client_id": "fake-client-id",
            "oauth_client_secret": "fake-client-secret",
            "oauth_refresh_token": "fake-refresh-token",
        }
        with patch("finance_integrations.urllib.request.urlopen", side_effect=OSError("fake-secret fake-refresh-token")):
            with self.assertRaises(RuntimeError) as caught:
                _fetch_oauth_access_token(config)
        self.assertNotIn("fake-secret", str(caught.exception))
        self.assertNotIn("fake-refresh-token", str(caught.exception))
        with patch("finance_integrations.urllib.request.urlopen", return_value=FakeResponse(b'{"error":"invalid_grant"}')):
            with self.assertRaisesRegex(RuntimeError, "não retornou um token"):
                _fetch_oauth_access_token(config)

    def test_imap_oauth_xoauth2_and_readonly_folder_are_called_without_fetching_mail(self):
        calls = []

        class FakeImap:
            def authenticate(self, mechanism, callback):
                calls.append(("authenticate", mechanism, callback(None)))
                return "OK", []

            def select(self, folder, readonly=False):
                calls.append(("select", folder, readonly))
                return "OK", [b"23"]

            def uid(self, *args):
                calls.append(("uid", *args))
                raise AssertionError("O teste de conexão não deve pesquisar nem buscar mensagens.")

            def logout(self):
                calls.append(("logout",))
                return "BYE", []

        config = {
            "provider": "Google",
            "auth_mode": "oauth2",
            "host": "imap.gmail.com",
            "port": 993,
            "username": "help@gmail.com",
            "folder": "INBOX",
            "token_url": "https://oauth2.googleapis.com/token",
            "client_id": "fake-client-id",
            "client_secret": "fake-client-secret",
            "refresh_token": "fake-refresh-token",
            "oauth_scope": "https://mail.google.com/",
        }
        with patch("ticket_email._fetch_oauth_access_token", return_value="fake-access-token") as get_token, patch("ticket_email.imaplib.IMAP4_SSL", return_value=FakeImap()):
            test_mailbox_connection(config)
        get_token.assert_called_once()
        self.assertEqual(calls[0][0:2], ("authenticate", "XOAUTH2"))
        self.assertIn(b"auth=Bearer fake-access-token", calls[0][2])
        self.assertIn(("select", "INBOX", True), calls)
        self.assertEqual([call[0] for call in calls], ["authenticate", "select", "logout"])

    def test_imap_authentication_failure_is_sanitized_and_logs_out(self):
        calls = []

        class FakeImap:
            def authenticate(self, *_args):
                raise RuntimeError("fake-secret fake-refresh-token")

            def logout(self):
                calls.append("logout")
                return "BYE", []

        config = {
            "provider": "Google",
            "auth_mode": "oauth2",
            "host": "imap.gmail.com",
            "port": 993,
            "username": "help@gmail.com",
            "token_url": "https://oauth2.googleapis.com/token",
            "client_id": "fake-client-id",
            "client_secret": "fake-client-secret",
            "refresh_token": "fake-refresh-token",
            "oauth_scope": "https://mail.google.com/",
        }
        with patch("ticket_email._fetch_oauth_access_token", return_value="fake-access-token"), patch("ticket_email.imaplib.IMAP4_SSL", return_value=FakeImap()):
            with self.assertRaises(RuntimeError) as caught:
                test_mailbox_connection(config)
        self.assertNotIn("fake-secret", str(caught.exception))
        self.assertNotIn("fake-refresh-token", str(caught.exception))
        self.assertEqual(calls, ["logout"])

    def test_common_password_or_app_token_uses_imap_login(self):
        calls = []

        class FakeImap:
            def login(self, username, password):
                calls.append(("login", username, password))
                return "OK", []

            def select(self, folder, readonly=False):
                calls.append(("select", folder, readonly))
                return "OK", []

            def logout(self):
                calls.append(("logout",))
                return "BYE", []

        config = {"provider": "Conta comum de e-mail", "auth_mode": "password", "host": "imap.example.test", "port": 993, "username": "help@example.test", "password": "fake-app-token", "folder": "INBOX"}
        with patch("ticket_email._fetch_oauth_access_token") as get_token, patch("ticket_email.imaplib.IMAP4_SSL", return_value=FakeImap()):
            test_mailbox_connection(config)
        get_token.assert_not_called()
        self.assertEqual(calls, [("login", "help@example.test", "fake-app-token"), ("select", "INBOX", True), ("logout",)])


if __name__ == "__main__":
    unittest.main()
