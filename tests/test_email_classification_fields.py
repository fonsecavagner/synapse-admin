# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from email.message import EmailMessage
from email import policy

from ticket_email import classify_client_by_email_rules, parse_email

CLIENTS = [{"id": 1, "name": "Cliente A", "domains": ["clientea.com.br"]}, {"id": 2, "name": "Cliente B", "domains": ["cliente-b.com"]}]


def _rule(client_id, match_type, value, order=0, rule_id="r1"):
    return {"id": rule_id, "name": rule_id, "client_id": client_id, "conditions": [{"match_type": match_type, "value": value}], "sort_order": order}


def test_domain_fallback_runs_even_when_unrelated_rules_exist():
    rules = [_rule(2, "subject_contains", "servidor xyz")]
    client_id, status, _ = classify_client_by_email_rules({"sender_email": "Ana <ana@mail.clientea.com.br>", "subject": "Impressora"}, CLIENTS, rules)
    assert (client_id, status) == (1, "Automática por domínio")


def test_rules_match_reply_and_forward_prefixed_subjects():
    for subject in ("Re: ERRO NO NF", "RE: FWD: erro no nf", "Fwd: Erro no NF"):
        client_id, status, _ = classify_client_by_email_rules(
            {"sender_email": "x@outro.com", "subject": subject}, CLIENTS,
            [_rule(1, "subject_exact", "erro no nf"), _rule(1, "subject_contains", "erro no", rule_id="r2")],
        )
        assert client_id == 1


def test_email_rule_uses_reply_to_when_from_is_a_contact_form():
    client_id, status, _ = classify_client_by_email_rules(
        {"sender_email": "noreply@formulario.com", "reply_to": "Joana <joana@cliente-b.com>", "subject": "oi"}, CLIENTS,
        [_rule(2, "email_regex", r"@cliente-b\.com$")],
    )
    assert (client_id, status) == (2, "Automática por regra")


def test_parse_email_decodes_headers_and_keeps_reply_to():
    message = EmailMessage()
    message["From"] = "=?utf-8?q?Jos=C3=A9_Silva?= <jose@clientea.com.br>"
    message["Reply-To"] = "compras@clientea.com.br"
    message["Subject"] = "=?utf-8?q?Impressora_sem_tinta?="
    message["Message-ID"] = "<abc@clientea.com.br>"
    message.set_content("Olá, a impressora parou.")
    parsed = parse_email(message.as_bytes())
    assert parsed["sender_email"] == "jose@clientea.com.br"
    assert parsed["sender_name"] == "José Silva"
    assert parsed["subject"] == "Impressora sem tinta"
    assert parsed["reply_to"] == "compras@clientea.com.br"
    client_id, _, _ = classify_client_by_email_rules(parsed, CLIENTS, [])
    assert client_id == 1


def test_ambiguous_rules_stay_unclassified():
    client_id, status, _ = classify_client_by_email_rules(
        {"sender_email": "x@clientea.com.br", "subject": "erro no nf"}, CLIENTS,
        [_rule(1, "subject_contains", "erro"), _rule(2, "subject_contains", "nf", rule_id="r2")],
    )
    assert client_id is None and status == "Ambígua"
