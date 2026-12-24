# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Exemplos publicados em docs/REGRAS_CLASSIFICACAO_CHAMADOS.md.

Cada caso reproduz um exemplo do documento para garantir que a
documentação continue fiel ao comportamento real do classificador.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_email import classify_client_by_email_rules, validate_email_classification_rule


def rule(conditions, client_id=1, rule_id="r1", enabled=True, match_mode=None):
    data = {
        "id": rule_id,
        "name": "Exemplo",
        "conditions": [{"match_type": kind, "value": value} for kind, value in conditions],
        "client_id": client_id,
        "enabled": enabled,
        "sort_order": 0,
    }
    if match_mode is not None:
        data["match_mode"] = match_mode
    return data


class ClassificationRuleDocumentationExamples(unittest.TestCase):
    def setUp(self):
        self.clients = [{"id": 1, "domains": []}, {"id": 2, "domains": []}]

    def run_rules(self, message, rules, clients=None):
        return classify_client_by_email_rules(message, clients or self.clients, rules)

    def test_email_exact_ignores_case_and_display_name(self):
        message = {"sender_email": "Fiscal ACME <Fiscal@ACME.test>", "subject": "NF", "body": "x"}
        result = self.run_rules(message, [rule([("email_exact", "fiscal@acme.test")])])
        self.assertEqual(result[0], 1)

    def test_email_regex_matches_subset(self):
        message = {"sender_email": "nf-eletronica@acme.test", "subject": "NF", "body": "x"}
        result = self.run_rules(message, [rule([("email_regex", r"^nf-.*@acme\.test$")])])
        self.assertEqual(result[0], 1)

    def test_domain_matches_subdomain(self):
        message = {"sender_email": "ti@filial.acme.test", "subject": "s", "body": "b"}
        self.assertEqual(self.run_rules(message, [rule([("domain", "@ACME.test")])])[0], 1)
        self.assertIsNone(self.run_rules(message, [rule([("domain", "acme.test.evil")])])[0])

    def test_subject_exact_ignores_reply_prefix_and_brackets(self):
        message = {
            "sender_email": "cliente@portal.test",
            "subject": "RE: [ACME-SISTEMA] Atualização do chamado #12: Impressora parada",
            "body": "b",
        }
        result = self.run_rules(message, [rule([("subject_exact", "impressora parada")])])
        self.assertEqual(result[0], 1)

    def test_subject_contains_is_case_insensitive(self):
        message = {"sender_email": "a@b.test", "subject": "Erro na NFe de saída", "body": "b"}
        self.assertEqual(self.run_rules(message, [rule([("subject_contains", "nfe")])])[0], 1)

    def test_subject_regex_first_200_chars(self):
        message = {"sender_email": "a@b.test", "subject": "Fatura 2026/12 em aberto", "body": "b"}
        self.assertEqual(self.run_rules(message, [rule([("subject_regex", r"fatura\s2026/12")])])[0], 1)
        self.assertEqual(self.run_rules(message, [rule([("subject_regex", r"fatura.*aberto")])])[0], 1)
        long_subject = {"sender_email": "a@b.test", "subject": "x" * 300 + " marca", "body": "b"}
        self.assertIsNone(self.run_rules(long_subject, [rule([("subject_regex", "marca")])])[0])

    def test_body_contains_inside_first_8000_chars(self):
        body = "Prezados, solicitamos a troca do toner da copiadora do 2o andar."
        message = {"sender_email": "a@b.test", "subject": "Pedido", "body": body}
        self.assertEqual(self.run_rules(message, [rule([("body_contains", "toner da copiadora")])])[0], 1)
        far = {"sender_email": "a@b.test", "subject": "Pedido", "body": "x" * 9000 + " toner"}
        self.assertIsNone(self.run_rules(far, [rule([("body_contains", "toner")])])[0])

    def test_all_conditions_must_match(self):
        message = {"sender_email": "ti@acme.test", "subject": "Servidor fora", "body": "b"}
        both = [rule([("domain", "acme.test"), ("subject_contains", "servidor")])]
        self.assertEqual(self.run_rules(message, both)[0], 1)
        only_one = [rule([("domain", "acme.test"), ("subject_contains", "impressora")])]
        self.assertIsNone(self.run_rules(message, only_one)[0])

    def test_any_mode_matches_when_one_condition_matches(self):
        message = {"sender_email": "a@b.test", "subject": "Impressora parada no setor 3", "body": "b"}
        conditions = [("domain", "acme.test"), ("subject_contains", "impressora"), ("body_contains", "toner")]
        self.assertEqual(self.run_rules(message, [rule(conditions, match_mode="any")])[0], 1)
        none = {"sender_email": "a@b.test", "subject": "Bom dia", "body": "b"}
        self.assertIsNone(self.run_rules(none, [rule(conditions, match_mode="any")])[0])

    def test_any_mode_conflicting_clients_remain_ambiguous(self):
        message = {"sender_email": "ti@acme.test", "subject": "Servidor fora", "body": "b"}
        rules = [
            rule([("domain", "acme.test"), ("subject_contains", "x")], client_id=1, rule_id="r1", match_mode="any"),
            rule([("subject_contains", "servidor"), ("body_contains", "y")], client_id=2, rule_id="r2", match_mode="any"),
        ]
        client_id, categorization, _ = self.run_rules(message, rules)
        self.assertIsNone(client_id)
        self.assertEqual(categorization, "Ambígua")

    def test_match_mode_defaults_to_all_and_rejects_unknown(self):
        self.assertEqual(validate_email_classification_rule(rule([("domain", "acme.test")]))["match_mode"], "all")
        with self.assertRaises(ValueError):
            validate_email_classification_rule(rule([("domain", "acme.test")], match_mode="xor"))

    def test_conflicting_rules_are_ambiguous_and_domains_are_not_fallback(self):
        clients = [{"id": 1, "domains": ["acme.test"]}, {"id": 2, "domains": []}]
        message = {"sender_email": "ti@acme.test", "subject": "Servidor fora", "body": "b"}
        rules = [
            rule([("domain", "acme.test")], client_id=1, rule_id="r1"),
            rule([("subject_contains", "servidor")], client_id=2, rule_id="r2"),
        ]
        client_id, categorization, _ = self.run_rules(message, rules, clients)
        self.assertIsNone(client_id)
        self.assertEqual(categorization, "Ambígua")

    def test_domain_fallback_only_without_rule_match(self):
        clients = [{"id": 1, "domains": ["acme.test"]}, {"id": 2, "domains": []}]
        message = {"sender_email": "Financeiro <fin@acme.test>", "subject": "Nota", "body": "b"}
        client_id, categorization, _ = self.run_rules(message, [], clients)
        self.assertEqual((client_id, categorization), (1, "Automática por domínio"))
        unmatched_rule = [rule([("subject_contains", "urgente")], client_id=2)]
        client_id, categorization, _ = self.run_rules(message, unmatched_rule, clients)
        self.assertEqual((client_id, categorization), (1, "Automática por domínio"))

    def test_domain_registered_for_two_clients_is_ambiguous(self):
        clients = [{"id": 1, "domains": ["grupo.test"]}, {"id": 2, "domains": ["grupo.test"]}]
        message = {"sender_email": "a@loja.grupo.test", "subject": "s", "body": "b"}
        client_id, categorization, _ = self.run_rules(message, [], clients)
        self.assertIsNone(client_id)
        self.assertEqual(categorization, "Ambígua")

    def test_disabled_rule_is_ignored(self):
        message = {"sender_email": "ti@acme.test", "subject": "s", "body": "b"}
        self.assertIsNone(self.run_rules(message, [rule([("domain", "acme.test")], enabled=False)])[0])

    def test_unsafe_regex_is_rejected(self):
        for pattern in ["(abc)+", "a|b", "a*b*", r"fatura\s+\d{4}/\d{2}", "a" * 257, "x{2000}"]:
            with self.subTest(pattern=pattern):
                with self.assertRaises(ValueError):
                    validate_email_classification_rule(rule([("subject_regex", pattern)]))
        ok = validate_email_classification_rule(rule([("subject_regex", r"fatura.*dezembro")]))
        self.assertEqual(ok["conditions"][0]["value"], r"fatura.*dezembro")

    def test_value_is_required(self):
        with self.assertRaises(ValueError):
            validate_email_classification_rule(rule([("subject_contains", "   ")]))


if __name__ == "__main__":
    unittest.main()
