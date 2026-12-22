# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_email import classify_client_by_email_rules, validate_email_classification_rule
from ticket_worker import ALLOWED_INTERVALS, _interval


class TicketEmailClassificationTests(unittest.TestCase):
    def setUp(self):
        self.clients = [{"id": 1, "domains": []}, {"id": 2, "domains": []}]
        self.message = {
            "sender_email": "Alice <alice@sub.example.test>",
            "subject": "Falha no servidor de produção",
            "body": "O serviço de rede parou durante a madrugada.",
        }

    def rule(self, kind, value, client_id=1, rule_id="r1"):
        return {
            "id": rule_id,
            "name": "Regra de teste",
            "match_type": kind,
            "value": value,
            "client_id": client_id,
            "enabled": True,
        }

    def test_exact_sender_and_subdomain_domain_matching(self):
        email_result = classify_client_by_email_rules(
            self.message, self.clients,
            [self.rule("email_exact", "alice@sub.example.test")],
        )
        domain_result = classify_client_by_email_rules(
            self.message, self.clients,
            [self.rule("domain", "example.test")],
        )
        self.assertEqual(email_result[0], 1)
        self.assertEqual(email_result[1], "Automática por regra")
        self.assertEqual(domain_result[0], 1)

    def test_subject_and_body_partial_matches_are_literal_and_case_insensitive(self):
        for kind, value in (
            ("subject_exact", "FALHA NO SERVIDOR DE PRODUÇÃO"),
            ("subject_contains", "SERVIDOR DE PRODUÇÃO"),
            ("body_exact", "O SERVIÇO DE REDE PAROU DURANTE A MADRUGADA."),
            ("body_contains", "REDE PAROU"),
        ):
            with self.subTest(kind=kind):
                result = classify_client_by_email_rules(
                    self.message, self.clients, [self.rule(kind, value)]
                )
                self.assertEqual(result[0], 1)

    def test_regex_rules_match_sender_domain_subject_and_body(self):
        for kind, value in (
            ("email_regex", r"^alice@sub\.example\.test$"),
            ("domain_regex", r"example\.test$"),
            ("subject_regex", r"servidor.*produção"),
            ("body_regex", r"serviço.*rede"),
        ):
            with self.subTest(kind=kind):
                self.assertEqual(
                    classify_client_by_email_rules(self.message, self.clients, [self.rule(kind, value)])[0],
                    1,
                )

    def test_regex_validation_rejects_backtracking_constructs_and_malformed_patterns(self):
        for pattern in (r"(a+)+$", r"(a|aa)+$", r"a*a*a*a*a*", "[abc"):
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                validate_email_classification_rule(self.rule("body_regex", pattern))
        with self.assertRaises(ValueError):
            validate_email_classification_rule(self.rule("subject_regex", "a" * 257))

    def test_no_match_remains_unclassified_for_manual_review(self):
        result = classify_client_by_email_rules(
            self.message, self.clients,
            [self.rule("subject_contains", "texto que não existe")],
        )
        self.assertIsNone(result[0])
        self.assertEqual(result[1], "Sem categorização")
        self.assertIn("manualmente", result[2])

    def test_rules_targeting_different_clients_are_ambiguous(self):
        result = classify_client_by_email_rules(
            self.message, self.clients,
            [
                self.rule("domain", "example.test", 1, "r1"),
                self.rule("subject_contains", "servidor", 2, "r2"),
            ],
        )
        self.assertIsNone(result[0])
        self.assertEqual(result[1], "Ambígua")

    def test_multiple_conditions_require_all_items_to_match(self):
        multi_rule = {
            "id": "multi",
            "name": "Regra composta",
            "conditions": [
                {"match_type": "domain", "value": "example.test"},
                {"match_type": "subject_contains", "value": "servidor"},
                {"match_type": "body_contains", "value": "rede"},
            ],
            "client_id": 1,
            "enabled": True,
        }
        result = classify_client_by_email_rules(self.message, self.clients, [multi_rule])
        self.assertEqual(result[0], 1)
        self.assertEqual(len(validate_email_classification_rule(multi_rule)["conditions"]), 3)

        nonmatching = dict(multi_rule)
        nonmatching["conditions"] = [*multi_rule["conditions"], {"match_type": "subject_contains", "value": "texto ausente"}]
        result = classify_client_by_email_rules(self.message, self.clients, [nonmatching])
        self.assertIsNone(result[0])
        self.assertEqual(result[1], "Sem categorização")

    def test_multiple_same_type_conditions_and_legacy_normalization(self):
        rule = {
            "id": "repeat",
            "name": "Dois termos no assunto",
            "conditions": [
                {"match_type": "subject_contains", "value": "servidor"},
                {"match_type": "subject_contains", "value": "produção"},
            ],
            "client_id": 1,
            "enabled": True,
        }
        self.assertEqual(classify_client_by_email_rules(self.message, self.clients, [rule])[0], 1)
        legacy = validate_email_classification_rule(self.rule("domain", "example.test"))
        self.assertEqual(legacy["conditions"], [{"match_type": "domain", "value": "example.test"}])
        with self.assertRaises(ValueError):
            validate_email_classification_rule({**rule, "conditions": rule["conditions"] * 6})

    def test_disabled_or_deleted_client_rules_do_not_classify(self):
        disabled = self.rule("domain", "example.test")
        disabled["enabled"] = False
        missing_client = self.rule("domain", "example.test", 999, "r2")
        result = classify_client_by_email_rules(self.message, self.clients, [disabled, missing_client])
        self.assertIsNone(result[0])

    def test_rule_validation_rejects_unsupported_or_oversized_values(self):
        with self.assertRaises(ValueError):
            validate_email_classification_rule(self.rule("regex", ".*"))
        with self.assertRaises(ValueError):
            validate_email_classification_rule(self.rule("body_contains", "x" * 1001))

    def test_interval_options_and_fallback(self):
        self.assertEqual(ALLOWED_INTERVALS, {2, 5, 10, 15, 20})
        for value in ALLOWED_INTERVALS:
            with self.subTest(value=value):
                self.assertEqual(_interval({"poll_interval_minutes": value}), value)
        self.assertEqual(_interval({"poll_interval_minutes": 1}), 5)
        self.assertEqual(_interval({"poll_interval_minutes": "invalid"}), 5)
        self.assertEqual(_interval(None), 5)


if __name__ == "__main__":
    unittest.main()
