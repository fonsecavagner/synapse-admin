# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client_scope import client_selector_label, client_selector_options

class ClientSelectorLabelTests(unittest.TestCase):
    def test_label_hides_client_number(self):
        row = {"id": 427, "name": "Vagner", "company": "Empresa Alfa"}
        self.assertEqual(client_selector_label(row), "Empresa Alfa")
        self.assertNotIn("427", list(client_selector_options([row]).keys()))

    def test_duplicate_names_are_disambiguated_without_client_ids(self):
        rows = [
            {"id": 1, "name": "Empresa", "company": "Empresa"},
            {"id": 2, "name": "Empresa", "company": "Empresa"},
        ]
        options = client_selector_options(rows)
        self.assertEqual(list(options), ["Empresa · 2", "Empresa · 3"])
        self.assertEqual(set(options.values()), {1, 2})

if __name__ == "__main__":
    unittest.main()
