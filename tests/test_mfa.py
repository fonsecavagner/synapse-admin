# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mfa import (
    consume_recovery_code,
    encode_recovery_digests,
    generate_recovery_codes,
    generate_totp_secret,
    matching_totp_counter,
    totp_code,
    verify_totp,
)


class MfaTests(unittest.TestCase):
    def test_rfc6238_sha1_vector(self):
        # RFC 6238 test seed, SHA-1, six digits; time 59s yields counter 1.
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(totp_code(secret, 59), "287082")
        self.assertTrue(verify_totp(secret, "287082", 59))

    def test_totp_window_and_replay_counter(self):
        secret = generate_totp_secret()
        code = totp_code(secret, 300)
        self.assertEqual(matching_totp_counter(secret, code, 300), 10)
        self.assertTrue(verify_totp(secret, code, 329))
        self.assertFalse(verify_totp(secret, "abcdef", 300))
        self.assertFalse(verify_totp(secret, "00000000", 300))

    def test_recovery_codes_are_one_time_and_only_digests_are_stored(self):
        codes = generate_recovery_codes()
        self.assertEqual(len(codes), 8)
        stored = encode_recovery_digests(codes)
        self.assertNotIn(codes[0], stored)
        accepted, remaining = consume_recovery_code(codes[0], stored)
        self.assertTrue(accepted)
        self.assertEqual(len(json.loads(remaining)), 7)
        accepted_again, unchanged = consume_recovery_code(codes[0], remaining)
        self.assertFalse(accepted_again)
        self.assertEqual(unchanged, remaining)


if __name__ == "__main__":
    unittest.main()
