# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from cryptography.fernet import Fernet

from telemetry import (
    decrypt_snmp_targets,
    encrypt_snmp_targets,
    sanitize_snmp_targets_for_agent,
)


def test_v3_community_is_kept_encrypted_for_web_editing_but_not_sent_to_agent():
    fernet = Fernet(Fernet.generate_key())
    original = {
        "name": "router-v3",
        "host": "192.0.2.10",
        "version": "v3",
        "community": "compat-community",
        "v3_username": "monitor-user",
        "v3_security_level": "noAuthNoPriv",
    }

    stored = decrypt_snmp_targets(fernet, encrypt_snmp_targets(fernet, [original]))
    assert stored[0]["community"] == "compat-community"

    agent_policy = sanitize_snmp_targets_for_agent(stored)
    assert agent_policy[0]["community"] == ""
    assert stored[0]["community"] == "compat-community"


def test_v1_v2c_community_is_not_removed_from_agent_policy():
    targets = [{"name": "router-v2", "host": "192.0.2.11", "version": "v2c", "community": "public-read"}]

    sanitized = sanitize_snmp_targets_for_agent(targets)

    assert sanitized[0]["community"] == "public-read"
    assert targets[0]["community"] == "public-read"
