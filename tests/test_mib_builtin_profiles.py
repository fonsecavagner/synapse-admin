# Copyright (C) 2027 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import re

import telemetry


OID_RE = re.compile(r"^\.[0-9]+(?:\.[0-9]+)+$")
NEW_PROFILE_NAMES = {
    "NAS Synology (SYNOLOGY-DISK/RAID-MIB)",
    "NAS QNAP (NAS-MIB)",
    "Servidor Dell PowerEdge / iDRAC (iDRAC-MIB)",
    "Servidor HPE ProLiant / iLO (CPQHLTH-MIB)",
    "Switch Aruba ProVision / PVOS (HPE)",
    "Switches L2/L3 (BRIDGE, Q-BRIDGE e LLDP)",
    "Sensores e componentes físicos (ENTITY-MIB / ENTITY-SENSOR-MIB)",
}


def test_expected_nas_storage_server_and_switch_profiles_are_available():
    names = set(telemetry.BUILTIN_MIB_TEMPLATES)
    assert {
        "NAS Synology (SYNOLOGY-DISK/RAID-MIB)",
        "NAS QNAP (NAS-MIB)",
        "Servidor Dell PowerEdge / iDRAC (iDRAC-MIB)",
        "Servidor HPE ProLiant / iLO (CPQHLTH-MIB)",
        "Switch Aruba ProVision / PVOS (HPE)",
        "Switches L2/L3 (BRIDGE, Q-BRIDGE e LLDP)",
        "Sensores e componentes físicos (ENTITY-MIB / ENTITY-SENSOR-MIB)",
    } <= names


def test_builtin_profiles_have_bounded_read_only_numeric_oid_specs():
    for profile_name, profile in telemetry.BUILTIN_MIB_TEMPLATES.items():
        assert isinstance(profile["vendor"], str) and profile["vendor"].strip(), profile_name
        assert isinstance(profile["description"], str) and profile["description"].strip(), profile_name
        oids = profile["oids"]
        assert 1 <= len(oids) <= 20, profile_name
        assert all({"label", "oid", "mode", "unit"} <= set(item) for item in oids), profile_name
        assert len({item["label"] for item in oids}) == len(oids), profile_name
        for item in oids:
            assert OID_RE.fullmatch(item["oid"]), (profile_name, item)
            arcs = [int(arc) for arc in item["oid"].lstrip(".").split(".")]
            assert arcs[0] in (0, 1, 2), (profile_name, item)
            assert arcs[1] <= 39 if arcs[0] < 2 else True, (profile_name, item)
            assert item["mode"] in {"get", "walk"}, (profile_name, item)
            if profile_name in NEW_PROFILE_NAMES and item["mode"] == "get":
                assert item["oid"].endswith(".0"), (profile_name, item)


def test_builtin_profiles_pass_the_same_oid_normalizer_used_by_custom_mibs():
    for profile_name, profile in telemetry.BUILTIN_MIB_TEMPLATES.items():
        normalized = telemetry.normalize_mib_oids(profile["oids"])
        assert len(normalized) == len(profile["oids"]), profile_name
        assert all(item["mode"] in {"get", "walk"} for item in normalized), profile_name
        assert [item["oid"] for item in normalized] == [item["oid"] for item in profile["oids"]], profile_name
