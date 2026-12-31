import json
from pathlib import Path

import pytest

import sca_catalog


@pytest.mark.parametrize("name", ["cis-apache-httpd24-l1", "cis-nginx-l1"])
def test_builtin_web_cis_profiles_validate(name):
    profile = sca_catalog.load_sca_profile(name)
    assert profile["os"] == "linux"
    assert profile["categories"] == ["server"]
    assert profile["rules"]
    assert all(rule["kind"] == "web_config" for rule in profile["rules"])
    assert all(rule["cis"] for rule in profile["rules"])


def test_web_config_rejects_unapproved_paths_and_directives():
    for key, value in [("/tmp/evil", "off"), ("TraceEnable", "off")]:
        doc = {
            "profile": "test-web-profile", "os": "linux", "categories": ["server"],
            "rules": [{"id": "R1", "kind": "web_config", "args": {
                "product": "nginx", "services": ["nginx"], "dirs": ["/etc/nginx"],
                "keys": {key: [value]},
            }}],
        }
        if key.startswith("/"):
            doc["rules"][0]["args"]["dirs"] = [key]
            doc["rules"][0]["args"]["keys"] = {"server_tokens": ["off"]}
        with pytest.raises(ValueError):
            sca_catalog.validate_profile_doc(doc)


def test_nginx_profile_marks_stale_source_version_explicitly():
    doc = json.loads((Path(sca_catalog.SCA_DIR) / "cis-nginx-l1.json").read_text())
    assert "3.0.0" in doc["benchmark"]
    assert "3.1.0" in doc["description"]
    assert "não é cobertura completa" in " ".join(doc["limitations"]).lower()
