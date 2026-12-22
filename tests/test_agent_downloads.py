# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

import agent_downloads
from agent_downloads import available_agent_assets, build_agent_bundle, render_agent_downloads_ui


def _write_asset(dist: Path, name: str = "synapse-agent-linux-amd64", content: bytes = b"binary"):
    dist.mkdir(parents=True, exist_ok=True)
    (dist / name).write_bytes(content)
    asset = {
        "os": "linux",
        "arch": "amd64",
        "name": name,
        "size": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
    }
    manifest = {"version": "1.0.5", "assets": [asset]}
    (dist / "release-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return asset, {"available": True, "version": "1.0.5", "assets": [asset]}


def _write_bundle_sources(root: Path):
    installer = root / "synapse-agent/scripts/install_linux.sh"
    installer.parent.mkdir(parents=True, exist_ok=True)
    installer.write_text("#!/bin/sh\necho install\n", encoding="utf-8")
    systemd = installer.parent / "systemd/SynapseAgent.service"
    systemd.parent.mkdir(parents=True, exist_ok=True)
    systemd.write_text("[Service]\nExecStart=/usr/local/bin/synapse-agent run\n", encoding="utf-8")


def test_linux_bundle_contains_verified_binary_installer_and_systemd_unit(tmp_path):
    dist = tmp_path / "dist"
    project = tmp_path / "project"
    asset, release = _write_asset(dist)
    _write_bundle_sources(project)

    content = build_agent_bundle(asset, release, dist_dir=dist, project_root=project)
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        names = set(archive.namelist())
        assert names == {
            "synapse-agent-linux-amd64",
            "install_linux.sh",
            "systemd/SynapseAgent.service",
            "README.md",
            "release-asset.json",
        }
        assert archive.read("synapse-agent-linux-amd64") == b"binary"
        assert b"44" not in archive.read("README.md")  # No unrelated UI geometry in agent docs.
        metadata = json.loads(archive.read("release-asset.json"))
        assert metadata["sha256"] == asset["sha256"]
        assert "sudo ./install_linux.sh ./synapse-agent-linux-amd64" in archive.read("README.md").decode()


def test_bundle_rejects_asset_not_in_validated_release_and_post_validation_tamper(tmp_path):
    dist = tmp_path / "dist"
    project = tmp_path / "project"
    asset, release = _write_asset(dist)
    _write_bundle_sources(project)
    with pytest.raises(ValueError, match="inválido"):
        build_agent_bundle({**asset, "name": "../../secret"}, release, dist_dir=dist, project_root=project)

    (dist / asset["name"]).write_bytes(b"tampered")
    with pytest.raises(ValueError, match="mudou após a validação"):
        build_agent_bundle(asset, release, dist_dir=dist, project_root=project)


def test_release_picker_hides_assets_until_manifest_and_binary_are_valid(tmp_path):
    dist = tmp_path / "dist"
    assert available_agent_assets(dist)["available"] is False
    asset, _ = _write_asset(dist)
    release = available_agent_assets(dist)
    assert release["available"] is True
    assert [item["name"] for item in release["assets"]] == [asset["name"]]
    (dist / asset["name"]).write_bytes(b"changed")
    assert available_agent_assets(dist)["available"] is False


def test_release_manifest_rejects_linux_freebsd_cross_label(tmp_path):
    dist = tmp_path / "dist"
    name = "synapse-agent-freebsd-amd64"
    asset, _ = _write_asset(dist, name=name)
    asset["os"] = "linux"
    (dist / "release-manifest.json").write_text(
        json.dumps({"version": "1.0.5", "assets": [asset]}), encoding="utf-8"
    )

    release = available_agent_assets(dist)
    assert release["available"] is False
    with pytest.raises(ValueError, match="não corresponde ao sistema operacional"):
        build_agent_bundle(asset, {"available": True, "version": "1.0.5", "assets": [asset]}, dist_dir=dist)


@pytest.mark.parametrize(
    ("goos", "arch", "name"),
    [
        ("linux", "amd64", "synapse-agent-linux-amd64"),
        ("linux", "arm64", "synapse-agent-linux-arm64"),
        ("freebsd", "amd64", "synapse-agent-freebsd-amd64"),
        ("freebsd", "arm64", "synapse-agent-freebsd-arm64"),
        ("openbsd", "amd64", "synapse-agent-openbsd-amd64"),
        ("windows", "amd64", "synapse-agent-windows-amd64.exe"),
        ("windows", "arm64", "synapse-agent-windows-arm64.exe"),
        ("darwin", "amd64", "synapse-agent-darwin-amd64"),
        ("darwin", "arm64", "synapse-agent-darwin-arm64"),
    ],
)
def test_canonical_asset_name_is_unique_per_platform(goos, arch, name):
    from agent_release import expected_agent_asset_name

    assert expected_agent_asset_name(goos, arch) == name


def test_agent_download_page_has_independent_direct_buttons(monkeypatch):
    assets = [
        {"os": "linux", "arch": "amd64", "name": "synapse-agent-linux-amd64", "size": 100, "sha256": "a" * 64},
        {"os": "windows", "arch": "arm64", "name": "synapse-agent-windows-arm64.exe", "size": 200, "sha256": "b" * 64},
    ]
    release = {"available": True, "version": "1.2.1", "assets": assets}
    built = []

    def build_one(asset, selected_release):
        assert selected_release is release
        built.append((asset["os"], asset["arch"]))
        return f"{asset['os']}/{asset['arch']}".encode()

    monkeypatch.setattr(agent_downloads, "available_agent_assets", lambda: release)
    monkeypatch.setattr(agent_downloads, "build_agent_bundle", build_one)

    class FakeColumn:
        def __init__(self, parent):
            self.parent = parent

        def download_button(self, label, **kwargs):
            self.parent.buttons.append({"label": label, **kwargs})

    class FakeStreamlit:
        def __init__(self):
            self.buttons = []
            self.columns_created = 0

        def subheader(self, *_args, **_kwargs):
            pass

        def caption(self, *_args, **_kwargs):
            pass

        def error(self, message):
            pytest.fail(f"unexpected download error: {message}")

        def info(self, *_args, **_kwargs):
            pass

        def columns(self, count):
            self.columns_created = count
            return [FakeColumn(self) for _ in range(count)]

        def selectbox(self, *_args, **_kwargs):
            pytest.fail("agent downloads must not depend on a shared selectbox")

    fake_st = FakeStreamlit()
    render_agent_downloads_ui(fake_st)

    assert fake_st.columns_created == 3
    assert len(fake_st.buttons) == len(assets) == len(built)
    by_filename = {button["file_name"]: button for button in fake_st.buttons}
    linux = by_filename["synapse-agent-linux-amd64-1.2.1.zip"]
    windows = by_filename["synapse-agent-windows-arm64-1.2.1.zip"]
    assert linux["data"] == b"linux/amd64"
    assert windows["data"] == b"windows/arm64"
    assert "Linux amd64" in linux["label"]
    assert "Windows arm64" in windows["label"]
    assert linux["key"] == "monitoring_agent_download_linux_amd64"
    assert windows["key"] == "monitoring_agent_download_windows_arm64"
    assert linux["key"] != windows["key"]
