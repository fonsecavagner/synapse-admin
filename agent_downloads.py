# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Create downloadable, self-contained bundles for validated Synapse agent releases."""
from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from agent_release import DEFAULT_DIST_DIR, PROJECT_ROOT, expected_agent_asset_name, load_agent_release


_INSTALLER_PATHS = {
    "linux": ("synapse-agent/scripts/install_linux.sh", "install_linux.sh"),
    "darwin": ("synapse-agent/scripts/install_macos.sh", "install_macos.sh"),
    "windows": ("synapse-agent/scripts/install_windows.ps1", "install_windows.ps1"),
    "freebsd": ("synapse-agent/scripts/install_bsd.sh", "install_bsd.sh"),
    "openbsd": ("synapse-agent/scripts/install_bsd.sh", "install_bsd.sh"),
}
_OS_LABELS = {
    "linux": "Linux",
    "darwin": "macOS",
    "windows": "Windows",
    "freebsd": "FreeBSD",
    "openbsd": "OpenBSD",
}


def available_agent_assets(dist_dir: str | Path | None = None) -> dict[str, Any]:
    """Return only release assets accepted by the existing manifest/hash validator."""
    return load_agent_release(dist_dir or DEFAULT_DIST_DIR, verify_files=True)


def _read_validated_binary(asset: dict[str, Any], release: dict[str, Any], dist_dir: Path) -> bytes:
    name = str(asset.get("name", ""))
    if not name or Path(name).name != name or not re.fullmatch(r"[a-zA-Z0-9._-]+", name):
        raise ValueError("Nome do binário inválido no manifesto.")
    known = next((entry for entry in release.get("assets", [])
                  if entry.get("name") == name and entry.get("os") == asset.get("os")
                  and entry.get("arch") == asset.get("arch")
                  and entry.get("sha256") == asset.get("sha256")), None)
    if known is None:
        raise ValueError("O binário não pertence ao release validado.")
    path = (dist_dir.resolve() / name).resolve()
    if path.parent != dist_dir.resolve() or not path.is_file():
        raise ValueError("Arquivo de agente ausente ou fora da pasta de distribuição.")
    data = path.read_bytes()
    if len(data) != int(known.get("size", -1)) or hashlib.sha256(data).hexdigest() != known.get("sha256"):
        raise ValueError("O binário mudou após a validação do manifesto; recarregue a página.")
    return data


def build_agent_bundle(
    asset: dict[str, Any],
    release: dict[str, Any] | None = None,
    *,
    dist_dir: str | Path | None = None,
    project_root: str | Path | None = None,
) -> bytes:
    """Build one ZIP in memory; paths and files are selected from fixed allowlists."""
    root = Path(dist_dir or DEFAULT_DIST_DIR).resolve()
    source_root = Path(project_root or PROJECT_ROOT).resolve()
    release = release or available_agent_assets(root)
    goos = str(asset.get("os", ""))
    arch = str(asset.get("arch", ""))
    canonical_name = expected_agent_asset_name(goos, arch)
    if goos not in _INSTALLER_PATHS or not re.fullmatch(r"[a-z0-9]+", arch):
        raise ValueError("Não há instalador suportado para esta plataforma.")
    binary_name = str(asset.get("name", ""))
    if not binary_name or Path(binary_name).name != binary_name or not re.fullmatch(r"[a-zA-Z0-9._-]+", binary_name):
        raise ValueError("Nome do binário inválido no manifesto.")
    if binary_name != canonical_name:
        raise ValueError("Nome do binário não corresponde ao sistema operacional e arquitetura selecionados.")
    binary = _read_validated_binary(asset, release, root)
    installer_rel, installer_name = _INSTALLER_PATHS[goos]
    installer_path = (source_root / installer_rel).resolve()
    if installer_path.parent != (source_root / Path(installer_rel).parent).resolve() or not installer_path.is_file():
        raise FileNotFoundError(f"Instalador da plataforma não encontrado: {installer_name}")

    if goos == "linux":
        install_command = f"sudo ./{installer_name} ./{binary_name}"
        service_rel = "synapse-agent/scripts/systemd/SynapseAgent.service"
        service_path = (source_root / service_rel).resolve()
        if not service_path.is_file():
            raise FileNotFoundError("Unidade systemd SynapseAgent.service não encontrada.")
    elif goos == "darwin":
        install_command = f"sudo ./{installer_name} ./{binary_name}"
        service_path = None
    elif goos == "windows":
        install_command = f"powershell -ExecutionPolicy Bypass -File .\\{installer_name} -BinaryPath .\\{binary_name}"
        service_path = None
    else:
        install_command = f"sudo ./{installer_name} ./{binary_name}"
        service_path = None

    label = _OS_LABELS[goos]
    readme = (
        f"# Synapse Agent {release['version']} — {label} {arch}\n\n"
        "Este pacote contém o binário validado do agente e o instalador correspondente.\n\n"
        "## Instalação\n\n"
        "Extraia todos os arquivos do ZIP em um diretório local. Execute o instalador com os privilégios indicados; "
        "ele solicitará a URL do servidor, o token de pareamento e as opções necessárias. "
        "O token é lido interativamente e não deve ser compartilhado nem incluído em comandos ou logs.\n\n"
        f"Comando: `{install_command}`\n\n"
        "O instalador registra e inicia o serviço nativo do sistema operacional. Em Linux, a unidade "
        "`systemd/SynapseAgent.service` deste pacote é instalada como `/etc/systemd/system/SynapseAgent.service`. "
        "Nos demais sistemas, o próprio agente registra o serviço/daemon nativo durante a instalação.\n\n"
        "O instalador preserva a identidade, as chaves e a configuração existentes ao atualizar um agente; "
        "não execute em uma máquina diferente se houver um config.json já pareado.\n"
    )
    manifest_entry = {
        "release_version": release["version"],
        "os": goos,
        "arch": arch,
        "binary": binary_name,
        "sha256": asset["sha256"],
        "size": asset["size"],
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        archive.writestr(binary_name, binary)
        archive.write(installer_path, installer_name)
        if service_path is not None:
            archive.write(service_path, "systemd/SynapseAgent.service")
        archive.writestr("README.md", readme)
        archive.writestr("release-asset.json", json.dumps(manifest_entry, indent=2) + "\n")
    return output.getvalue()


def render_agent_downloads_ui(st: Any) -> None:
    """Render one direct download button for every validated agent asset."""
    release = available_agent_assets()
    st.subheader("Pacotes de agentes")
    if not release.get("available"):
        st.info("Nenhum agente compilado e validado foi encontrado em `synapse-agent/dist`.")
        return
    st.caption(
        f"Versão {release['version']}. A lista mostra apenas binários presentes e validados pelo manifesto "
        "SHA-256 da distribuição. Cada pacote contém o instalador correspondente; o Linux também inclui "
        "a unidade systemd, que o instalador coloca no diretório padrão do sistema."
    )
    assets = sorted(release["assets"], key=lambda item: (_OS_LABELS.get(item["os"], item["os"]), item["arch"]))
    columns = st.columns(3)
    for index, asset in enumerate(assets):
        os_name = str(asset["os"])
        arch = str(asset["arch"])
        label_os = _OS_LABELS.get(os_name, os_name)
        try:
            bundle = build_agent_bundle(asset, release)
        except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
            st.error(f"Não foi possível preparar o pacote {label_os} {arch}: {exc}")
            continue
        filename = f"synapse-agent-{os_name}-{arch}-{release['version']}.zip"
        columns[index % len(columns)].download_button(
            f"Baixar Synapse Agent · {label_os} {arch}",
            data=bundle,
            file_name=filename,
            mime="application/zip",
            key=f"monitoring_agent_download_{os_name}_{arch}",
            width="stretch",
        )
    st.caption("O arquivo é montado na memória a partir dos artefatos validados; nenhum arquivo arbitrário do servidor é exposto.")
