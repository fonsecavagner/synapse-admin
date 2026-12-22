# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""License catalog and public source repository link for Synapse Admin."""
from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
SOURCE_REPOSITORY_URL = "https://github.com/fonsecavagner/synapse-admin"


def license_catalog() -> list[tuple[str, Path]]:
    """Return the main license, third-party notices, and bundled license texts."""
    entries: list[tuple[str, Path]] = []
    for name, label in (
        ("LICENSE", "Licença principal · GNU AGPL-3.0"),
        ("THIRD_PARTY_NOTICES.md", "Avisos e dependências de terceiros"),
    ):
        path = PROJECT_ROOT / name
        if path.is_file() and not path.is_symlink():
            entries.append((label, path))

    third_party = PROJECT_ROOT / "THIRD_PARTY_LICENSES"
    if third_party.is_dir() and not third_party.is_symlink():
        for path in sorted(third_party.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            if "LICENSE" not in path.name.upper() and "NOTICE" not in path.name.upper():
                continue
            relative = path.relative_to(PROJECT_ROOT).as_posix()
            entries.append((relative, path))
    return entries


def render_source_offer(st, *, in_sidebar: bool = False) -> None:
    """Render license-reading controls and a direct link to the public source."""
    target = st.sidebar if in_sidebar else st
    target.markdown("**Software livre sob GNU AGPL-3.0**")
    target.caption("Consulte a licença principal e os avisos/licenças das dependências usadas pelo software.")
    target.link_button(
        "Código-fonte do Synapse Admin no GitHub",
        SOURCE_REPOSITORY_URL,
        help="Abre o repositório público oficial do projeto.",
    )
    target.markdown("[Texto integral da GNU AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.html)")

    if target.button("Ler licenças utilizadas pelo software", key="open_license_catalog"):
        st.session_state["show_license_catalog"] = not st.session_state.get("show_license_catalog", False)

    if st.session_state.get("show_license_catalog", False):
        catalog = license_catalog()
        if not catalog:
            target.warning("Não foram encontrados arquivos de licença nesta instalação.")
            return
        documents = dict(catalog)
        selected = target.selectbox("Documento de licença", list(documents), key="license_catalog_document")
        try:
            text = documents[selected].read_text(encoding="utf-8", errors="replace")
        except OSError:
            target.error("Não foi possível ler este arquivo de licença.")
        else:
            target.code(text, language="text", wrap_lines=True)
