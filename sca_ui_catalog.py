# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""SCA — abas de perfis, catálogos versionados, conformidade CIS Controls v8 e vulnerabilidades."""

from __future__ import annotations

import json
from typing import Any

import sca_catalog as catalog
import sca_catalog_store as store
import sca_vuln
import security_sca as sca
from sca_ui import _actor, _fmt, _machine_choices, _safe_audit, _short_stamp, _stamp_now

OS_LABELS = {"linux": "Linux", "windows": "Windows"}
FAMILY_LABELS = {
    "cis": "CIS Benchmark", "ssg": "SCAP Security Guide", "stig": "DISA STIG",
    "hardeningkitty": "HardeningKitty", "baseline": "Microsoft Baseline", "custom": "Personalizado",
}
CATEGORY_CHOICES = [(key, catalog.CATEGORY_LABELS[key]) for key in catalog.CATEGORY_KEYS]
RULE_SECONDS = {"linux": 0.021, "windows": 0.06}  # medição de referência do coletor embutido


def _save_settings(st, db_ctx, get_fernet, changes: dict[str, Any], *, user, audit_event,
                   action: str = "UPDATE_SCA_SETTINGS") -> dict[str, Any]:
    with db_ctx() as conn:
        current = sca.load_sca_settings(conn, get_fernet())
        merged = {**current, **changes}
        saved = sca.store_sca_settings(conn, get_fernet(), merged, actor=_actor(user))
    _safe_audit(audit_event, action, "integration_settings", sca.SCA_SETTING_KEY, {
        key: value for key, value in changes.items() if key not in ("last_feed_check",)})
    st.success("Configuração salva. Os agentes recebem a mudança na próxima telemetria.")
    st.rerun()
    return saved


def available_profiles(conn: Any) -> list[dict[str, Any]]:
    """Perfis conhecidos (versão ativa). Usa o banco; se vazio, os embutidos."""
    try:
        profiles = store.list_profiles(conn)
    except Exception:
        profiles = []
    if profiles:
        return profiles
    result = []
    for name in catalog.all_profiles():
        try:
            doc = catalog.load_sca_profile(name)
        except (ValueError, json.JSONDecodeError):
            continue
        result.append({**doc, "status": "active", "checksum": catalog.profile_checksum(doc), "origin": "builtin",
                       "changelog": {}, "approved_by": "", "approved_at": "", "created_at": "", "created_by": ""})
    return result


def selected_profiles(settings: dict[str, Any], profiles: list[dict[str, Any]], os_key: str | None = None,
                      category: str | None = None) -> list[dict[str, Any]]:
    """Perfis que serão enviados (replica security_sca.effective_profiles sem banco)."""
    selection = settings.get("profiles") or {}
    if not selection:
        chosen = []
        for key in ("linux", "windows"):
            name = catalog.profile_for_os(key)
            match = next((p for p in profiles if p["profile"] == name), None)
            if match:
                chosen.append(match)
        return [p for p in chosen if os_key is None or p["os"] == os_key]
    chosen = []
    for profile in profiles:
        entry = selection.get(profile["profile"])
        if not entry or not entry.get("enabled", True) or profile.get("status", "active") != "active":
            continue
        if os_key and profile["os"] != os_key:
            continue
        categories = entry.get("categories") or profile.get("categories") or []
        if category and categories and "other" not in categories and len(categories) < len(catalog.CATEGORY_KEYS) - 1 \
                and category not in categories:
            continue
        chosen.append(profile)
    return chosen


def cost_label(profiles: list[dict[str, Any]], runs_per_day: int) -> str:
    seconds = sum(len(p.get("rules") or []) * RULE_SECONDS.get(p["os"], 0.03) for p in profiles)
    daily = seconds * max(1, int(runs_per_day))
    rules = sum(len(p.get("rules") or []) for p in profiles)
    return f"{rules} regras · ~{seconds:.1f} s por avaliação · ~{daily:.0f} s de CPU/dia por máquina"


# --------------------------------------------------------------------------- aba perfis


def render_profiles_tab(st, *, db_ctx, get_fernet, settings, user, audit_event, is_admin: bool) -> None:
    st.caption(
        "Escolha quais catálogos cada máquina avalia, conforme o sistema operacional e o **Tipo** cadastrado "
        "em Máquinas (Servidor, Desktop, Notebook, Firewall/Roteador, NAS/Storage, Máquina virtual, Outro). "
        "Sem nenhum perfil selecionado, vale o padrão histórico: CIS Benchmark Nível 1 do sistema operacional."
    )
    try:
        with db_ctx() as conn:
            profiles = available_profiles(conn)
    except Exception as exc:
        st.error(f"Não foi possível ler o catálogo: {exc}")
        return
    profiles = [p for p in profiles if p.get("status", "active") == "active"]
    chosen = selected_profiles(settings, profiles)
    legacy = not settings.get("profiles")
    st.info(("Modo padrão (CIS Nível 1 por sistema operacional). " if legacy else "Seleção personalizada. ")
            + cost_label(chosen, int(settings["runs_per_day"])))
    if not is_admin:
        rows = [{"Rótulo": catalog.profile_label(p), "Perfil": p["profile"], "Sistema": OS_LABELS.get(p["os"], p["os"]),
                 "Família": FAMILY_LABELS.get(p.get("family", "custom"), p.get("family")),
                 "Categorias": ", ".join(catalog.CATEGORY_LABELS.get(c, c) for c in p.get("categories") or []),
                 "Regras": len(p.get("rules") or []), "Versão": p.get("version")} for p in chosen]
        st.dataframe(rows, width="stretch", hide_index=True)
        return
    new_selection: dict[str, dict[str, Any]] = {}
    for os_key in ("linux", "windows"):
        os_profiles = [p for p in profiles if p["os"] == os_key]
        if not os_profiles:
            continue
        st.markdown(f"**{OS_LABELS[os_key]}**")
        for profile in sorted(os_profiles, key=lambda p: (p.get("family", "custom") != "cis", p["profile"])):
            entry = (settings.get("profiles") or {}).get(profile["profile"]) or {}
            active_now = (True if legacy and profile["profile"] == catalog.profile_for_os(os_key)
                          else (bool(entry.get("enabled")) if entry else False))
            allowed = list(profile.get("categories") or catalog.CATEGORY_KEYS)
            default_cats = [c for c in (entry.get("categories") or allowed) if c in allowed]
            with st.expander(
                f"{'●' if active_now else '○'} {catalog.profile_label(profile)} · {profile['profile']} · "
                f"{len(profile.get('rules') or [])} regras · v{profile.get('version')}",
                expanded=False,
            ):
                st.caption(f"{FAMILY_LABELS.get(profile.get('family', 'custom'), profile.get('family'))} · "
                           f"{profile.get('benchmark') or '—'}"
                           + (f" · upstream {profile.get('upstream_version')}" if profile.get("upstream_version") else ""))
                if profile.get("description"):
                    st.caption(profile["description"])
                c1, c2 = st.columns([1, 3], vertical_alignment="bottom")
                enabled = c1.toggle("Ativar este perfil", value=active_now, key=f"sca_prof_on_{profile['profile']}")
                cats = c2.multiselect(
                    "Aplicar às categorias de máquina", [key for key, _ in CATEGORY_CHOICES], default=default_cats,
                    format_func=lambda c: catalog.CATEGORY_LABELS[c], key=f"sca_prof_cat_{profile['profile']}",
                    disabled=not enabled,
                    help="Vazio = categorias do catálogo. Use para, por exemplo, aplicar o perfil de servidor só a Servidor e NAS.", persist_state="page",
                )
                if enabled:
                    new_selection[profile["profile"]] = {"enabled": True, "categories": cats}
    c1, c2, _gap = st.columns([1.3, 1.6, 2], vertical_alignment="bottom")
    save = c1.button("Salvar perfis", type="primary", key="sca_prof_save", width="content")
    reset = c2.button("Voltar ao padrão (CIS Nível 1)", key="sca_prof_reset", width="content")
    if save:
        preview = selected_profiles({**settings, "profiles": new_selection}, profiles)
        if not preview:
            st.error("Selecione ao menos um perfil compatível com máquinas monitoradas.")
            return
        _save_settings(st, db_ctx, get_fernet, {"profiles": new_selection}, user=user, audit_event=audit_event,
                       action="UPDATE_SCA_PROFILES")
    if reset:
        _save_settings(st, db_ctx, get_fernet, {"profiles": {}}, user=user, audit_event=audit_event,
                       action="RESET_SCA_PROFILES")


# --------------------------------------------------------------------------- aba catálogos


def _changelog_table(st, changelog: dict[str, Any]) -> None:
    summary = changelog.get("summary") or {}
    st.caption(f"Base: versão {changelog.get('base_version') or '—'} · regras: {summary.get('rules', '—')} · "
               f"novas {summary.get('added', 0)} · removidas {summary.get('removed', 0)} · alteradas {summary.get('changed', 0)}")
    rows = []
    for item in changelog.get("added") or []:
        rows.append({"Mudança": "Nova", "Regra": item["id"], "Título": item.get("title"), "Severidade": item.get("severity"), "Detalhe": ""})
    for item in changelog.get("removed") or []:
        rows.append({"Mudança": "Removida", "Regra": item["id"], "Título": item.get("title"), "Severidade": item.get("severity"), "Detalhe": ""})
    for item in changelog.get("changed") or []:
        detail = "; ".join(
            f"{field}: {item.get('before', {}).get(field)!s} → {item.get('after', {}).get(field)!s}"[:80]
            for field in item.get("fields") or []
        )
        rows.append({"Mudança": "Alterada", "Regra": item["id"], "Título": item.get("title"),
                     "Severidade": item.get("after", {}).get("severity"), "Detalhe": detail})
    if rows:
        st.dataframe(rows[:200], width="stretch", hide_index=True)


def render_catalog_tab(st, *, db_ctx, get_fernet, settings, user, audit_event, is_admin: bool) -> None:
    actor = _actor(user)
    try:
        with db_ctx() as conn:
            pending = store.pending_profiles(conn) if is_admin else []
            profiles = available_profiles(conn)
            events = store.catalog_events(conn, 20) if is_admin else []
    except Exception as exc:
        st.error(f"Não foi possível ler o catálogo versionado: {exc}")
        return
    st.caption(
        "Cada perfil tem versões e changelog. As regras CIS dos repositórios oficiais permitidos são atualizadas "
        "automaticamente e aplicadas às verificações; bundles externos continuam sujeitos à política de aprovação."
    )
    if is_admin and pending:
        st.markdown(f"**Atualizações pendentes de aprovação ({len(pending)})**")
        for item in pending:
            with st.expander(f"{item['profile']} · v{item['version']} · {item['origin']} · {len(item['rules'])} regras", expanded=True):
                st.caption(f"{item.get('benchmark') or '—'}" + (f" · origem: {item['origin_ref']}" if item.get("origin_ref") else "")
                           + f" · recebido em {_fmt(item.get('created_at'))}")
                _changelog_table(st, item.get("changelog") or {})
                c1, c2, _gap = st.columns([1.3, 1.3, 3], vertical_alignment="bottom")
                if c1.button("Aprovar e ativar", type="primary", key=f"sca_cat_ok_{item['profile']}_{item['version']}", width="content"):
                    with db_ctx() as conn:
                        store.approve_profile(conn, item["profile"], item["version"], actor=actor)
                    _safe_audit(audit_event, "APPROVE_SCA_CATALOG", "sca_catalog_profiles", item["profile"],
                                {"version": item["version"]})
                    st.success("Versão ativada. As máquinas recebem a nova política na próxima telemetria.")
                    st.rerun()
                if c2.button("Rejeitar", key=f"sca_cat_no_{item['profile']}_{item['version']}", width="content"):
                    with db_ctx() as conn:
                        try:
                            store.reject_profile(conn, item["profile"], item["version"], actor=actor)
                        except ValueError as exc:
                            st.error(str(exc))
                            return
                    _safe_audit(audit_event, "REJECT_SCA_CATALOG", "sca_catalog_profiles", item["profile"],
                                {"version": item["version"]})
                    st.warning("Versão rejeitada. A versão ativa continua em uso.")
                    st.rerun()
    elif is_admin:
        st.success("Nenhuma atualização de catálogo pendente.")
    rows = [{
        "Perfil": p["profile"], "Rótulo": catalog.profile_label(p), "Sistema": OS_LABELS.get(p["os"], p["os"]),
        "Família": FAMILY_LABELS.get(p.get("family", "custom"), p.get("family")), "Versão": p.get("version"),
        "Regras": len(p.get("rules") or []), "Origem": p.get("origin"), "Aprovada por": p.get("approved_by") or "—",
        "Aprovada em": _fmt(p.get("approved_at")),
    } for p in sorted(profiles, key=lambda p: p["profile"])]
    st.dataframe(rows, width="stretch", hide_index=True)
    if not is_admin:
        return

    if is_admin:
        names = {p["profile"]: f"{p['profile']} · v{p.get('version')}" for p in profiles}
        if names:
            col_sel, col_ver, col_btn = st.columns([2, 1.4, 1.2], vertical_alignment="bottom")
            chosen = col_sel.selectbox("Histórico de versões do perfil", list(names), format_func=lambda n: names[n],
                                       key="sca_cat_hist_profile", persist_state="page")
            with db_ctx() as conn:
                versions = store.profile_versions(conn, chosen, 30)
            options = {int(v["version"]): f"v{v['version']} · {v['status']} · {len(v['rules'])} regras · {_fmt(v['created_at'])}"
                       for v in versions}
            version = col_ver.selectbox("Versão", list(options), format_func=lambda n: options[n], key=f"sca_cat_hist_v_{chosen}", persist_state="page")
            target = next(v for v in versions if int(v["version"]) == int(version))
            if target["status"] == "active":
                col_btn.button("Versão ativa", key=f"sca_cat_rollback_{chosen}", disabled=True, width="stretch")
            elif col_btn.button("Restaurar esta versão", key=f"sca_cat_rollback_{chosen}", width="stretch"):
                with db_ctx() as conn:
                    store.restore_version(conn, chosen, int(version), actor=actor)
                _safe_audit(audit_event, "ROLLBACK_SCA_CATALOG", "sca_catalog_profiles", chosen, {"version": int(version)})
                st.success("Versão restaurada.")
                st.rerun()
            with st.expander("Changelog desta versão", expanded=False):
                _changelog_table(st, target.get("changelog") or {})

    with st.expander("Importar catálogo (bundle JSON assinado)", expanded=False):
        st.caption(
            "Exporte o bundle de outra instalação (ou de um catálogo publicado). O servidor confere o SHA-256, a "
            "assinatura (HMAC-SHA256 da instalação de origem) e a estrutura de cada regra; nada de código é importado. "
            "Os perfis entram como pendentes para você aprovar."
        )
        upload = st.file_uploader("Arquivo do bundle (.json)", type=["json"], key="sca_cat_upload")
        auto_activate = st.checkbox("Ativar os perfis importados imediatamente (sem revisar o changelog)",
                                    key="sca_cat_upload_auto", persist_state="page")
        if upload is not None and st.button("Importar bundle", type="primary", key="sca_cat_import", width="content"):
            try:
                bundle = store.parse_bundle(upload.getvalue())
                with db_ctx() as conn:
                    results = store.import_bundle(conn, bundle, actor=actor, auto_approve=auto_activate,
                                                  origin="import", origin_ref=upload.name[:180])
            except (ValueError, json.JSONDecodeError) as exc:
                st.error(f"Bundle recusado: {exc}")
            else:
                try:
                    with db_ctx() as conn:
                        signed_here = store.verify_signature(store._signing_key(conn, get_fernet()), bundle,
                                                             str(bundle.get("signature") or ""))
                except Exception:
                    signed_here = False
                _safe_audit(audit_event, "IMPORT_SCA_CATALOG", "sca_catalog_profiles", bundle.get("sha256", "")[:64],
                            {"profiles": [r["profile"] for r in results], "auto": auto_activate, "signed_here": signed_here})
                st.success(f"{len(results)} perfil(is) importado(s) · SHA-256 {bundle.get('sha256')[:16]}… · "
                           f"assinatura {'desta instalação' if signed_here else 'de outra instalação'}: "
                           + ", ".join(f"{r['profile']} {r['status']}" for r in results))
                st.rerun()
    c_exp, _gap = st.columns([1.6, 4], vertical_alignment="bottom")
    if profiles:
        with db_ctx() as conn:
            bundle_text = store.export_bundle(conn, get_fernet(), None, actor=actor)
        c_exp.download_button("Exportar bundle (todos os perfis ativos)", bundle_text.encode("utf-8"),
                              file_name=f"synapse-sca-catalogo-{_stamp_now()[:10]}.json", mime="application/json",
                              key="sca_cat_export", width="stretch")

    with st.expander("Atualizações automáticas (feed HTTPS e fontes oficiais · consulta mensal)", expanded=False):
        st.caption(
            "**Consulta mensal (padrão):** o servidor verifica, uma vez por mês, cada URL de feed (somente HTTPS, "
            "destino público, máx. 4 MB), as fontes CIS declarativas permitidas e o feed CISA KEV (diário). "
            "Novas regras CIS passam por conversão local, validação, versionamento e aplicação automática; o agente "
            "recebe somente a política declarativa para checagem. Feeds/bundles importados mantêm a aprovação existente. "
            "OSV continua enriquecendo CVEs. Nenhuma atualização instala software, remedia ou executa comandos no cliente."
        )
        urls_text = st.text_area("URLs dos bundles (uma por linha, até 5)", value="\n".join(settings.get("feed_urls") or []),
                                 height=110, key="sca_feed_urls", persist_state="page")
        c1, c2, c3, c4 = st.columns(4)
        intervals = {"Mensal (recomendado)": 720, "Quinzenal": 360, "Semanal": 168, "Diária": 24}
        options = list(intervals)
        current = min(intervals, key=lambda name: abs(intervals[name] - int(settings["feed_check_hours"])))
        freq_label = c1.selectbox("Frequência da consulta de atualizações", options, index=options.index(current), key="sca_feed_freq",
                                  help="Padrão mensal. Vale para o feed de bundles e para a consulta às fontes oficiais (GitHub).", persist_state="page")
        hours = intervals[freq_label]
        auto_feed = c2.checkbox("Ativar automaticamente bundles assinados", value=bool(settings["auto_approve_feed"]), key="sca_feed_auto", persist_state="page")
        auto_builtin = c3.checkbox("Ativar novas versões embutidas no pacote sem aprovação", value=bool(settings["auto_approve_builtin"]), key="sca_feed_builtin", persist_state="page")
        auto_upstream = c4.checkbox("Atualizar e aplicar regras CIS oficiais automaticamente", value=bool(settings.get("auto_update_upstream", True)), key="sca_feed_upstream_auto", persist_state="page")
        c4, c5, _gap = st.columns([1.2, 1.4, 3], vertical_alignment="bottom")
        save_feed = c4.button("Salvar feed", type="primary", key="sca_feed_save", width="content")
        check_now = c5.button("Verificar agora", key="sca_feed_now", width="content")
        if save_feed or check_now:
            raw_urls = [line.strip() for line in urls_text.splitlines() if line.strip()][:sca._MAX_FEED_URLS]
            invalid = [url for url in raw_urls if not store.valid_feed_url(url)]
            if invalid:
                st.error("URLs inválidas (use https:// para destinos públicos): " + ", ".join(invalid[:3]))
                return
            changes = {"feed_urls": raw_urls, "feed_check_hours": int(hours), "auto_approve_feed": auto_feed,
                       "auto_approve_builtin": auto_builtin, "auto_update_upstream": auto_upstream}
            with db_ctx() as conn:
                saved = sca.store_sca_settings(conn, get_fernet(), {**settings, **changes}, actor=actor)
            _safe_audit(audit_event, "UPDATE_SCA_CATALOG_FEED", "integration_settings", sca.SCA_SETTING_KEY,
                        {"urls": len(raw_urls), "auto_feed": auto_feed})
            if check_now:
                try:
                    if raw_urls:
                        with db_ctx() as conn:
                            report = store.check_feeds(conn, get_fernet(), saved, actor=actor)
                        saved["last_feed_check"] = report["checked_at"]
                    else:
                        report = {"sources": [], "pending": 0}
                    with db_ctx() as conn:
                        upstream = store.check_upstream_updates(conn, actor=actor)
                    saved["last_upstream_check"] = upstream["checked_at"]
                    cis_update = None
                    kev_result = None
                    if auto_upstream:
                        import sca_upstream
                        with db_ctx() as conn:
                            cis_update = sca_upstream.refresh_profiles(conn, actor=actor)
                    import sca_kev
                    with db_ctx() as conn:
                        kev_result = sca_kev.refresh_kev_catalog(conn)
                    with db_ctx() as conn:
                        sca.store_sca_settings(conn, get_fernet(), saved, actor=actor)
                    ok_sources = sum(1 for entry in report["sources"] if entry.get("ok"))
                    extra = ""
                    if upstream.get("sources"):
                        extra = f" · {len(upstream.get('update_available') or [])} fonte(s) oficial(is) com versão nova"
                    cis_count = sum(1 for item in (cis_update or {}).get("profiles", []) if item.get("status") == "active")
                    kev_count = (kev_result or {}).get("entry_count", 0)
                    st.success(f"Verificação concluída: {ok_sources}/{len(report['sources'])} feed(s) ok · "
                               f"{report['pending']} pendente(s) · {cis_count} versão(ões) CIS aplicadas · CISA KEV: {kev_count} CVEs{extra}.")
                    if kev_result and not kev_result.get("ok"):
                        st.warning("CISA KEV não atualizou; o último snapshot válido foi mantido. " + str(kev_result.get("error") or "")[:200])
                except Exception as exc:
                    st.error(f"Falha ao verificar atualizações: {exc}")
            else:
                st.success("Feed salvo. O servidor verifica no próximo ciclo de manutenção.")
            st.rerun()
        stamps = []
        if settings.get("last_feed_check"):
            stamps.append(f"feed {_fmt(settings['last_feed_check'])}")
        if settings.get("last_upstream_check"):
            stamps.append(f"fontes oficiais {_fmt(settings['last_upstream_check'])}")
        if stamps:
            st.caption("Última consulta (hora do servidor): " + " · ".join(stamps) + ".")
        try:
            with db_ctx() as conn:
                upstream_report = store.last_upstream_report(conn)
        except Exception:
            upstream_report = None
        if upstream_report and upstream_report.get("update_available"):
            st.info("Fontes oficiais com versão mais nova que a do pacote: " + ", ".join(
                f"{entry.get('repo')} (atual {entry.get('latest')})" for entry in upstream_report["update_available"]))
            st.caption("As regras suportadas são convertidas e aplicadas automaticamente pelo ciclo de manutenção. "
                       "Versões e changelog ficam no histórico, com opção de rollback.")
        elif upstream_report:
            st.caption("Fontes oficiais consultadas na última verificação: os catálogos do pacote estão atualizados.")
    if events:
        with st.expander(f"Eventos recentes do catálogo ({len(events)})", expanded=False):
            st.dataframe([{
                "Data": _fmt(row["created_at"]), "Ação": row["action"], "Perfil": row["profile"],
                "Versão": row["version"], "Por": row["actor"] or "—", "Detalhe": row["detail_json"][:160],
            } for row in events], width="stretch", hide_index=True)


# --------------------------------------------------------------------------- aba conformidade


def _machine_id_by_label(db_ctx, allowed_client_ids) -> dict[int, str]:
    return _machine_choices(db_ctx, allowed_client_ids)


def render_compliance_tab(st, *, db_ctx, db_path, allowed_client_ids=None, is_admin: bool = False) -> None:
    from telemetry import open_telemetry_db

    st.caption(
        "Conformidade por subcontrole do **CIS Controls v8**, a partir dos itens avaliados na última coleta de cada máquina. "
        "O vínculo regra → controle é declarado no catálogo; quando ausente, usa-se uma referência aproximada por tema."
    )
    names = _machine_id_by_label(db_ctx, allowed_client_ids)
    if not names:
        st.info("Nenhuma máquina monitorada com agente.")
        return
    clients: dict[str, list[int]] = {}
    for mid, label in names.items():
        clients.setdefault(label.split(" · ")[0] if " · " in label else "—", []).append(mid)
    col1, col2 = st.columns([2, 2], vertical_alignment="bottom")
    client = col1.selectbox("Cliente", [None, *sorted(clients)], format_func=lambda c: c or "Todos os clientes", key="sca_comp_client", persist_state="page")
    machine_ids = sorted(clients.get(client, [])) if client else sorted(names)
    try:
        with open_telemetry_db(db_path) as tconn, db_ctx() as conn:
            rows = sca.sca_controls_report(tconn, conn, machine_ids)
    except Exception as exc:
        st.error(f"Não foi possível gerar o relatório de conformidade: {exc}")
        return
    if not rows:
        st.info("Nenhum resultado SCA disponível para as máquinas selecionadas.")
        return
    aggregate: dict[str, dict[str, Any]] = {}
    for row in rows:
        bucket = aggregate.setdefault(row["control"], {"control": row["control"], "control_name": row["control_name"],
                                                      "machines": set(), "ok": 0, "warn": 0, "crit": 0, "unknown": 0, "total": 0})
        bucket["machines"].add(row["machine_id"])
        for key in ("ok", "warn", "crit", "unknown", "total"):
            bucket[key] += int(row[key])
    table = []
    for bucket in sorted(aggregate.values(), key=lambda b: [int(x) for x in b["control"].split(".")]):
        score = int(round(100.0 * bucket["ok"] / bucket["total"])) if bucket["total"] else 0
        table.append({
            "Controle": bucket["control"], "Controle CIS v8": bucket["control_name"], "Máquinas": len(bucket["machines"]),
            "OK": bucket["ok"], "Alerta": bucket["warn"], "Crítico": bucket["crit"], "Não avaliado": bucket["unknown"],
            "Conformidade": score,
        })
    st.dataframe(table, width="stretch", hide_index=True,
                 column_config={"Conformidade": st.column_config.ProgressColumn("Conformidade", min_value=0, max_value=100, format="%d%%")})
    csv_lines = ["controle;controle_cis_v8;maquinas;ok;alerta;critico;nao_avaliado;conformidade_pct"]
    csv_lines += [f"{r['Controle']};{r['Controle CIS v8']};{r['Máquinas']};{r['OK']};{r['Alerta']};{r['Crítico']};"
                  f"{r['Não avaliado']};{r['Conformidade']}" for r in table]
    col2.download_button("Exportar CSV", "\ufeff" + "\n".join(csv_lines), file_name="conformidade-cis-controls-v8.csv",
                         mime="text/csv", key="sca_comp_csv", width="stretch")
    with st.expander(f"Detalhe por máquina × controle ({len(rows)})", expanded=False):
        st.dataframe([{
            "Máquina": names.get(row["machine_id"], f"ID {row['machine_id']}"), "Controle": row["control"],
            "Controle CIS v8": row["control_name"], "OK": row["ok"], "Alerta": row["warn"], "Crítico": row["crit"],
            "Não avaliado": row["unknown"], "Conformidade": row["score"],
        } for row in rows], width="stretch", hide_index=True)


# --------------------------------------------------------------------------- aba vulnerabilidades


def render_vuln_tab(st, *, db_ctx, db_path, get_fernet, settings, user, audit_event, is_admin: bool,
                    allowed_client_ids=None) -> None:
    from telemetry import open_telemetry_db
    import sca_kev

    st.caption(
        "O agente lista, somente leitura, os pacotes instalados (dpkg, rpm ou apk). O servidor compara o inventário "
        "com a base pública **OSV** (api.osv.dev) e monitora cada CVE como item `VULN [...] pacote`, com notificação e "
        "abertura/fechamento de chamados como os demais itens. Nada é instalado nas máquinas. Linux: Ubuntu, Debian, "
        "RHEL/Rocky/AlmaLinux e Alpine. Windows: não avaliado nesta versão."
    )
    try:
        with db_ctx() as conn:
            kev_status = sca_kev.kev_state(conn)
        if kev_status.get("last_success"):
            st.caption(f"Feed CISA KEV: {int(kev_status.get('entry_count') or 0):,} CVEs · última atualização {_fmt(kev_status['last_success'])}"
                       + (f" · erro recente: {kev_status['last_error']}" if kev_status.get("last_error") else ""))
        else:
            st.caption("Feed CISA KEV ainda não foi sincronizado; a atualização ocorre automaticamente a cada 24 horas.")
    except Exception:
        pass
    if is_admin:
        with st.form("sca_vuln_form"):
            c1, c2, c3 = st.columns(3)
            enabled = c1.toggle("Ativar inventário de vulnerabilidades", value=bool(settings["vuln_enabled"]), key="sca_vuln_on")
            vuln_frequency_options = [1, 2, 3, 4, 6]
            runs = c2.selectbox("Execuções por dia", vuln_frequency_options,
                                index=vuln_frequency_options.index(int(settings["vuln_runs_per_day"])),
                                format_func=lambda n: f"{n} vez(es) por dia · a cada {24 // int(n)} h",
                                key="sca_vuln_runs", persist_state="page")
            max_items = c3.number_input("CVEs monitoradas por máquina", min_value=5, max_value=200,
                                        value=int(settings["vuln_max_items"]), step=5, key="sca_vuln_max", persist_state="page")
            st.caption("Custo estimado: consulta em lote (~1 por pacote a cada 12 h no cache do servidor) e ~0,1 a 0,5 s de CPU "
                       "na máquina por coleta (listagem de pacotes).")
            st.caption("A janela horária define o horário preferido da primeira execução; as seguintes são espaçadas igualmente "
                       "e podem ocorrer fora dela.")
            saved = st.form_submit_button("Salvar configuração de vulnerabilidades", type="primary", width="content")
        if saved:
            _save_settings(st, db_ctx, get_fernet, {
                "vuln_enabled": enabled, "vuln_runs_per_day": int(runs), "vuln_max_items": int(max_items),
            }, user=user, audit_event=audit_event, action="UPDATE_SCA_VULN_SETTINGS")
    names = _machine_id_by_label(db_ctx, allowed_client_ids)
    if not names:
        st.info("Nenhuma máquina monitorada com agente.")
        return
    try:
        with open_telemetry_db(db_path) as tconn:
            runs = sca_vuln.vuln_latest_runs(tconn, sorted(names))
    except Exception as exc:
        st.error(f"Não foi possível ler o inventário: {exc}")
        return
    if not runs:
        st.info("Nenhum inventário recebido ainda (requer agente 1.4.1 ou superior com a verificação ativa).")
        return
    st.dataframe([{
        "Máquina": names.get(mid, f"ID {mid}"), "Distribuição": f"{row.get('distro')} {''}".strip(),
        "Base": row.get("ecosystem"), "Pacotes": int(row.get("package_count") or 0), "Avisos": int(row.get("vuln_count") or 0),
        "Crítico": int(row.get("crit_count") or 0), "Alto": int(row.get("high_count") or 0),
        "Médio": int(row.get("medium_count") or 0), "Baixo": int(row.get("low_count") or 0),
        "Coletado em": _fmt(row.get("received_at")),
        "Erro": (row.get("query_error") or row.get("agent_error") or "—")[:80],
    } for mid, row in sorted(runs.items(), key=lambda item: item[1].get("received_at") or "", reverse=True)],
        width="stretch", hide_index=True)
    with_machines = [mid for mid in sorted(runs) if mid in names]
    col_sel, _gap = st.columns([3, 3], vertical_alignment="bottom")
    chosen = col_sel.selectbox("Detalhar máquina", with_machines, format_func=lambda m: names.get(m, f"ID {m}"), key="sca_vuln_machine", persist_state="page")
    with open_telemetry_db(db_path) as tconn:
        overview = sca_vuln.vuln_machine_overview(tconn, int(chosen))
    render_vuln_machine_body(st, overview)


def render_vuln_machine_body(st, overview: dict[str, Any]) -> None:
    run = overview.get("last_run") or {}
    results = overview.get("results") or []
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Críticos", int(run.get("crit_count") or 0))
    c2.metric("Altos", int(run.get("high_count") or 0))
    c3.metric("Médios", int(run.get("medium_count") or 0))
    c4.metric("Baixos", int(run.get("low_count") or 0))
    if not results:
        st.success("Nenhuma vulnerabilidade conhecida no inventário atual.")
        return
    columns: dict[str, Any] = {}
    try:
        columns = {
            "Recomendação da solução": st.column_config.TextColumn("Recomendação da solução", width=340, help="Como corrigir a vulnerabilidade"),
            "Detalhe": st.column_config.TextColumn("Detalhe", width=240),
        }
    except Exception:
        columns = {}
    st.dataframe([{
        "Estado": row.get("status"), "Aviso": row.get("vuln_id"), "Pacote": row.get("package"),
        "Versão": row.get("package_version"), "Severidade": row.get("severity"),
        "Exploração conhecida (CISA KEV)": "Sim" if "CISA KEV" in str(row.get("summary") or "") else "Não",
        "CVSS": float(row.get("cvss") or 0), "Corrigido em": row.get("fixed_version") or "—",
        "Detalhe": row.get("summary"),
        "Recomendação da solução": (
            f"Atualizar o pacote {row.get('package')} para {row.get('fixed_version')} ou versão superior."
            if row.get("fixed_version")
            else f"Sem versão corrigida publicada: aplicar a mitigação indicada pelo fornecedor do {row.get('package')} e restringir o uso/exposição."
        ),
    } for row in results], width="stretch", hide_index=True, column_config=columns)


# --------------------------------------------------------------------------- painel da máquina (resumo)


def vuln_overview_for(db_path: Any, machine_id: int) -> dict[str, Any] | None:
    """Read-only: última varredura + CVEs da máquina; None quando não há inventário. Nunca levanta."""
    from telemetry import open_telemetry_db
    try:
        with open_telemetry_db(db_path) as tconn:
            overview = sca_vuln.vuln_machine_overview(tconn, int(machine_id))
    except Exception:
        return None
    return overview if overview.get("last_run") else None


def vuln_summary_caption(overview: dict[str, Any] | None) -> str:
    overview = overview or {}
    run = overview.get("last_run") or {}
    if not run:
        return "Nenhum inventário de vulnerabilidades recebido."
    return (f"{int(run.get('vuln_count') or 0)} aviso(s) em {int(run.get('package_count') or 0)} pacote(s) · "
            f"crítico {int(run.get('crit_count') or 0)} · alto {int(run.get('high_count') or 0)} · "
            f"coletado em {_short_stamp(run.get('received_at'))}")
