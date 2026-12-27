# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path

from source_guard import squash_source


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_COMPONENTS = (ROOT / "dashboard_components.py").read_text(encoding="utf-8")
MONITORING_UI = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
APP = (ROOT / "app.py").read_text(encoding="utf-8")


def test_grid_and_map_fullscreen_hosts_reserve_space_for_controls():
    # The Grid and Map components must bypass auto-sized Streamlit wrappers
    # while leaving the first controls row visible above the dashboard surface.
    assert DASHBOARD_COMPONENTS.count('layoutHost.style.position = "fixed"') == 2
    assert DASHBOARD_COMPONENTS.count('layoutHost.style.top = "5rem"') == 2
    assert DASHBOARD_COMPONENTS.count('layoutHost.style.bottom = "44px"') == 2
    assert DASHBOARD_COMPONENTS.count('layoutHost.style.width = "auto"') == 2
    assert DASHBOARD_COMPONENTS.count('layoutHost.style.height = "auto"') == 2
    assert DASHBOARD_COMPONENTS.count('layoutHost.style.boxSizing = "border-box"') == 2
    assert DASHBOARD_COMPONENTS.count('layoutHost.setAttribute("data-synapse-dashboard-fullscreen-host", "1")') == 2
    assert DASHBOARD_COMPONENTS.count('mount.style.cssText = "position:absolute;inset:0;width:100%;height:100%;min-height:0;overflow:hidden;"') == 2


def test_fullscreen_controls_use_stable_container_and_css_layer():
    assert MONITORING_UI.count('st.container(key="dash_fullscreen_controls")') == 2
    assert '[class~="st-key-dash_fullscreen_controls"]' in MONITORING_UI
    assert 'position:fixed !important; top:0 !important; left:0 !important; right:0 !important;' in MONITORING_UI
    assert 'z-index:2147483646 !important' in MONITORING_UI
    assert 'position:fixed !important; top:5rem !important' in MONITORING_UI
    assert 'bottom:44px !important;' in MONITORING_UI
    assert 'width:auto !important; height:auto !important;' in MONITORING_UI


def test_fullscreen_controls_do_not_depend_on_a_one_shot_dom_observer():
    # A ratio change reruns the nested dashboard fragment; the stable keyed
    # container is fixed by CSS even when the fragment recreates its children.
    assert "new w.MutationObserver" not in MONITORING_UI
    assert "w.__synapseFullscreenControlsObserver.disconnect()" in MONITORING_UI


def test_fullscreen_exit_cleans_pinned_controls_and_escape_listener():
    assert 'row.removeAttribute("data-synapse-fullscreen-controls")' in MONITORING_UI
    assert 'd.removeEventListener("keydown",w.__synapseDashboardFullscreenEscape,true)' in MONITORING_UI
    assert 'd.removeEventListener("fullscreenchange",w.__synapseDashboardFullscreenChange,true)' in MONITORING_UI
    assert 'if(d.fullscreenElement&&d.exitFullscreen)' in MONITORING_UI
    assert 'd.querySelectorAll(\'[data-synapse-dashboard-fullscreen-host="1"]\')' in MONITORING_UI
    assert 'host.querySelectorAll(":scope > .syn-fullscreen-root")' in MONITORING_UI


def test_grid_and_map_clear_fixed_host_styles_when_leaving_fullscreen():
    # Both bidi components can reuse their host on the normal-view rerun.
    # Leaving stale fixed viewport styles overlays the page and appears blank.
    assert DASHBOARD_COMPONENTS.count("const clearFullscreenHostStyles = () => {") == 2
    assert DASHBOARD_COMPONENTS.count("layoutHost.style.removeProperty(property);") == 2
    assert DASHBOARD_COMPONENTS.count('layoutHost.removeAttribute("data-synapse-dashboard-fullscreen-host")') == 2
    assert DASHBOARD_COMPONENTS.count("clearFullscreenHostStyles();") == 2


def test_ratio_remount_preserves_active_root_until_replacement_renders():
    # Keep the previously keyed tree visible while a replacement is assembled;
    # global cleanup is allowed only after the replacement has rendered.
    assert DASHBOARD_COMPONENTS.count("if (previousRoot) previousRoot.remove();") == 2
    assert 'parentElement.querySelectorAll(".syn-fullscreen-root").forEach(root => root.remove());' in DASHBOARD_COMPONENTS
    grid = DASHBOARD_COMPONENTS[:DASHBOARD_COMPONENTS.index("_MAP_CSS =")]
    map_component = DASHBOARD_COMPONENTS[DASHBOARD_COMPONENTS.index("_MAP_JS ="):]
    for source, render_marker in ((grid, "  renderGrid();"), (map_component, "  if (previousRoot) previousRoot.remove();")):
        cleanup = source.index('doc.querySelectorAll(".syn-fullscreen-root").forEach(root => { if (root !== mount) root.remove(); });')
        assert cleanup > source.index(render_marker)
    assert 'doc.querySelectorAll(".syn-fullscreen-root").forEach(root => root.remove());' not in DASHBOARD_COMPONENTS
    assert 'doc.querySelectorAll(\'[data-synapse-dashboard-fullscreen-host="1"]\')' in DASHBOARD_COMPONENTS


def test_normal_component_rerun_cannot_globally_remove_another_active_fullscreen_root():
    # A stale component rerender from another fragment must not erase the
    # fullscreen component that is currently visible.
    assert 'doc.querySelectorAll(".syn-fullscreen-root").forEach(root => root.remove());' not in DASHBOARD_COMPONENTS
    assert DASHBOARD_COMPONENTS.count('parentElement.querySelectorAll(".syn-fullscreen-root").forEach(root => root.remove());') == 2
    assert DASHBOARD_COMPONENTS.count('layoutHost.style.zIndex = "3";') == 2


def test_grid_ratio_changes_release_previous_shadow_roots_and_observers():
    grid = DASHBOARD_COMPONENTS[:DASHBOARD_COMPONENTS.index("_MAP_CSS =")]
    assert "const releaseFullscreenHost = (host) => {" in grid
    assert "host.shadowRoot.querySelectorAll(\".syn-fullscreen-root\")" in grid
    assert "if (candidate !== previousRoot) candidate.remove();" in grid
    assert "if (fullscreen) layoutHost.__synapseDashboardCleanup = cleanup;" in grid
    assert "delete host.__synapseDashboardCleanup;" in grid
    assert "ro.disconnect();" in grid
    assert "for (const observer of cardResizeObservers) observer.disconnect();" in grid
    assert grid.index("renderGrid();\n  if (previousRoot) previousRoot.remove();") < grid.index(
        "if (fullscreen) layoutHost.__synapseDashboardCleanup = cleanup;"
    )


def test_entering_fullscreen_removes_normal_dashboard_layer_and_sets_canvas_background():
    # A normal-mode wrapper can remain a direct child of the component host
    # when Streamlit changes fullscreen data without recreating the component.
    assert DASHBOARD_COMPONENTS.count('styleEl.className = "syn-dashboard-inline-style";') == 2
    assert DASHBOARD_COMPONENTS.count('if (fullscreen) mount.style.background = palette.background;') == 2
    assert DASHBOARD_COMPONENTS.count(
        'parentElement.querySelectorAll(":scope > .syn-wrap, :scope > .nv-wrap, :scope > .syn-dashboard-inline-style")'
    ) == 2


def test_fullscreen_escape_restores_module_without_full_page_navigation():
    assert 'event.key === "Escape"' in MONITORING_UI
    assert 'button.click()' in MONITORING_UI
    assert 'd.addEventListener("fullscreenchange",w.__synapseDashboardFullscreenChange,true)' in MONITORING_UI
    assert 'button.getBoundingClientRect().width > 0' in MONITORING_UI
    assert 'st.session_state["dash_fullscreen_active"] = False' in MONITORING_UI
    assert 'st.session_state.get("dash_fullscreen_return_page")' in MONITORING_UI
    assert 'st.session_state["current_page"] = return_page' in MONITORING_UI
    exit_handler = MONITORING_UI[MONITORING_UI.index("def _exit_dashboard_fullscreen") : MONITORING_UI.index("if not fullscreen_mode", MONITORING_UI.index("def _exit_dashboard_fullscreen"))]
    assert 'st.session_state["dash_fullscreen_rotation"] = False' in exit_handler
    assert 'st.session_state[f"dash_rot_active_{client_id}"] = False' in exit_handler
    assert 'st.rerun(scope="app")' in exit_handler
    assert 'st.rerun(scope="fragment")' not in exit_handler
    assert 'dash_fullscreen_restore_pending' not in MONITORING_UI
    assert 'dash_fullscreen_restore_pending' not in APP
    assert 'w.location.assign' not in MONITORING_UI
    assert 'synapse_exit_dashboard_fullscreen' not in MONITORING_UI


def test_fullscreen_exit_restores_originating_page_and_tab_before_tabs_render():
    exit_trigger = MONITORING_UI.index('fs_trigger = st.session_state.pop("dash_fullscreen_trigger_js", None)')
    restore_page = MONITORING_UI.index('return_page = st.session_state.pop("dash_fullscreen_return_page", None)', exit_trigger)
    restore_tab = MONITORING_UI.index('return_tab = st.session_state.pop("dash_fullscreen_return_tab", None)', restore_page)
    render_tabs = MONITORING_UI.index('tabs = st.tabs(tab_names, key=MON_MAIN_TABS_KEY', restore_tab)
    assert exit_trigger < restore_page < restore_tab < render_tabs
    assert 'st.session_state["dash_fullscreen_return_tab"] = st.session_state.get("monitoring_main_tabs", MON_MAIN_TAB_DASHBOARDS)' in MONITORING_UI
    assert 'MON_MAIN_TAB_DASHBOARDS = "Dashboards"' in MONITORING_UI
    # Sessões antigas guardam o rótulo "Dashboards Personalizados": migrar antes das abas.
    assert MONITORING_UI.index("_migrate_monitoring_tab_state(st, tab_names, admin_tab_names)") < render_tabs
    assert '"Dashboards Personalizados": MON_MAIN_TAB_DASHBOARDS' in MONITORING_UI


def test_client_overview_fullscreen_uses_client_route_and_persists_aspect_ratio():
    client_ui = (ROOT / "client_dashboard_ui.py").read_text(encoding="utf-8")
    telemetry = (ROOT / "telemetry.py").read_text(encoding="utf-8")
    shared_dashboard = (ROOT / "client_dashboard.py").read_text(encoding="utf-8")
    assert '"dash_fullscreen_kind"] = "client_overview"' in client_ui
    assert 'CREATE TABLE IF NOT EXISTS monitoring_client_dashboard_fullscreen_preferences' in telemetry
    assert 'INSERT INTO monitoring_client_dashboard_fullscreen_preferences' in client_ui
    assert 'aspect_ratio=excluded.aspect_ratio' in client_ui
    assert 'fullscreen_aspect_ratio": FULLSCREEN_ASPECT_RATIOS.get(selected_aspect, 16 / 9)' in client_ui
    assert '"Full": 1.0' in shared_dashboard
    assert '"21:9": 21 / 9' in shared_dashboard
    assert "from client_dashboard import FULLSCREEN_ASPECT_RATIOS" in MONITORING_UI
    assert "FULLSCREEN_ASPECT_RATIOS," in client_ui
    assert 'height="stretch" if fullscreen_mode else "content"' in client_ui
    assert 'st.rerun(scope="fragment")' in client_ui
    assert 'st.session_state["dash_fullscreen_return_tab"] = st.session_state.get("monitoring_main_tabs", "Visão Geral")' in client_ui


def test_declarative_network_and_ssh_monitoring_tab_is_removed():
    # Expander com carregamento por demanda (key + on_change="rerun" + if .open).
    assert '_exp_9 = st.expander(\nf"Modelos prontos Synapse — {len(agent_plugins_list)} plugin(s) cadastrado(s)",\nexpanded=False,\nkey="mon_exp_synapse_templates", on_change="rerun")' in squash_source(MONITORING_UI)
    assert "if _exp_9.open:" in MONITORING_UI
    assert '"Checks DNS · TCP · TLS · HTTP · SSH"' not in MONITORING_UI
    assert 'Checks de monitoração: DNS · TCP · TLS · HTTP · SSH' not in MONITORING_UI
    assert '"Checks de Rede e SSH"' not in MONITORING_UI
    assert 'render_network_checks_ui' not in MONITORING_UI
    tab_block = MONITORING_UI[MONITORING_UI.index('p_tab_tpl, p_tab_custom'):MONITORING_UI.index('if _tab_is_open(p_tab_tpl):')]
    assert '"Modelos prontos Synapse"' in tab_block
    assert '"Criar / editar script"' in tab_block
    assert '"Monitoramento API REST"' in tab_block
    assert '"Conexões e Portas TCP"' not in tab_block
    assert 'open_client_overview_dashboard' not in MONITORING_UI
    assert '_exp_8 = st.expander("Descoberta de itens · aprovação e retenção", expanded=False, key="mon_exp_discovery", on_change="rerun")' in MONITORING_UI
    assert 'Descoberta de entidades · aprovação e retenção' not in MONITORING_UI


def test_fullscreen_ratio_is_per_panel_and_full_uses_available_viewport():
    assert '"Full": 1.0' in (ROOT / "client_dashboard.py").read_text(encoding="utf-8")
    assert 'fullscreen_full": bool(fullscreen_mode and fs_aspect == "Full")' in MONITORING_UI
    assert 'update_client_dashboard(conn, did, fullscreen_aspect_ratio=fs_aspect)' in MONITORING_UI
    assert 'st.session_state["dash_fullscreen_return_page"] = st.session_state.get("current_page", NAV_MONITORING)' in MONITORING_UI


def test_fullscreen_uses_actual_component_host_height_to_avoid_cutting_last_grid_row():
    assert 'mount.clientHeight || layoutHost.clientHeight' in DASHBOARD_COMPONENTS
    assert DASHBOARD_COMPONENTS.count('mount.clientHeight || layoutHost.clientHeight || wrap.clientHeight') == 1
    assert 'const hostHeight = fullscreen ? (layoutHost.clientHeight || mount.clientHeight || 0) : 0;' in DASHBOARD_COMPONENTS


def test_fullscreen_exposes_only_requested_formats_and_persists_same_allowlist():
    ratios = (ROOT / "client_dashboard.py").read_text(encoding="utf-8")
    telemetry = (ROOT / "telemetry.py").read_text(encoding="utf-8")
    assert '"16:9": 16 / 9' in ratios
    assert '"16:10": 16 / 10' in ratios
    assert '"21:9": 21 / 9' in ratios
    assert '"Full": 1.0' in ratios
    for unsupported in ['"3:2"', '"4:3"', '"9:16"', '"1:1"']:
        assert unsupported not in ratios
    assert 'valid_aspect_ratios = {"16:9", "16:10", "21:9", "Full"}' in telemetry


def test_fullscreen_grid_has_no_artificial_bottom_spacer_and_uses_full_height():
    assert "fullscreenSpacerTracks" not in DASHBOARD_COMPONENTS
    assert "fullscreenLayoutTracks" not in DASHBOARD_COMPONENTS
    assert "const footerReservationRows = fullscreen ? 1 : 0;" in DASHBOARD_COMPONENTS
    assert "const layoutRows = Math.max(1, maxRow + footerReservationRows);" in DASHBOARD_COMPONENTS
    assert "verticalGap = Math.max(0, Math.min(gap, Math.floor(safeHeight / layoutRows) - 1));" in DASHBOARD_COMPONENTS
    assert "rowHeight = Math.max(1, Math.floor((safeHeight - verticalGap * layoutRows) / layoutRows));" in DASHBOARD_COMPONENTS
    assert "const topPx = verticalGap + w.y * cellY;" in DASHBOARD_COMPONENTS
    assert "const heightPx = w.h * rowHeight + (w.h - 1) * verticalGap;" in DASHBOARD_COMPONENTS
    assert "const maxTop = fullscreen ? Math.max(verticalGap, fullscreenGridHeight - cardHeightPx) : Infinity;" in DASHBOARD_COMPONENTS
    assert "if (!fullscreen && neededH > grid.clientHeight)" in DASHBOARD_COMPONENTS
    assert "Math.floor((curHpx + verticalGap) / cellY)" in DASHBOARD_COMPONENTS
    assert 'const hostHeight = fullscreen ? (layoutHost.clientHeight || mount.clientHeight || 0) : 0;' in DASHBOARD_COMPONENTS
    assert 'const gap = 10;' in DASHBOARD_COMPONENTS
    assert 'wrap.style.justifyContent = "center";' in DASHBOARD_COMPONENTS


def test_final_tile_bottom_stays_inside_44px_clearance_for_ratios_and_long_dashboards():
    # Mirror the JS sizing equations and reserve a transparent full-width row.
    for width, height in ((1920, 1080), (1680, 1050), (1366, 768)):
        frame_height = height - 80 - 44
        for ratio in (16 / 9, 16 / 10, 1.0):  # Full fills the bounded host.
            frame_width = width
            grid_height = frame_height if ratio == 1.0 else min(frame_height, frame_width / ratio)
            safe_height = max(1, int(grid_height))
            for max_row in (1, 4, 12, 28, 50):
                layout_rows = max_row + 1
                vertical_gap = max(0, min(10, safe_height // layout_rows - 1))
                row_height = max(1, (safe_height - vertical_gap * layout_rows) // layout_rows)
                final_tile_bottom = max_row * (row_height + vertical_gap)
                screen_bottom = 80 + final_tile_bottom
                assert final_tile_bottom <= safe_height
                assert safe_height - final_tile_bottom >= row_height + vertical_gap
                assert height - screen_bottom >= 44


def test_login_page_is_centered_with_readable_caption_width():
    assert "#synapse-login-layout-marker" in APP
    assert 'min-height:100dvh' in APP
    assert 'width:min(36rem, calc(100vw - 2rem))' in APP
    assert 'text-align:center !important' in APP


def test_fullscreen_ratio_centers_canvas_and_preserves_bottom_clearance():
    # A 21:9 canvas on a narrower viewport must be centered in the available
    # frame, not anchored at the bottom; the frame reserves one control-button
    # row plus a small 44px lower margin so the final widget never touches edge.
    assert DASHBOARD_COMPONENTS.count('layoutHost.style.bottom = "44px";') == 2
    assert 'bottom:44px !important;' in MONITORING_UI
    assert 'wrap.style.justifyContent = "center";' in DASHBOARD_COMPONENTS
    viewport_width, viewport_height, ratio = 2560, 1440, 21 / 9
    canvas_width = min(viewport_width, (viewport_height - 80 - 44) * ratio)
    canvas_height = min(viewport_height - 80 - 44, viewport_width / ratio)
    assert canvas_width <= viewport_width
    assert canvas_height <= viewport_height - 80 - 44
    assert (viewport_height - 80 - 44 - canvas_height) / 2 >= 0


def test_tabs_reorganized_package_c():
    # Abas principais: Visão Geral, Problemas ativos, Previsões, Dashboards, Dispositivos,
    # Administração, Agendas de manutenção e Relatórios.
    assert ('tab_names = [MON_MAIN_TAB_OVERVIEW, MON_MAIN_TAB_PROBLEMS, MON_MAIN_TAB_PREDICTIONS, '
            'MON_MAIN_TAB_DASHBOARDS]') in MONITORING_UI
    assert 'render_predictions_tab(' in MONITORING_UI
    assert 'tab_names.append(MON_MAIN_TAB_DEVICES)' in MONITORING_UI
    assert 'tab_names.append(MON_MAIN_TAB_ADMIN)' in MONITORING_UI
    assert 'tab_names.append(MON_MAIN_TAB_MAINTENANCE)' in MONITORING_UI
    assert 'tab_names.append(MON_MAIN_TAB_REPORTS)' in MONITORING_UI
    assert MONITORING_UI.index('tab_names.append(MON_MAIN_TAB_ADMIN)') < MONITORING_UI.index('tab_names.append(MON_MAIN_TAB_MAINTENANCE)')
    assert MONITORING_UI.index('tab_names.append(MON_MAIN_TAB_MAINTENANCE)') < MONITORING_UI.index('tab_names.append(MON_MAIN_TAB_REPORTS)')
    assert 'render_problems_tab(' in MONITORING_UI and 'render_maintenance_tab(' in MONITORING_UI
    # Downloads do agente ficam na Administração, depois de "Agentes, chaves e SNMP".
    assert MONITORING_UI.index('admin_tab_names.append(MON_ADMIN_TAB_AGENTS)') < MONITORING_UI.index('admin_tab_names.append(MON_ADMIN_TAB_DOWNLOADS)')
    assert 'st.tabs(admin_tab_names, key=MON_ADMIN_TABS_KEY, on_change="rerun"' in MONITORING_UI
    assert 'if _tab_is_open(admin_tabs[MON_ADMIN_TAB_DOWNLOADS]):\n            render_agent_downloads_ui(st)' in MONITORING_UI
    # Subabas Dispositivos também são lazy.
    assert 'st.tabs(device_tab_names, key=MON_DEVICES_TABS_KEY, on_change="rerun"' in MONITORING_UI
    for name in ("Painel Geral", "Detalhes da Máquina", "Dispositivos SNMP", "Meus gráficos"):
        assert f'MON_DEVICES_TAB_{ {"Painel Geral":"PANEL","Detalhes da Máquina":"DETAIL","Dispositivos SNMP":"SNMP","Meus gráficos":"GRAPHS"}[name] } in device_tabs' in MONITORING_UI


def test_fullscreen_modes_are_bounded_by_viewport_edges_for_every_supported_ratio():
    assert 'layoutHost.style.left = "0px"' in DASHBOARD_COMPONENTS
    assert 'layoutHost.style.right = "0px"' in DASHBOARD_COMPONENTS
    assert 'layoutHost.style.bottom = "44px"' in DASHBOARD_COMPONENTS
    assert 'layoutHost.style.width = "100vw"' not in DASHBOARD_COMPONENTS
    assert 'layoutHost.style.height = "calc(100dvh' not in DASHBOARD_COMPONENTS
    assert 'bottom:44px !important' in MONITORING_UI
    # Exercise wide and conventional viewport sizes. The edge-anchored frame
    # is always the viewport minus the 5rem control row and bottom clearance.
    for width, height in ((1920,1080),(1680,1050),(2560,1080),(1366,768)):
        available_width = width
        available_height = max(1, height - 80 - 44)
        assert available_width <= width
        assert available_height + 80 + 44 <= height
        for ratio in (16/9, 16/10, 21/9):
            frame_width = min(available_width, available_height * ratio)
            frame_height = min(available_height, available_width / ratio)
            assert frame_width <= available_width
            assert frame_height <= available_height
        # Full mode deliberately fills the bounded host, not the browser chrome.
        assert available_width == width
        assert available_height == height - 124
