# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Bidirectional Streamlit v2 components for estilo Grade drag/resize dashboards and Mapa-style maps."""
from __future__ import annotations

import streamlit as st

_GRID_CSS = """
.syn-wrap { font-family: system-ui, -apple-system, sans-serif; box-sizing: border-box; width: 100%; }
.syn-toolbar { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:10px; flex-wrap:wrap; }
.syn-toolbar-actions { display:inline-flex; align-items:center; gap:8px; flex-wrap:wrap; }
.syn-btn { cursor:pointer; border-radius:8px; padding:6px 14px; font-weight:600; font-size:13px; border:1px solid transparent; transition:opacity .15s, transform .1s; }
.syn-btn:hover { opacity:0.92; }
.syn-btn:active { transform:scale(0.98); }
.syn-btn-ghost { background:transparent; }
.syn-grid { position:relative; width:100%; border-radius:10px; overflow:visible; user-select:none; -webkit-user-select:none; }
.syn-placeholder { position:absolute; box-sizing:border-box; border-radius:10px; pointer-events:none; z-index:5; transition:left .08s ease, top .08s ease, width .08s ease, height .08s ease; }
.syn-card { position:absolute; box-sizing:border-box; border-radius:10px; display:flex; flex-direction:column; overflow:hidden; transition:left .12s ease, top .12s ease, width .12s ease, height .12s ease, box-shadow .12s ease; z-index:10; }
.syn-card.editable { cursor:grab; touch-action:none; }
.syn-card.dragging { z-index:50; opacity:0.95; box-shadow:0 14px 32px rgba(0,0,0,0.48); transition:none !important; cursor:grabbing !important; }
.syn-card-head { display:flex; align-items:center; justify-content:space-between; padding:calc(7px * var(--syn-widget-scale, 1)) calc(10px * var(--syn-widget-scale, 1)); font-size:calc(13px * var(--syn-widget-scale, 1)); font-weight:600; gap:calc(6px * var(--syn-widget-scale, 1)); flex:0 0 auto; touch-action:none; }
.syn-card-head.draggable { cursor:grab; }
.syn-card.dragging .syn-card-head.draggable { cursor:grabbing; }
.syn-card-body { flex:1 1 auto; box-sizing:border-box; padding:calc(8px * var(--syn-widget-scale, 1)) calc(10px * var(--syn-widget-scale, 1)); overflow:hidden; display:flex; flex-direction:column; justify-content:center; align-items:stretch; min-height:0; min-width:0; }
.syn-card.editable .syn-card-body { pointer-events:none; }
.syn-resize { position:absolute; right:0; bottom:0; width:22px; height:22px; cursor:nwse-resize; display:flex; align-items:flex-end; justify-content:flex-end; padding:3px; opacity:0.85; touch-action:none; z-index:20; }
.syn-resize:hover { opacity:1; }
.syn-del { cursor:pointer; background:transparent; border:none; font-size:14px; line-height:1; padding:2px 6px; border-radius:4px; pointer-events:auto; }
.syn-del:hover { background:rgba(239,68,68,0.16); }
.syn-wrap :focus-visible, .nv-wrap :focus-visible { outline:3px solid #FBBF24 !important; outline-offset:3px !important; }
@media (prefers-reduced-motion: reduce) { .syn-wrap *, .nv-wrap *, .syn-wrap *::before, .nv-wrap *::before { scroll-behavior:auto !important; animation-duration:0.01ms !important; animation-iteration-count:1 !important; transition-duration:0.01ms !important; } }
.syn-pill { display:inline-flex; align-items:center; gap:calc(5px * var(--syn-widget-scale, 1)); padding:calc(3px * var(--syn-widget-scale, 1)) calc(9px * var(--syn-widget-scale, 1)); border-radius:999px; font-size:calc(11.5px * var(--syn-widget-scale, 1)); font-weight:600; margin:calc(2px * var(--syn-widget-scale, 1)); white-space:normal; overflow-wrap:anywhere; min-width:0; max-width:100%; box-sizing:border-box; }
.syn-dot { width:calc(8px * var(--syn-widget-scale, 1)); height:calc(8px * var(--syn-widget-scale, 1)); border-radius:50%; display:inline-block; flex:0 0 auto; }
.syn-hint { font-size:12px; opacity:0.85; }
.syn-dirty { font-size:11.5px; font-weight:700; padding:3px 8px; border-radius:999px; }
"""

_GRID_JS = r"""
const GRID_INLINE_CSS = `
.syn-wrap { font-family: system-ui, -apple-system, sans-serif; box-sizing: border-box; width: 100%; }
.syn-toolbar { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:10px; flex-wrap:wrap; }
.syn-toolbar-actions { display:inline-flex; align-items:center; gap:8px; flex-wrap:wrap; }
.syn-btn { cursor:pointer; border-radius:8px; padding:6px 14px; font-weight:600; font-size:13px; border:1px solid transparent; transition:opacity .15s, transform .1s; }
.syn-btn:hover { opacity:0.92; }
.syn-btn:active { transform:scale(0.98); }
.syn-btn-ghost { background:transparent; }
.syn-grid { position:relative; width:100%; border-radius:10px; overflow:visible; user-select:none; -webkit-user-select:none; }
.syn-placeholder { position:absolute; box-sizing:border-box; border-radius:10px; pointer-events:none; z-index:5; transition:left .08s ease, top .08s ease, width .08s ease, height .08s ease; }
.syn-card { position:absolute; box-sizing:border-box; border-radius:10px; display:flex; flex-direction:column; overflow:hidden; transition:left .12s ease, top .12s ease, width .12s ease, height .12s ease, box-shadow .12s ease; z-index:10; }
.syn-card.editable { cursor:grab; touch-action:none; }
.syn-card.dragging { z-index:50; opacity:0.95; box-shadow:0 14px 32px rgba(0,0,0,0.48); transition:none !important; cursor:grabbing !important; }
.syn-card-head { display:flex; align-items:center; justify-content:space-between; padding:calc(7px * var(--syn-widget-scale, 1)) calc(10px * var(--syn-widget-scale, 1)); font-size:calc(13px * var(--syn-widget-scale, 1)); font-weight:600; gap:calc(6px * var(--syn-widget-scale, 1)); flex:0 0 auto; touch-action:none; }
.syn-card-head.draggable { cursor:grab; }
.syn-card.dragging .syn-card-head.draggable { cursor:grabbing; }
.syn-card-body { flex:1 1 auto; box-sizing:border-box; padding:calc(8px * var(--syn-widget-scale, 1)) calc(10px * var(--syn-widget-scale, 1)); overflow:hidden; display:flex; flex-direction:column; justify-content:center; align-items:stretch; min-height:0; min-width:0; }
.syn-card.editable .syn-card-body { pointer-events:none; }
.syn-resize { position:absolute; right:0; bottom:0; width:22px; height:22px; cursor:nwse-resize; display:flex; align-items:flex-end; justify-content:flex-end; padding:3px; opacity:0.85; touch-action:none; z-index:20; }
.syn-resize:hover { opacity:1; }
.syn-del { cursor:pointer; background:transparent; border:none; font-size:14px; line-height:1; padding:2px 6px; border-radius:4px; pointer-events:auto; }
.syn-del:hover { background:rgba(239,68,68,0.16); }
.syn-wrap :focus-visible, .nv-wrap :focus-visible { outline:3px solid #FBBF24 !important; outline-offset:3px !important; }
@media (prefers-reduced-motion: reduce) { .syn-wrap *, .nv-wrap *, .syn-wrap *::before, .nv-wrap *::before { scroll-behavior:auto !important; animation-duration:0.01ms !important; animation-iteration-count:1 !important; transition-duration:0.01ms !important; } }
.syn-pill { display:inline-flex; align-items:center; gap:calc(5px * var(--syn-widget-scale, 1)); padding:calc(3px * var(--syn-widget-scale, 1)) calc(9px * var(--syn-widget-scale, 1)); border-radius:999px; font-size:calc(11.5px * var(--syn-widget-scale, 1)); font-weight:600; margin:calc(2px * var(--syn-widget-scale, 1)); white-space:normal; overflow-wrap:anywhere; min-width:0; max-width:100%; box-sizing:border-box; }
.syn-dot { width:calc(8px * var(--syn-widget-scale, 1)); height:calc(8px * var(--syn-widget-scale, 1)); border-radius:50%; display:inline-block; flex:0 0 auto; }
.syn-hint { font-size:12px; opacity:0.85; }
.syn-dirty { font-size:11.5px; font-weight:700; padding:3px 8px; border-radius:999px; }
`;

export default function(component) {
  const { data, parentElement, setTriggerValue } = component;
  const fullscreen = Boolean(data?.fullscreen);
  const fullscreenFull = Boolean(data?.fullscreen_full);
  if (!data) return;

  const previousRoot = fullscreen ? parentElement.querySelector(":scope > .syn-fullscreen-root") : null;
  const layoutHost = parentElement.host || parentElement.parentElement || parentElement;
  let mount = parentElement;
  const clearFullscreenHostStyles = () => {
    if (!layoutHost.style) return;
    for (const property of ["position", "left", "right", "top", "bottom", "width", "height", "min-height", "max-height", "box-sizing", "z-index", "overflow"]) {
      layoutHost.style.removeProperty(property);
    }
    layoutHost.removeAttribute("data-synapse-dashboard-fullscreen-host");
  };
  const releaseFullscreenHost = (host) => {
    if (!host) return;
    const cleanup = host.__synapseDashboardCleanup;
    if (typeof cleanup === "function") cleanup();
    delete host.__synapseDashboardCleanup;
    const root = host.__synapseDashboardRoot;
    if (root && root !== previousRoot) root.remove();
    // document queries do not cross ShadowRoot boundaries; clear orphan roots
    // from this host as a fallback without removing the active tree mid-render.
    if (host.shadowRoot) {
      host.shadowRoot.querySelectorAll(".syn-fullscreen-root").forEach(candidate => {
        if (candidate !== previousRoot) candidate.remove();
      });
    }
    delete host.__synapseDashboardRoot;
  };
  if (fullscreen) {
    // Do not depend on Streamlit's nested flex wrappers for fullscreen sizing:
    // an auto-sized ancestor can collapse during a rerun. Anchor the component
    // host to the viewport, leaving the control row visible above it.
    const doc = parentElement.ownerDocument || document;
    // Do not tear down another component's tree before this render succeeds.
    // Streamlit may briefly keep the previous keyed component mounted while a
    // fragment rerun creates the replacement.
    releaseFullscreenHost(layoutHost);
    if (layoutHost.style) {
      layoutHost.setAttribute("data-synapse-dashboard-fullscreen-host", "1");
      // Bypass zero-height flex/auto-sized Streamlit ancestors in fullscreen.
      layoutHost.style.position = "fixed";
      layoutHost.style.left = "0";
      layoutHost.style.right = "0";
      layoutHost.style.top = "5rem";
      layoutHost.style.bottom = "44px";
      layoutHost.style.left = "0px";
      layoutHost.style.right = "0px";
      layoutHost.style.width = "auto";
      layoutHost.style.height = "auto";
      layoutHost.style.boxSizing = "border-box";
      layoutHost.style.minHeight = "0px";
      layoutHost.style.maxHeight = "none";
      layoutHost.style.zIndex = "3";
      layoutHost.style.overflow = "hidden";
    }
    mount = document.createElement("div");
    mount.className = "syn-fullscreen-root";
    mount.style.cssText = "position:absolute;inset:0;width:100%;height:100%;min-height:0;overflow:hidden;";
    layoutHost.__synapseDashboardRoot = mount;
    parentElement.appendChild(mount);
  } else {
    // A rerun may reuse this component host; remove viewport overrides first.
    const doc = parentElement.ownerDocument || document;
    if (parentElement.querySelectorAll) parentElement.querySelectorAll(".syn-fullscreen-root").forEach(root => root.remove());
    clearFullscreenHostStyles();
    parentElement.innerHTML = "";
  }

  const styleEl = document.createElement("style");
  styleEl.className = "syn-dashboard-inline-style";
  styleEl.textContent = GRID_INLINE_CSS;
  mount.appendChild(styleEl);

  const palette = data.palette || {
    background: "#0E1117", surface: "#161B22", text: "#E6EDF3",
    muted: "#A7B3C2", accent: "#55C2E8", border: "#303B49"
  };
  if (fullscreen) mount.style.background = palette.background;
  const editable = Boolean(data.editable);
  const allowDelete = data.allow_delete === undefined ? editable : Boolean(data.allow_delete);
  const fullscreenAspectRatio = Math.max(0.3, Number(data.fullscreen_aspect_ratio) || (16 / 9));
  const cols = 12;
  let rowHeight = 115;
  const gap = 10;
  let widgets = (data.widgets || []).map(w => ({
    ...w,
    x: Number(w.x || 0),
    y: Number(w.y || 0),
    w: Math.max(2, Math.min(cols, Number(w.w || 4))),
    h: Math.max(1, Math.min(8, Number(w.h || 2))),
  }));
  let dirty = false;
  let activeInteraction = false;
  let lastGridWidth = 0;
  let lastGridHeight = 0;
  let activeCleanup = null;
  const cardResizeObservers = [];

  const wrap = document.createElement("div");
  wrap.className = "syn-wrap";
  wrap.style.color = palette.text;
  if (fullscreen) {
    wrap.style.height = "100%";
    wrap.style.display = "flex";
    wrap.style.flexDirection = "column";
    wrap.style.alignItems = "center";
    wrap.style.justifyContent = "center";
    wrap.style.overflow = "hidden";
  }
  mount.appendChild(wrap);

  let dirtyBadge = null;
  let btnSave = null;
  let draftTimer = null;

  function cleanLayoutSnapshot() {
    return widgets.map(w => ({
      id: w.id, type: w.type, title: w.title,
      machine_id: w.machine_id ?? null, window_hours: w.window_hours || 24,
      x: Math.round(w.x), y: Math.round(w.y), w: Math.round(w.w), h: Math.round(w.h),
      chart_style: w.chart_style || "gauge",
      source_kind: w.source_kind || "system_metric",
      source_key: w.source_key || "",
      snmp_target_name: w.snmp_target_name || "",
      unit: w.unit || "",
      warn_threshold: w.warn_threshold ?? null,
      crit_threshold: w.crit_threshold ?? null
    }));
  }

  // Rascunho local: durante o modo de edição o navegador guarda a grade em
  // andamento (sessionStorage) para que uma re-renderização do Streamlit (timer
  // de atualização, outro clique) não devolva cartões para a posição antiga.
  // O Python só recebe o rascunho depois que o arrasto/redimensionamento termina.
  const layoutStoreKey = "synapse-dashboard-layout:" + String(data.dashboard_key || "default");
  const layoutStore = (() => {
    try {
      const win = (parentElement.ownerDocument && parentElement.ownerDocument.defaultView) || window;
      const store = win.sessionStorage;
      const probe = "__synapse_probe__";
      store.setItem(probe, "1"); store.removeItem(probe);
      return store;
    } catch (err) { return null; }
  })();
  const geometryOf = list => list.map(it => [String(it.id), Math.round(Number(it.x) || 0), Math.round(Number(it.y) || 0), Math.round(Number(it.w) || 0), Math.round(Number(it.h) || 0)]);
  const geometryKey = list => JSON.stringify(geometryOf(list));
  function readStoredDraft() {
    if (!layoutStore) return null;
    try { const raw = layoutStore.getItem(layoutStoreKey); return raw ? JSON.parse(raw) : null; } catch (err) { return null; }
  }
  function writeStoredDraft(baseList) {
    if (!layoutStore) return;
    try { layoutStore.setItem(layoutStoreKey, JSON.stringify({ base: geometryKey(baseList || widgets), layout: geometryOf(widgets) })); } catch (err) { /* quota cheia: rascunho só em memória */ }
  }
  function clearStoredDraft() {
    if (!layoutStore) return;
    try { layoutStore.removeItem(layoutStoreKey); } catch (err) { /* ignorado */ }
  }
  const serverLayout = widgets.map(w => ({ ...w }));
  let storedBase = geometryKey(serverLayout);
  if (editable) {
    const stored = readStoredDraft();
    if (stored && Array.isArray(stored.layout) && stored.base === geometryKey(serverLayout)) {
      const byId = new Map(stored.layout.map(it => [String(it[0]), it]));
      widgets.forEach(w => {
        const it = byId.get(String(w.id));
        if (!it) return;
        w.x = Math.max(0, Math.min(cols - 2, Number(it[1]) || 0));
        w.y = Math.max(0, Number(it[2]) || 0);
        w.w = Math.max(2, Math.min(cols, Number(it[3]) || w.w));
        w.h = Math.max(1, Math.min(8, Number(it[4]) || w.h));
      });
    }
    writeStoredDraft(serverLayout);
  } else {
    clearStoredDraft();
  }

  function sendLayoutNow() {
    if (draftTimer) { clearTimeout(draftTimer); draftTimer = null; }
    // O Python passa a ter este arranjo como base; o próximo render casa com ele.
    storedBase = geometryKey(widgets);
    writeStoredDraft(widgets);
    setTriggerValue("layout_saved", cleanLayoutSnapshot());
  }

  function markDirty() {
    dirty = true;
    if (dirtyBadge) {
      dirtyBadge.style.display = "inline-flex";
    }
    if (btnSave) {
      btnSave.textContent = "Guardar rascunho *";
    }
    writeStoredDraft(storedBase);
    if (draftTimer) clearTimeout(draftTimer);
    draftTimer = setTimeout(() => {
      draftTimer = null;
      if (activeInteraction) { markDirty(); return; }  // nunca envia no meio de um arrasto
      sendLayoutNow();
    }, 500);
  }

  function widgetsOverlap(a, b) {
    return a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
  }

  function resolveCollisions(moved) {
    // Push any overlapping cards gently downward so no graph hides underneath another
    const others = widgets
      .filter(it => it.id !== moved.id)
      .sort((a, b) => (a.y - b.y) || (a.x - b.x));
    const placed = [moved];
    for (const item of others) {
      let guard = 0;
      while (placed.some(p => widgetsOverlap(p, item)) && guard < 120) {
        item.y += 1;
        guard += 1;
      }
      placed.push(item);
    }
  }

  function compactLayout() {
    const ordered = [...widgets].sort((a, b) => (a.y - b.y) || (a.x - b.x));
    const placed = [];
    for (const item of ordered) {
      item.x = Math.max(0, Math.min(cols - item.w, item.x));
      let ny = 0;
      while (ny < 120) {
        const probe = { ...item, y: ny };
        if (!placed.some(p => widgetsOverlap(p, probe))) break;
        ny += 1;
      }
      item.y = ny;
      placed.push(item);
    }
    markDirty();
    renderGrid();
  }

  if (editable) {
    const tb = document.createElement("div");
    tb.className = "syn-toolbar";
    const hint = document.createElement("span");
    hint.className = "syn-hint";
    hint.style.color = palette.muted;
    hint.textContent = "Modo edição: arraste ou redimensione os gráficos. As alterações são guardadas temporariamente; use Salvar dashboard para torná-las permanentes.";

    const actions = document.createElement("div");
    actions.className = "syn-toolbar-actions";

    dirtyBadge = document.createElement("span");
    dirtyBadge.className = "syn-dirty";
    dirtyBadge.style.display = "none";
    dirtyBadge.style.background = "#F59E0B22";
    dirtyBadge.style.border = "1px solid #F59E0B";
    dirtyBadge.style.color = "#F59E0B";
    dirtyBadge.textContent = "Alterações não salvas";

    const btnCompact = document.createElement("button");
    btnCompact.type = "button";
    btnCompact.className = "syn-btn syn-btn-ghost";
    btnCompact.style.borderColor = palette.border;
    btnCompact.style.color = palette.text;
    btnCompact.textContent = "Auto-organizar";
    btnCompact.onclick = () => compactLayout();

    btnSave = document.createElement("button");
    btnSave.type = "button";
    btnSave.className = "syn-btn";
    btnSave.style.background = palette.accent;
    btnSave.style.color = "#0B1220";
    btnSave.textContent = "Guardar rascunho";
    btnSave.onclick = () => sendLayoutNow();

    actions.appendChild(dirtyBadge);
    actions.appendChild(btnCompact);
    actions.appendChild(btnSave);
    tb.appendChild(hint);
    tb.appendChild(actions);
    wrap.appendChild(tb);
  }

  const grid = document.createElement("div");
  grid.className = "syn-grid";
  grid.style.position = "relative";
  grid.style.background = editable ? `repeating-linear-gradient(to right, ${palette.border}28 0 1px, transparent 1px calc(100% / 12))` : "transparent";
  grid.style.border = editable ? `1px dashed ${palette.border}` : "none";
  wrap.appendChild(grid);

  const SVG_NS = "http://www.w3.org/2000/svg";
  function svgEl(tag, attrs = {}) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
    return el;
  }

  function renderGauge(container, payload) {
    const rawVal = Number(payload.value || 0);
    const unit = payload.unit !== undefined ? String(payload.unit) : "%";
    const maxVal = Math.max(1, Number(payload.max_val || (unit === "%" ? 100 : Math.max(rawVal * 1.25, Number(payload.crit || 100), 10))));
    const pct = Math.max(0, Math.min(100, (rawVal / maxVal) * 100));
    const warn = Number(payload.warn ?? (unit === "%" ? 80 : maxVal * 0.75));
    const crit = Number(payload.crit ?? (unit === "%" ? 95 : maxVal * 0.9));
    const color = payload.color || (rawVal >= crit ? "#EF4444" : rawVal >= warn ? "#F59E0B" : "#22C55E");

    const wrapEl = document.createElement("div");
    wrapEl.style.cssText = "display:flex;flex-direction:column;align-items:center;justify-content:center;width:100%;height:100%;gap:calc(4px * var(--syn-widget-scale, 1));overflow:hidden;box-sizing:border-box;";

    const svgBox = document.createElement("div");
    svgBox.style.cssText = "flex:1 1 auto;min-height:0;width:100%;display:flex;align-items:center;justify-content:center;overflow:hidden;";

    const cx = 120, cy = 110, r = 84, sw = 16;
    const svg = svgEl("svg", {
      viewBox: "0 0 240 132",
      preserveAspectRatio: "xMidYMid meet",
      style: "width:100%;height:100%;max-width:none;max-height:none;display:block;"
    });

    function arcPoint(p) {
      const clamped = Math.max(0, Math.min(100, p));
      const ang = Math.PI * (1 - clamped / 100);
      return [cx + r * Math.cos(ang), cy - r * Math.sin(ang)];
    }
    function arcPath(p0, p1) {
      const [x0, y0] = arcPoint(p0);
      const [x1, y1] = arcPoint(p1);
      return `M ${x0.toFixed(1)} ${y0.toFixed(1)} A ${r} ${r} 0 0 1 ${x1.toFixed(1)} ${y1.toFixed(1)}`;
    }

    svg.appendChild(svgEl("path", {
      d: arcPath(0, 100), fill: "none", stroke: palette.border, "stroke-width": sw, "stroke-linecap": "round"
    }));
    const warnPct = Math.max(0, Math.min(100, (warn / maxVal) * 100));
    const critPct = Math.max(warnPct, Math.min(100, (crit / maxVal) * 100));
    if (warnPct > 0.5) {
      svg.appendChild(svgEl("path", { d: arcPath(0, warnPct), fill: "none", stroke: "rgba(34,197,94,0.18)", "stroke-width": sw }));
    }
    if (critPct > warnPct + 0.5) {
      svg.appendChild(svgEl("path", { d: arcPath(warnPct, critPct), fill: "none", stroke: "rgba(245,158,11,0.22)", "stroke-width": sw }));
    }
    if (critPct < 99.5) {
      svg.appendChild(svgEl("path", { d: arcPath(critPct, 100), fill: "none", stroke: "rgba(239,68,68,0.22)", "stroke-width": sw }));
    }
    if (pct > 0.2) {
      svg.appendChild(svgEl("path", {
        d: arcPath(0, pct), fill: "none", stroke: color, "stroke-width": sw, "stroke-linecap": "round"
      }));
    }
    if (critPct > 1 && critPct < 99) {
      const cAng = Math.PI * (1 - critPct / 100);
      const xIn = cx + (r - sw / 2 - 2) * Math.cos(cAng);
      const yIn = cy - (r - sw / 2 - 2) * Math.sin(cAng);
      const xOut = cx + (r + sw / 2 + 2) * Math.cos(cAng);
      const yOut = cy - (r + sw / 2 + 2) * Math.sin(cAng);
      svg.appendChild(svgEl("line", {
        x1: xIn.toFixed(1), y1: yIn.toFixed(1), x2: xOut.toFixed(1), y2: yOut.toFixed(1),
        stroke: "#EF4444", "stroke-width": 2.4, "stroke-linecap": "round"
      }));
    }

    const minLbl = svgEl("text", { x: 26, y: 127, "text-anchor": "middle", fill: palette.muted, "font-size": 9.5 });
    minLbl.textContent = "0";
    svg.appendChild(minLbl);
    const maxLbl = svgEl("text", { x: 214, y: 127, "text-anchor": "middle", fill: palette.muted, "font-size": 9.5 });
    const maxTxt = Number.isInteger(maxVal) ? String(maxVal) : maxVal.toFixed(0);
    maxLbl.textContent = unit === "%" ? `${maxTxt}%` : maxTxt;
    svg.appendChild(maxLbl);

    const formattedVal = Number.isInteger(rawVal) && unit !== "%" ? String(rawVal) : rawVal.toFixed(1);
    const fallbackTxt = unit ? `${formattedVal}${unit === "%" ? "%" : " " + unit}` : formattedVal;
    const displayStr = (payload.display !== undefined && payload.display !== null && String(payload.display).trim() !== "")
      ? String(payload.display).trim()
      : fallbackTxt;
    const dLen = displayStr.length;
    const fontSize = dLen <= 5 ? 26 : dLen <= 7 ? 22 : dLen <= 10 ? 18 : dLen <= 14 ? 14.5 : 12;
    const txtAttrs = {
      x: cx,
      y: 86,
      "text-anchor": "middle",
      "dominant-baseline": "middle",
      fill: palette.text,
      "font-size": fontSize,
      "font-weight": 800
    };
    if (dLen * fontSize * 0.62 > 124) {
      txtAttrs.textLength = 124;
      txtAttrs.lengthAdjust = "spacingAndGlyphs";
    }
    const txt = svgEl("text", txtAttrs);
    txt.textContent = displayStr;
    svg.appendChild(txt);

    svgBox.appendChild(svg);
    wrapEl.appendChild(svgBox);

    const subText = payload.subtitle || `Warn ${Number(warn).toFixed(0)}${unit === "%" ? "%" : (unit ? " " + unit : "")} · Crit ${Number(crit).toFixed(0)}${unit === "%" ? "%" : (unit ? " " + unit : "")}`;
    if (subText) {
      const subEl = document.createElement("div");
      subEl.style.cssText = `flex:0 0 auto;width:100%;text-align:center;font-size:calc(11px * var(--syn-widget-scale, 1));line-height:1.25;color:${palette.muted};overflow-wrap:anywhere;padding:0 4px;box-sizing:border-box;`;
      subEl.textContent = subText;
      wrapEl.appendChild(subEl);
    }
    appendStateDrilldownLinks(wrapEl, payload);

    container.appendChild(wrapEl);
  }

  function renderKPI(container, payload) {
    const box = document.createElement("div");
    box.style.cssText = "display:flex;flex-direction:column;align-items:center;justify-content:center;height:100%;text-align:center;gap:calc(6px * var(--syn-widget-scale, 1));min-width:0;";
    const color = payload.color || palette.accent;
    const valEl = document.createElement("div");
    valEl.style.cssText = `font-size:calc(28px * var(--syn-widget-scale, 1));font-weight:800;line-height:1.1;color:${color};max-width:100%;overflow-wrap:anywhere;`;
    valEl.textContent = String(payload.display ?? payload.value ?? "-");
    box.appendChild(valEl);
    if (payload.badge) {
      const b = document.createElement("span");
      b.className = "syn-pill";
      b.style.border = `1px solid ${color}`;
      b.style.background = `${color}22`;
      b.style.color = palette.text;
      b.textContent = payload.badge;
      box.appendChild(b);
    }
    if (payload.subtitle) {
      const sub = document.createElement("div");
      sub.style.cssText = `font-size:calc(11px * var(--syn-widget-scale, 1));color:${palette.muted};max-width:100%;overflow-wrap:anywhere;`;
      sub.textContent = payload.subtitle;
      box.appendChild(sub);
    }
    appendStateDrilldownLinks(box, payload);
    container.appendChild(box);
  }

  function renderLineChart(container, payload) {
    const series = payload.series || [];
    const labels = payload.labels || [];
    if (!labels.length || !series.length) {
      const msg = document.createElement("div");
      msg.style.color = palette.muted;
      msg.style.fontSize = "12px";
      msg.textContent = "Sem histórico no período selecionado.";
      container.appendChild(msg);
      return;
    }
    let maxVal = Number(payload.y_max || 0);
    if (!maxVal) {
      for (const s of series) for (const v of (s.values || [])) maxVal = Math.max(maxVal, Number(v || 0));
      maxVal = maxVal > 0 ? maxVal * 1.1 : 10;
    }
    const svg = svgEl("svg", { viewBox: "0 0 360 164", width: "100%", height: "100%", preserveAspectRatio: "xMidYMid meet", style: "flex:1 1 0;min-height:0;min-width:0;" });
    const padL = 34, padR = 14, padT = 10, padB = 34;
    const W = 360 - padL - padR, H = 164 - padT - padB;
    for (let i = 0; i <= 4; i++) {
      const gy = padT + (H * i) / 4;
      svg.appendChild(svgEl("line", { x1: padL, y1: gy, x2: padL + W, y2: gy, stroke: palette.border, "stroke-width": 0.7 }));
      const lbl = svgEl("text", { x: padL - 4, y: gy + 3, "text-anchor": "end", fill: palette.muted, "font-size": 9 });
      lbl.textContent = ((maxVal * (4 - i)) / 4).toFixed(0);
      svg.appendChild(lbl);
    }
    // X-axis system time ticks (up to 4 evenly spaced labels)
    const nLabels = labels.length;
    const tickIdxSet = new Set([0, nLabels - 1]);
    if (nLabels >= 4) {
      tickIdxSet.add(Math.floor((nLabels - 1) / 3));
      tickIdxSet.add(Math.floor(((nLabels - 1) * 2) / 3));
    } else if (nLabels === 3) {
      tickIdxSet.add(1);
    }
    const tickIndices = Array.from(tickIdxSet).sort((a, b) => a - b);
    for (const ti of tickIndices) {
      const tx = padL + (nLabels > 1 ? (W * ti) / (nLabels - 1) : W / 2);
      svg.appendChild(svgEl("line", { x1: tx, y1: padT + H, x2: tx, y2: padT + H + 3, stroke: palette.muted, "stroke-width": 0.8 }));
      const anchor = ti === 0 && nLabels > 1 ? "start" : (ti === nLabels - 1 && nLabels > 1 ? "end" : "middle");
      const xl = svgEl("text", { x: tx, y: padT + H + 13, "text-anchor": anchor, fill: palette.muted, "font-size": 8.5 });
      xl.textContent = String(labels[ti] || "");
      svg.appendChild(xl);
    }
    const axisCaption = svgEl("text", { x: padL + W / 2, y: padT + H + 26, "text-anchor": "middle", fill: palette.muted, "font-size": 8, opacity: "0.8" });
    axisCaption.textContent = payload.x_title || "Hora do sistema";
    svg.appendChild(axisCaption);

    for (const s of series) {
      const vals = s.values || [];
      if (!vals.length) continue;
      const pts = vals.map((v, idx) => {
        const px = padL + (vals.length > 1 ? (W * idx) / (vals.length - 1) : W / 2);
        const py = padT + H - (Math.min(maxVal, Math.max(0, Number(v || 0))) / maxVal) * H;
        return `${px.toFixed(1)},${py.toFixed(1)}`;
      }).join(" ");
      svg.appendChild(svgEl("polyline", { points: pts, fill: "none", stroke: s.color || palette.accent, "stroke-width": 2 }));
      const lastIdx = vals.length - 1;
      const lx = padL + (vals.length > 1 ? (W * lastIdx) / (vals.length - 1) : W / 2);
      const ly = padT + H - (Math.min(maxVal, Math.max(0, Number(vals[lastIdx] || 0))) / maxVal) * H;
      const dotEl = svgEl("circle", { cx: lx.toFixed(1), cy: ly.toFixed(1), r: 2.6, fill: s.color || palette.accent });
      const tt = svgEl("title");
      tt.textContent = `${s.name || ""}: ${Number(vals[lastIdx] || 0).toFixed(1)} (${labels[lastIdx] || ""})`;
      dotEl.appendChild(tt);
      svg.appendChild(dotEl);
    }
    const leg = document.createElement("div");
    leg.style.cssText = "display:flex;gap:calc(10px * var(--syn-widget-scale, 1));flex-wrap:wrap;font-size:calc(11px * var(--syn-widget-scale, 1));margin-top:calc(4px * var(--syn-widget-scale, 1));flex:0 0 auto;";
    for (const s of series) {
      const item = document.createElement("span");
      item.style.cssText = "display:inline-flex;align-items:center;gap:calc(4px * var(--syn-widget-scale, 1));";
      const dot = document.createElement("span");
      dot.className = "syn-dot";
      dot.style.background = s.color || palette.accent;
      item.appendChild(dot);
      item.appendChild(document.createTextNode(s.name || ""));
      leg.appendChild(item);
    }
    container.appendChild(svg);
    container.appendChild(leg);
  }

  function renderBars(container, payload) {
    const items = payload.items || [];
    if (!items.length) {
      const msg = document.createElement("div");
      msg.style.color = palette.muted;
      msg.style.fontSize = "12px";
      msg.textContent = "Sem dados coletados.";
      container.appendChild(msg);
      return;
    }
    const maxVal = Number(payload.max_val || 0) || Math.max(...items.map(i => Number(i.value || 0)), 1);
    const list = document.createElement("div");
    list.style.cssText = "display:flex;flex:1 1 0;flex-direction:column;justify-content:space-between;gap:calc(6px * var(--syn-widget-scale, 1));width:100%;height:100%;min-height:0;overflow:hidden;";
    for (const it of items.slice(0, 8)) {
      const row = document.createElement("div");
      wireStateDrilldown(row, it.drilldown);
      row.style.cssText = "display:flex;flex:1 1 0;flex-direction:column;justify-content:center;min-height:0;overflow:hidden;";
      const top = document.createElement("div");
      top.style.cssText = "display:flex;justify-content:space-between;font-size:calc(11.5px * var(--syn-widget-scale, 1));margin-bottom:calc(2px * var(--syn-widget-scale, 1));gap:calc(8px * var(--syn-widget-scale, 1));";
      const name = document.createElement("span");
      name.style.cssText = "overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;flex:1 1 auto;";
      name.textContent = it.label || "";
      const val = document.createElement("span");
      val.style.cssText = "font-weight:600;flex:0 1 auto;max-width:45%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;";
      val.textContent = it.display || String(it.value || 0);
      top.appendChild(name);
      top.appendChild(val);
      const track = document.createElement("div");
      track.style.cssText = `width:100%;height:calc(9px * var(--syn-widget-scale, 1));min-height:3px;border-radius:5px;background:${palette.border};overflow:hidden;`;
      const fill = document.createElement("div");
      const pct = Math.max(2, Math.min(100, (Number(it.value || 0) / maxVal) * 100));
      fill.style.cssText = `width:${pct.toFixed(1)}%;height:100%;background:${it.color || palette.accent};border-radius:5px;`;
      track.appendChild(fill);
      row.appendChild(top);
      row.appendChild(track);
      list.appendChild(row);
    }
    container.appendChild(list);
  }

  function renderLights(container, payload) {
    const items = payload.items || [];
    if (!items.length) {
      const msg = document.createElement("div");
      msg.style.color = palette.muted;
      msg.style.fontSize = "12px";
      msg.textContent = payload.empty_text || "Nenhum item configurado.";
      container.appendChild(msg);
      return;
    }
    const box = document.createElement("div");
    box.style.cssText = "display:flex;flex-wrap:wrap;gap:calc(6px * var(--syn-widget-scale, 1));align-content:flex-start;";
    for (const it of items) {
      const color = it.color || "#94A3B8";
      const pill = document.createElement("span");
      pill.className = "syn-pill";
      pill.style.border = `1px solid ${color}`;
      pill.style.background = `${color}22`;
      pill.style.color = palette.text;
      pill.title = it.tooltip || "";
      wireStateDrilldown(pill, it.drilldown);
      const dot = document.createElement("span");
      dot.className = "syn-dot";
      dot.style.background = color;
      pill.appendChild(dot);
      pill.appendChild(document.createTextNode(it.label || ""));
      box.appendChild(pill);
    }
    container.appendChild(box);
  }

  function renderKV(container, payload) {
    const rows = payload.rows || [];
    const tbl = document.createElement("div");
    tbl.style.cssText = "display:grid;grid-template-columns:auto 1fr;gap:calc(4px * var(--syn-widget-scale, 1)) calc(10px * var(--syn-widget-scale, 1));font-size:calc(12px * var(--syn-widget-scale, 1));";
    for (const [k, v] of rows) {
      const kd = document.createElement("div");
      kd.style.color = palette.muted;
      kd.textContent = k;
      const vd = document.createElement("div");
      vd.style.fontWeight = "600";
      vd.textContent = v || "-";
      tbl.appendChild(kd);
      tbl.appendChild(vd);
    }
    container.appendChild(tbl);
  }

  const statusColor = (status) => ({OK:"#22C55E",WARN:"#F59E0B",CRIT:"#EF4444",OFFLINE:"#EF4444"}[String(status||"").toUpperCase()] || "#94A3B8");
  function wireStateDrilldown(el, action) {
    if (!action || !["host_state_counts", "service_state_counts"].includes(String(action.widget_id || ""))) return;
    if (!["OK", "WARN", "CRIT", "UNKNOWN"].includes(String(action.state || ""))) return;
    el.style.cursor = "pointer";
    el.title = `Abrir tabela de ${action.widget_id === "host_state_counts" ? "hosts" : "itens monitorados"} em ${action.state}`;
    el.setAttribute("role", "button");
    el.setAttribute("tabindex", "0");
    const activate = ev => {
      if (ev) { ev.preventDefault(); ev.stopPropagation(); }
      setTriggerValue("state_drilldown", {widget_id:String(action.widget_id), state:String(action.state), nonce:`${Date.now()}-${Math.random().toString(36).slice(2,9)}`});
    };
    el.addEventListener("pointerdown", ev => ev.stopPropagation());
    el.addEventListener("mousedown", ev => ev.stopPropagation());
    el.addEventListener("click", activate);
    el.addEventListener("keydown", ev => { if (ev.key === "Enter" || ev.key === " ") activate(ev); });
  }
  function appendStateDrilldownLinks(container, payload) {
    if (!payload.drilldown_enabled || !Array.isArray(payload.drilldown_states)) return;
    const links = document.createElement("div");
    links.style.cssText = "display:flex;flex-wrap:wrap;justify-content:center;gap:3px 8px;width:100%;flex:0 0 auto;font-size:calc(10px * var(--syn-widget-scale, 1));";
    payload.drilldown_states.forEach(item => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = `${item.label}: ${item.value}`;
      btn.style.cssText = `border:0;background:transparent;padding:2px 3px;color:${item.color || palette.accent};font:inherit;text-decoration:underline;text-underline-offset:2px;`;
      wireStateDrilldown(btn, item.drilldown);
      links.appendChild(btn);
    });
    container.appendChild(links);
  }
  function renderEmpty(container, text) { const e=document.createElement("div"); e.style.color=palette.muted; e.textContent=text; container.appendChild(e); }
  function renderTable(container, payload) {
    const table=document.createElement("table"), columns=payload.columns||[], rows=payload.rows||[];
    table.style.cssText="width:100%;border-collapse:collapse;font-size:calc(11px * var(--syn-widget-scale, 1));";
    const head=document.createElement("tr"); columns.forEach(c=>{const th=document.createElement("th");th.textContent=c;th.style.cssText=`text-align:left;color:${palette.muted};padding:4px;border-bottom:1px solid ${palette.border};`;head.appendChild(th);});
    const thead=document.createElement("thead");thead.appendChild(head);table.appendChild(thead);const body=document.createElement("tbody");
    rows.slice(0,Number(payload.max_rows||100)).forEach(r=>{const tr=document.createElement("tr");(r.cells||r).forEach(cell=>{const td=document.createElement("td");td.textContent=String(cell?.text??cell??"-");td.title=String(cell?.title||"");td.style.cssText=`padding:4px;border-bottom:1px solid ${palette.border};overflow-wrap:anywhere;`;if(cell&&typeof cell==="object"&&cell.status){td.style.color=statusColor(cell.status);td.style.fontWeight="700";}if(cell&&typeof cell==="object"&&cell.drilldown)wireStateDrilldown(td,cell.drilldown);tr.appendChild(td);});body.appendChild(tr);});
    table.appendChild(body);const sc=document.createElement("div");sc.style.cssText="width:100%;height:100%;overflow:auto;";sc.appendChild(table);container.appendChild(sc);
  }
  function renderPie(container,payload) {
    const allItems=payload.items||[];const items=allItems.filter(i=>Number(i.value||0)>0);if(!items.length){renderEmpty(container,"Sem dados para distribuição.");return;}const total=items.reduce((a,i)=>a+Number(i.value||0),0)||1;
    const box=document.createElement("div");box.style.cssText="display:flex;align-items:center;justify-content:center;gap:10px;width:100%;height:100%;";const svg=svgEl("svg",{viewBox:"0 0 120 120",width:"45%",height:"100%"});let offset=0;const circ=2*Math.PI*42;
    items.slice(0,12).forEach(i=>{const pct=Number(i.value||0)/total,c=svgEl("circle",{cx:60,cy:60,r:42,fill:"none",stroke:i.color||palette.accent,"stroke-width":18,"stroke-dasharray":`${pct*circ} ${circ*(1-pct)}`,"stroke-dashoffset":-offset*circ,transform:"rotate(-90 60 60)"});const t=svgEl("title");t.textContent=`${i.label}: ${i.display||i.value}`;c.appendChild(t);svg.appendChild(c);offset+=pct;});
    const leg=document.createElement("div");leg.style.cssText="display:flex;flex-direction:column;gap:4px;overflow:auto;font-size:calc(10px * var(--syn-widget-scale, 1));";allItems.slice(0,12).forEach(i=>{const x=document.createElement("button");x.type="button";x.textContent=`${i.label}: ${i.display||i.value}`;x.style.cssText=`border:0;background:transparent;text-align:left;padding:2px 4px;color:${i.color||palette.text};font:inherit;`;wireStateDrilldown(x,i.drilldown);leg.appendChild(x);});box.appendChild(svg);box.appendChild(leg);container.appendChild(box);
  }
  function renderHistogram(container,payload) {
    const vals=(payload.values||[]).map(Number).filter(Number.isFinite);if(!vals.length){renderEmpty(container,"Necessário histórico para calcular a distribuição.");return;}const n=Math.min(12,Math.max(4,Number(payload.bins||8))),lo=Math.min(...vals),hi=Math.max(...vals),step=(hi-lo||1)/n;
    const items=Array.from({length:n},(_,i)=>({label:`${(lo+i*step).toFixed(1)}–${(lo+(i+1)*step).toFixed(1)}`,value:vals.filter(v=>i===n-1?v>=lo+i*step&&v<=hi:v>=lo+i*step&&v<lo+(i+1)*step).length,color:payload.color||palette.accent}));renderBars(container,{items,max_val:Math.max(...items.map(x=>x.value),1)});
  }
  function renderHeatmap(container,payload) {
    const vals=(payload.values||[]).map(Number).filter(Number.isFinite);if(!vals.length){renderEmpty(container,"Sem histórico suficiente para o heatmap.");return;}const lo=Math.min(...vals),hi=Math.max(...vals),grid=document.createElement("div");grid.style.cssText="display:grid;grid-template-columns:repeat(auto-fit,minmax(8px,1fr));grid-auto-rows:minmax(12px,1fr);gap:2px;width:100%;height:100%;align-content:center;overflow:hidden;";
    vals.slice(-120).forEach((v,i)=>{const cell=document.createElement("span"),a=(hi===lo)?0.55:(v-lo)/(hi-lo);cell.style.cssText=`background:rgba(56,189,248,${(.12+.88*a).toFixed(2)});border-radius:2px;`;cell.title=`${(payload.labels||[])[i]||i}: ${v}${payload.unit?" "+payload.unit:""}`;grid.appendChild(cell);});container.appendChild(grid);const cap=document.createElement("small");cap.style.color=palette.muted;cap.textContent=`Mín ${lo.toFixed(1)} · Máx ${hi.toFixed(1)} ${payload.unit||""}`;container.appendChild(cap);
  }
  function renderTimeline(container,payload) {
    const items=payload.items||[];if(!items.length){renderEmpty(container,"Nenhuma mudança de estado registrada.");return;}const box=document.createElement("div");box.style.cssText="display:flex;flex-direction:column;gap:7px;width:100%;overflow:auto;";
    items.slice(0,30).forEach(it=>{const row=document.createElement("div");row.style.cssText="display:grid;grid-template-columns:minmax(65px,25%) 1fr;gap:7px;align-items:center;font-size:calc(10px * var(--syn-widget-scale, 1));";const label=document.createElement("span");label.textContent=it.label||"Estado";label.style.cssText="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;";const track=document.createElement("div");track.style.cssText="display:flex;height:14px;gap:2px;";const states=it.states||[],maxWeight=Math.max(1,...states.map(s=>Number(s.duration_sec||1)));states.forEach(s=>{const seg=document.createElement("span");seg.style.cssText=`flex:${Math.max(.03,Number(s.duration_sec||1)/maxWeight)} 1 0;min-width:3px;background:${statusColor(s.status)};border-radius:2px;`;seg.title=`${s.status} · ${s.at||""}${s.duration?" · "+s.duration:""} ${s.summary||""}`;track.appendChild(seg);});row.appendChild(label);row.appendChild(track);box.appendChild(row);});container.appendChild(box);
  }
  function renderLogs(container,payload) { renderTable(container,{columns:["Data/hora","Estado","Evento"],rows:(payload.rows||[]).map(r=>({cells:[r.at||"",{text:r.status||"",status:r.status},r.summary||""]}))}); }
  function renderScatter(container,payload) {
    const pts=payload.points||[];if(!pts.length){renderEmpty(container,"Sem pares de métricas para comparar.");return;}
    const svg=svgEl("svg",{viewBox:"0 0 360 190",width:"100%",height:"100%",preserveAspectRatio:"xMidYMid meet"}),l=35,r=12,t=10,b=28,w=360-l-r,h=190-t-b;
    for(let i=0;i<=4;i++){const x=l+w*i/4,y=t+h-h*i/4;svg.appendChild(svgEl("line",{x1:x,y1:t,x2:x,y2:t+h,stroke:palette.border,"stroke-width":.7}));svg.appendChild(svgEl("line",{x1:l,y1:y,x2:l+w,y2:y,stroke:palette.border,"stroke-width":.7}));const tx=svgEl("text",{x,y:t+h+13,"text-anchor":"middle",fill:palette.muted,"font-size":8});tx.textContent=String(i*25);svg.appendChild(tx);const ty=svgEl("text",{x:l-4,y:y+3,"text-anchor":"end",fill:palette.muted,"font-size":8});ty.textContent=String(i*25);svg.appendChild(ty);}
    pts.forEach(p=>{const x=l+w*Math.max(0,Math.min(100,Number(p.x||0)))/100,y=t+h-h*Math.max(0,Math.min(100,Number(p.y||0)))/100,c=svgEl("circle",{cx:x,cy:y,r:3.5,fill:palette.accent,opacity:.82});const title=svgEl("title");title.textContent=`${p.label||""} · CPU ${Number(p.x||0).toFixed(1)}% · RAM ${Number(p.y||0).toFixed(1)}%`;c.appendChild(title);svg.appendChild(c);});
    const xl=svgEl("text",{x:l+w/2,y:188,"text-anchor":"middle",fill:palette.muted,"font-size":9});xl.textContent=payload.x_title||"CPU (%)";svg.appendChild(xl);const yl=svgEl("text",{x:9,y:t+h/2,transform:`rotate(-90 9 ${t+h/2})`,"text-anchor":"middle",fill:palette.muted,"font-size":9});yl.textContent=payload.y_title||"RAM (%)";svg.appendChild(yl);container.appendChild(svg);
  }

  function computeGridHeight(extraRow = 0) {
    let maxRow = 4;
    for (const w of widgets) maxRow = Math.max(maxRow, Number(w.y || 0) + Number(w.h || 2));
    maxRow = Math.max(maxRow, extraRow);
    return (maxRow + (editable ? 2 : 0)) * (rowHeight + gap) + gap;
  }

  function renderGrid() {
    if (activeInteraction) return;
    for (const observer of cardResizeObservers) observer.disconnect();
    cardResizeObservers.length = 0;
    grid.innerHTML = "";
    const maxRow = Math.max(1, ...widgets.map(w => Number(w.y || 0) + Number(w.h || 1)));
    // Reserve one invisible full-width 12x1 tile at the bottom in fullscreen.
    // This keeps the final visible chart above the viewport edge without
    // persisting a synthetic widget into the dashboard layout.
    const footerReservationRows = fullscreen ? 1 : 0;
    const layoutRows = Math.max(1, maxRow + footerReservationRows);
    const hostHeight = fullscreen ? (layoutHost.clientHeight || mount.clientHeight || 0) : 0;
    const hostWidth = fullscreen ? (layoutHost.clientWidth || mount.clientWidth || 0) : 0;
    const availableHeight = Math.max(1, hostHeight || wrap.clientHeight || window.innerHeight || 800);
    const availableWidth = Math.max(1, hostWidth || wrap.clientWidth || parentElement.clientWidth || window.innerWidth || 960);
    let gridWidth;
    let fullscreenGridHeight = 0;
    let verticalGap = gap;
    if (fullscreen) {
      if (fullscreenFull) {
        gridWidth = availableWidth;
        fullscreenGridHeight = availableHeight;
      } else {
        gridWidth = Math.min(availableWidth, availableHeight * fullscreenAspectRatio);
        fullscreenGridHeight = Math.min(availableHeight, availableWidth / fullscreenAspectRatio);
      }
      grid.style.width = `${Math.max(1, Math.floor(gridWidth))}px`;
      grid.style.flex = "0 0 auto";
      const safeHeight = Math.max(1, Math.floor(fullscreenGridHeight));
      // Fit the actual final occupied row, not a nominal 24px minimum that can
      // force tall dashboards below the viewport. Keep the tile edge flush with
      // the bounded frame; its host itself ends exactly 44px above the screen.
      verticalGap = Math.max(0, Math.min(gap, Math.floor(safeHeight / layoutRows) - 1));
      rowHeight = Math.max(1, Math.floor((safeHeight - verticalGap * layoutRows) / layoutRows));
    } else {
      gridWidth = Math.max(360, grid.clientWidth || availableWidth || 960);
      rowHeight = 115;
      verticalGap = gap;
      grid.style.width = "100%";
    }
    lastGridWidth = Math.round(gridWidth);
    lastGridHeight = Math.round(availableHeight);
    const colW = (gridWidth - gap * (cols + 1)) / cols;
    const cellX = colW + gap;
    const cellY = rowHeight + verticalGap;
    grid.style.height = fullscreen
      ? `${Math.max(1, Math.floor(fullscreenGridHeight))}px`
      : `${computeGridHeight()}px`;

    // Drop/resize preview placeholder
    const placeholder = document.createElement("div");
    placeholder.className = "syn-placeholder";
    placeholder.style.position = "absolute";
    placeholder.style.display = "none";
    placeholder.style.border = `2px dashed ${palette.accent}`;
    placeholder.style.background = `${palette.accent}22`;
    grid.appendChild(placeholder);

    function showPlaceholder(gx, gy, gw, gh) {
      placeholder.style.display = "block";
      placeholder.style.left = `${gap + gx * cellX}px`;
      placeholder.style.top = `${verticalGap + gy * cellY}px`;
      placeholder.style.width = `${gw * colW + (gw - 1) * gap}px`;
      placeholder.style.height = `${gh * rowHeight + (gh - 1) * verticalGap}px`;
    }

    function hidePlaceholder() {
      placeholder.style.display = "none";
    }

    for (const w of widgets) {
      const card = document.createElement("div");
      card.className = "syn-card" + (editable ? " editable" : "");
      if (editable) {
        card.tabIndex = 0;
        card.setAttribute("role", "group");
        card.setAttribute("aria-label", `Widget ${w.title || w.type || "sem título"}. Setas movem; Shift+setas redimensionam.`);
      }
      card.dataset.widgetId = String(w.id || "");
      card.style.position = "absolute";
      card.style.background = palette.surface;
      card.style.border = `1px solid ${palette.border}`;
      const leftPx = gap + w.x * cellX;
      const topPx = verticalGap + w.y * cellY;
      const widthPx = w.w * colW + (w.w - 1) * gap;
      const heightPx = w.h * rowHeight + (w.h - 1) * verticalGap;
      card.style.left = `${leftPx}px`;
      card.style.top = `${topPx}px`;
      card.style.width = `${widthPx}px`;
      card.style.height = `${heightPx}px`;
      card.ondragstart = (ev) => { ev.preventDefault(); return false; };

      const head = document.createElement("div");
      head.className = "syn-card-head" + (editable ? " draggable" : "");
      head.style.borderBottom = `1px solid ${palette.border}`;
      head.style.background = `${palette.background}88`;

      const titleSpan = document.createElement("span");
      titleSpan.textContent = (editable ? "⠿ " : "") + (w.title || w.type);
      titleSpan.style.overflow = "hidden";
      titleSpan.style.textOverflow = "ellipsis";
      titleSpan.style.whiteSpace = "nowrap";
      head.appendChild(titleSpan);

      let del = null;
      let dim = null;
      let rz = null;

      if (editable) {
        const right = document.createElement("span");
        right.style.cssText = "display:inline-flex;align-items:center;gap:4px;flex:0 0 auto;";
        dim = document.createElement("span");
        dim.style.cssText = `font-size:calc(11px * var(--syn-widget-scale, 1));color:${palette.muted};`;
        dim.textContent = `${w.w}x${w.h}`;
        right.appendChild(dim);
        if (allowDelete) {
          del = document.createElement("button");
          del.type = "button";
          del.className = "syn-del";
          del.style.color = "#EF4444";
          del.textContent = "✕";
          del.title = "Remover painel";
          del.setAttribute("aria-label", `Remover widget ${w.title || w.type || "sem título"}`);
          del.addEventListener("pointerdown", (ev) => { ev.stopPropagation(); });
          del.addEventListener("mousedown", (ev) => { ev.stopPropagation(); });
          del.onclick = (ev) => {
            ev.stopPropagation();
            widgets = widgets.filter(item => item.id !== w.id);
            markDirty();
            renderGrid();
          };
          right.appendChild(del);
        }
        head.appendChild(right);
      }

      const body = document.createElement("div");
      body.className = "syn-card-body";
      const payload = w.data || {};
      if (payload.drilldown_enabled === true && Array.isArray(payload.drilldown_states)) {
        // State-count cards remain interactive in edit mode; individual controls
        // stop pointer propagation so their clicks do not start widget dragging.
        body.style.pointerEvents = "auto";
      }
      if (payload.kind === "gauge") renderGauge(body, payload);
      else if (payload.kind === "line") renderLineChart(body, payload);
      else if (payload.kind === "bars") renderBars(body, payload);
      else if (payload.kind === "lights") renderLights(body, payload);
      else if (payload.kind === "kv") renderKV(body, payload);
      else if (payload.kind === "kpi") renderKPI(body, payload);
      else if (payload.kind === "table") renderTable(body, payload);
      else if (payload.kind === "pie") renderPie(body, payload);
      else if (payload.kind === "histogram") renderHistogram(body, payload);
      else if (payload.kind === "heatmap") renderHeatmap(body, payload);
      else if (payload.kind === "timeline") renderTimeline(body, payload);
      else if (payload.kind === "logs") renderLogs(body, payload);
      else if (payload.kind === "scatter") renderScatter(body, payload);
      else {
        const empty = document.createElement("div");
        empty.style.color = palette.muted;
        empty.textContent = "Sem dados.";
        body.appendChild(empty);
      }

      card.appendChild(head);
      card.appendChild(body);

      if (editable) {
        rz = document.createElement("div");
        rz.className = "syn-resize";
        rz.tabIndex = 0;
        rz.setAttribute("role", "button");
        rz.setAttribute("aria-label", `Redimensionar widget ${w.title || w.type || "sem título"}; use Shift+setas no widget`);
        rz.title = "Arraste para redimensionar; Shift+setas no widget";
        rz.style.color = palette.accent;
        rz.textContent = "◢";
        card.appendChild(rz);

        // Unified smooth drag engine (works in Shadow DOM, iframe, mouse & touch)
        const startDrag = (ev) => {
          if (ev.button !== undefined && ev.button !== 0) return;
          if (del && (ev.target === del || del.contains(ev.target))) return;
          if (rz && (ev.target === rz || rz.contains(ev.target))) return;
          if (activeInteraction) return;
          ev.preventDefault();
          ev.stopPropagation();

          activeInteraction = true;
          card.classList.add("dragging");
          const startX = ev.clientX;
          const startY = ev.clientY;
          const origLeft = gap + w.x * cellX;
          const origTop = verticalGap + w.y * cellY;
          const origX = w.x;
          const origY = w.y;
          let targetX = origX;
          let targetY = origY;
          showPlaceholder(targetX, targetY, w.w, w.h);

          if (ev.pointerId !== undefined && typeof card.setPointerCapture === "function") {
            try { card.setPointerCapture(ev.pointerId); } catch (_) {}
          }

          const onMove = (me) => {
            me.preventDefault();
            const dxPx = me.clientX - startX;
            const dyPx = me.clientY - startY;
            const maxLeft = gap + (cols - w.w) * cellX;
            const curLeft = Math.max(gap, Math.min(maxLeft, origLeft + dxPx));
            const cardHeightPx = w.h * rowHeight + (w.h - 1) * verticalGap;
            const maxTop = fullscreen ? Math.max(verticalGap, fullscreenGridHeight - cardHeightPx) : Infinity;
            const curTop = Math.max(verticalGap, Math.min(maxTop, origTop + dyPx));
            card.style.left = `${curLeft}px`;
            card.style.top = `${curTop}px`;

            targetX = Math.max(0, Math.min(cols - w.w, Math.round((curLeft - gap) / cellX)));
            targetY = Math.max(0, Math.round((curTop - verticalGap) / cellY));
            showPlaceholder(targetX, targetY, w.w, w.h);

            const neededH = computeGridHeight(targetY + w.h + 1);
            if (!fullscreen && neededH > grid.clientHeight) {
              grid.style.height = `${neededH}px`;
            }
          };

          const finish = () => {
            if (!activeInteraction) return;
            activeInteraction = false;
            card.classList.remove("dragging");
            hidePlaceholder();
            detach();
            const changed = (targetX !== origX || targetY !== origY);
            w.x = targetX;
            w.y = targetY;
            if (changed) {
              resolveCollisions(w);
              markDirty();
            }
            renderGrid();
          };

          function detach() {
            window.removeEventListener("pointermove", onMove, true);
            window.removeEventListener("pointerup", finish, true);
            window.removeEventListener("pointercancel", finish, true);
            window.removeEventListener("mousemove", onMove, true);
            window.removeEventListener("mouseup", finish, true);
            window.removeEventListener("blur", finish);
            activeCleanup = null;
          }

          activeCleanup = detach;
          window.addEventListener("pointermove", onMove, true);
          window.addEventListener("pointerup", finish, true);
          window.addEventListener("pointercancel", finish, true);
          window.addEventListener("mousemove", onMove, true);
          window.addEventListener("mouseup", finish, true);
          window.addEventListener("blur", finish);
        };

        card.addEventListener("keydown", (ev) => {
          if (!ev.key.startsWith("Arrow") || ev.target === del || ev.target === rz) return;
          ev.preventDefault();
          const delta = ev.shiftKey ? 1 : 1;
          if (ev.shiftKey) {
            if (ev.key === "ArrowRight") w.w = Math.min(cols - w.x, w.w + delta);
            else if (ev.key === "ArrowLeft") w.w = Math.max(2, w.w - delta);
            else if (ev.key === "ArrowDown") w.h = Math.min(8, w.h + delta);
            else if (ev.key === "ArrowUp") w.h = Math.max(1, w.h - delta);
          } else {
            if (ev.key === "ArrowRight") w.x = Math.min(cols - w.w, w.x + delta);
            else if (ev.key === "ArrowLeft") w.x = Math.max(0, w.x - delta);
            else if (ev.key === "ArrowDown") w.y += delta;
            else if (ev.key === "ArrowUp") w.y = Math.max(0, w.y - delta);
          }
          resolveCollisions(w);
          markDirty();
          renderGrid();
          const focused = grid.querySelector(`[data-widget-id="${CSS.escape(String(w.id || ""))}"]`);
          if (focused) focused.focus();
        });
        card.addEventListener("pointerdown", startDrag);
        card.addEventListener("mousedown", (ev) => {
          if (!activeInteraction && typeof window.PointerEvent === "undefined") {
            startDrag(ev);
          }
        });

        // Unified smooth resize engine
        const startResize = (ev) => {
          if (ev.button !== undefined && ev.button !== 0) return;
          if (activeInteraction) return;
          ev.preventDefault();
          ev.stopPropagation();

          activeInteraction = true;
          card.classList.add("dragging");
          const startX = ev.clientX;
          const startY = ev.clientY;
          const origW = w.w;
          const origH = w.h;
          const origWidthPx = origW * colW + (origW - 1) * gap;
          const origHeightPx = origH * rowHeight + (origH - 1) * verticalGap;
          let targetW = origW;
          let targetH = origH;
          showPlaceholder(w.x, w.y, targetW, targetH);

          if (ev.pointerId !== undefined && typeof rz.setPointerCapture === "function") {
            try { rz.setPointerCapture(ev.pointerId); } catch (_) {}
          }

          const onMove = (me) => {
            me.preventDefault();
            const curWpx = Math.max(2 * colW + gap, origWidthPx + (me.clientX - startX));
            const requestedHpx = Math.max(rowHeight, origHeightPx + (me.clientY - startY));
            const fullscreenMaxHpx = fullscreen
              ? Math.max(rowHeight, fullscreenGridHeight - (verticalGap + w.y * cellY))
              : 8 * rowHeight + 7 * verticalGap;
            const curHpx = Math.min(requestedHpx, fullscreenMaxHpx);
            const maxWpx = (cols - w.x) * colW + (cols - w.x - 1) * gap;
            card.style.width = `${Math.min(maxWpx, curWpx)}px`;
            card.style.height = `${Math.min(8 * rowHeight + 7 * verticalGap, curHpx)}px`;

            targetW = Math.max(2, Math.min(cols - w.x, Math.round((curWpx + gap) / cellX)));
            const requestedRows = fullscreen
              ? Math.floor((curHpx + verticalGap) / cellY)
              : Math.round((curHpx + verticalGap) / cellY);
            targetH = Math.max(1, Math.min(8, requestedRows));
            if (dim) dim.textContent = `${targetW}x${targetH}`;
            showPlaceholder(w.x, w.y, targetW, targetH);

            const neededH = computeGridHeight(w.y + targetH + 1);
            if (!fullscreen && neededH > grid.clientHeight) {
              grid.style.height = `${neededH}px`;
            }
          };

          const finish = () => {
            if (!activeInteraction) return;
            activeInteraction = false;
            card.classList.remove("dragging");
            hidePlaceholder();
            detach();
            const changed = (targetW !== origW || targetH !== origH);
            w.w = targetW;
            w.h = targetH;
            if (changed) {
              resolveCollisions(w);
              markDirty();
            }
            renderGrid();
          };

          function detach() {
            window.removeEventListener("pointermove", onMove, true);
            window.removeEventListener("pointerup", finish, true);
            window.removeEventListener("pointercancel", finish, true);
            window.removeEventListener("mousemove", onMove, true);
            window.removeEventListener("mouseup", finish, true);
            window.removeEventListener("blur", finish);
            activeCleanup = null;
          }

          activeCleanup = detach;
          window.addEventListener("pointermove", onMove, true);
          window.addEventListener("pointerup", finish, true);
          window.addEventListener("pointercancel", finish, true);
          window.addEventListener("mousemove", onMove, true);
          window.addEventListener("mouseup", finish, true);
          window.addEventListener("blur", finish);
        };

        rz.addEventListener("pointerdown", startResize);
        rz.addEventListener("mousedown", (ev) => {
          if (!activeInteraction && typeof window.PointerEvent === "undefined") {
            startResize(ev);
          }
        });
      }

      grid.appendChild(card);
      const applyCardScale = (width, height) => {
        if (width < 1 || height < 1 || !card.isConnected) return;

        const itemCount = Math.min(8, (payload.items || []).length);
        const rowCount = (payload.rows || []).length;
        const seriesCount = (payload.series || []).length;
        const lightCount = (payload.kind === "lights") ? (payload.items || []).length : 0;
        const lightsPerRow = Math.max(1, Math.floor(width / 110));
        let baseHeight = 185;
        if (payload.kind === "bars") baseHeight = Math.max(72, 22 + itemCount * 27);
        else if (payload.kind === "line") baseHeight = 184 + Math.ceil(Math.max(0, seriesCount - 3) / 3) * 15;
        else if (payload.kind === "kpi") baseHeight = 72;
        else if (payload.kind === "kv") baseHeight = Math.max(56, 16 + rowCount * 22);
        else if (payload.kind === "lights") baseHeight = Math.max(48, 14 + Math.ceil(lightCount / lightsPerRow) * 30);
        else if (payload.kind === "pie") baseHeight = 150;
        else if (payload.kind === "histogram") baseHeight = Math.max(130, 24 + itemCount * 24);
        else if (payload.kind === "heatmap") baseHeight = 125;
        else if (payload.kind === "timeline") baseHeight = Math.max(70, 28 + itemCount * 26);
        else if (payload.kind === "table" || payload.kind === "logs") baseHeight = Math.max(110, Math.min(230, 34 + rowCount * 25));
        else if (payload.kind === "scatter") baseHeight = 190;

        // Fit against both tile axes. Then measure actual overflow (including
        // wrapped legends/labels) and iteratively reduce until the whole widget
        // fits inside the available body, rather than scaling by an estimate.
        let scale = Math.max(0.12, Math.min(1.65, width / 360, height / baseHeight));
        for (let pass = 0; pass < 8; pass += 1) {
          const rounded = Math.round(scale * 1000) / 1000;
          if (Math.abs(Number(card.dataset.widgetScale || 0) - rounded) > 0.004) {
            card.dataset.widgetScale = String(rounded);
            card.style.setProperty("--syn-widget-scale", String(rounded));
          }
          const bodyWidth = body.clientWidth;
          const bodyHeight = body.clientHeight;
          if (bodyWidth < 1 || bodyHeight < 1) break;
          const overflowX = body.scrollWidth > bodyWidth + 1 ? bodyWidth / body.scrollWidth : 1;
          const overflowY = body.scrollHeight > bodyHeight + 1 ? bodyHeight / body.scrollHeight : 1;
          const correction = Math.min(overflowX, overflowY);
          if (correction >= 0.995 || scale <= 0.12) break;
          scale = Math.max(0.12, scale * correction * 0.97);
        }
        const finalScale = Math.round(scale * 1000) / 1000;
        if (Math.abs(Number(card.dataset.widgetScale || 0) - finalScale) > 0.004) {
          card.dataset.widgetScale = String(finalScale);
          card.style.setProperty("--syn-widget-scale", String(finalScale));
        }
      };
      let resizeFrame = 0;
      let latestContentSize = null;
      const cardResizeObserver = new ResizeObserver((entries) => {
        const entry = entries[0];
        if (!entry) return;
        latestContentSize = { width: entry.contentRect.width, height: entry.contentRect.height };
        if (latestContentSize.width < 1 || latestContentSize.height < 1 || resizeFrame) return;
        resizeFrame = requestAnimationFrame(() => {
          resizeFrame = 0;
          const size = latestContentSize;
          if (size) applyCardScale(size.width, size.height);
        });
      });
      cardResizeObserver.observe(body);
      cardResizeObservers.push(cardResizeObserver);
    }
  }

  renderGrid();
  if (previousRoot) previousRoot.remove();
  if (fullscreen) {
    const doc = parentElement.ownerDocument || document;
    for (const oldHost of doc.querySelectorAll('[data-synapse-dashboard-fullscreen-host="1"]')) {
      if (oldHost === layoutHost) continue;
      releaseFullscreenHost(oldHost);
      if (oldHost.style) for (const property of ["position", "left", "right", "top", "bottom", "width", "height", "min-height", "max-height", "box-sizing", "z-index", "overflow"]) oldHost.style.removeProperty(property);
      oldHost.removeAttribute("data-synapse-dashboard-fullscreen-host");
    }
    doc.querySelectorAll(".syn-fullscreen-root").forEach(root => { if (root !== mount) root.remove(); });
    parentElement.querySelectorAll(":scope > .syn-wrap, :scope > .nv-wrap, :scope > .syn-dashboard-inline-style")
      .forEach(node => node.remove());
  }
  const ro = new ResizeObserver(() => {
    const newW = Math.round(wrap.clientWidth || grid.clientWidth || 0);
    const newH = Math.round(wrap.clientHeight || 0);
    if (!activeInteraction && newW > 100 && (Math.abs(newW - lastGridWidth) > 3 || Math.abs(newH - lastGridHeight) > 3)) {
      renderGrid();
    }
  });
  ro.observe(wrap);
  const cleanup = () => {
    ro.disconnect();
    for (const observer of cardResizeObservers) observer.disconnect();
    cardResizeObservers.length = 0;
    if (activeCleanup) {
      activeCleanup();
      activeCleanup = null;
    }
  };
  if (fullscreen) layoutHost.__synapseDashboardCleanup = cleanup;
  return cleanup;
}
"""

_MAP_CSS = """
.nv-wrap { font-family: system-ui, -apple-system, sans-serif; box-sizing:border-box; width:100%; }
.nv-toolbar { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:10px; flex-wrap:wrap; }
.nv-btn { cursor:pointer; border-radius:8px; padding:6px 14px; font-weight:600; font-size:13px; border:1px solid transparent; }
.nv-map-viewport { width:100%; max-width:100%; overflow:auto; border-radius:10px; }
.nv-stage { position:relative; width:100%; min-width:100%; min-height:360px; border-radius:10px; overflow:hidden; user-select:none; -webkit-user-select:none; display:block; }
.nv-bg { display:block; pointer-events:none; max-width:none; max-height:none; object-fit:contain; }
.nv-marker { position:absolute; transform:translate(-50%, -50%); display:inline-flex; align-items:center; gap:6px; padding:5px 10px; border-radius:999px; font-size:12px; font-weight:700; box-shadow:0 4px 14px rgba(0,0,0,0.45); white-space:nowrap; z-index:10; }
.nv-marker.editable { cursor:grab; touch-action:none; }
.nv-marker.editable:active { cursor:grabbing; z-index:30; }
.nv-wrap :focus-visible { outline:3px solid #FBBF24 !important; outline-offset:3px !important; }
@media (prefers-reduced-motion: reduce) { .nv-wrap *, .nv-wrap *::before { scroll-behavior:auto !important; animation-duration:0.01ms !important; animation-iteration-count:1 !important; transition-duration:0.01ms !important; } }
.nv-dot { width:11px; height:11px; border-radius:50%; display:inline-block; flex:0 0 auto; }
@keyframes nvPulse { 0% { box-shadow: 0 0 0 0 rgba(239,68,68,0.75); } 70% { box-shadow: 0 0 0 12px rgba(239,68,68,0); } 100% { box-shadow: 0 0 0 0 rgba(239,68,68,0); } }
.nv-pulse-crit { animation: nvPulse 1.5s infinite; }
"""

_MAP_JS = r"""
const MAP_INLINE_CSS = `
.nv-wrap { font-family: system-ui, -apple-system, sans-serif; box-sizing:border-box; width:100%; }
.nv-toolbar { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:10px; flex-wrap:wrap; }
.nv-btn { cursor:pointer; border-radius:8px; padding:6px 14px; font-weight:600; font-size:13px; border:1px solid transparent; }
.nv-map-viewport { width:100%; max-width:100%; overflow:auto; border-radius:10px; }
.nv-stage { position:relative; width:100%; min-width:100%; min-height:360px; border-radius:10px; overflow:hidden; user-select:none; -webkit-user-select:none; display:block; }
.nv-bg { display:block; pointer-events:none; max-width:none; max-height:none; object-fit:contain; }
.nv-marker { position:absolute; transform:translate(-50%, -50%); display:inline-flex; align-items:center; gap:6px; padding:5px 10px; border-radius:999px; font-size:12px; font-weight:700; box-shadow:0 4px 14px rgba(0,0,0,0.45); white-space:nowrap; z-index:10; }
.nv-marker.editable { cursor:grab; touch-action:none; }
.nv-marker.editable:active { cursor:grabbing; z-index:30; }
.nv-wrap :focus-visible { outline:3px solid #FBBF24 !important; outline-offset:3px !important; }
@media (prefers-reduced-motion: reduce) { .nv-wrap *, .nv-wrap *::before { scroll-behavior:auto !important; animation-duration:0.01ms !important; animation-iteration-count:1 !important; transition-duration:0.01ms !important; } }
.nv-dot { width:11px; height:11px; border-radius:50%; display:inline-block; flex:0 0 auto; }
@keyframes nvPulse { 0% { box-shadow: 0 0 0 0 rgba(239,68,68,0.75); } 70% { box-shadow: 0 0 0 12px rgba(239,68,68,0); } 100% { box-shadow: 0 0 0 0 rgba(239,68,68,0); } }
.nv-pulse-crit { animation: nvPulse 1.5s infinite; }
`;

export default function(component) {
  const { data, parentElement, setTriggerValue } = component;
  const fullscreen = Boolean(data?.fullscreen);
  const fullscreenFull = Boolean(data?.fullscreen_full);
  if (!data) return;

  const previousRoot = fullscreen ? parentElement.querySelector(":scope > .syn-fullscreen-root") : null;
  const layoutHost = parentElement.host || parentElement.parentElement || parentElement;
  let mount = parentElement;
  const clearFullscreenHostStyles = () => {
    if (!layoutHost.style) return;
    for (const property of ["position", "left", "right", "top", "bottom", "width", "height", "min-height", "max-height", "box-sizing", "z-index", "overflow"]) {
      layoutHost.style.removeProperty(property);
    }
    layoutHost.removeAttribute("data-synapse-dashboard-fullscreen-host");
  };
  if (fullscreen) {
    // Keep any preceding keyed map mounted until this replacement is complete.
    if (layoutHost.style) {
      layoutHost.setAttribute("data-synapse-dashboard-fullscreen-host", "1");
      // Bypass zero-height flex/auto-sized Streamlit ancestors in fullscreen.
      layoutHost.style.position = "fixed";
      layoutHost.style.left = "0";
      layoutHost.style.right = "0";
      layoutHost.style.top = "5rem";
      layoutHost.style.bottom = "44px";
      layoutHost.style.left = "0px";
      layoutHost.style.right = "0px";
      layoutHost.style.width = "auto";
      layoutHost.style.height = "auto";
      layoutHost.style.boxSizing = "border-box";
      layoutHost.style.minHeight = "0px";
      layoutHost.style.maxHeight = "none";
      layoutHost.style.zIndex = "3";
      layoutHost.style.overflow = "hidden";
    }
    mount = document.createElement("div");
    mount.className = "syn-fullscreen-root";
    mount.style.cssText = "position:absolute;inset:0;width:100%;height:100%;min-height:0;overflow:hidden;";
    layoutHost.__synapseDashboardRoot = mount;
    parentElement.appendChild(mount);
  } else {
    // The map component reuses its host on the return rerun as well.
    if (parentElement.querySelectorAll) parentElement.querySelectorAll(".syn-fullscreen-root").forEach(root => root.remove());
    clearFullscreenHostStyles();
    parentElement.innerHTML = "";
  }

  const styleEl = document.createElement("style");
  styleEl.className = "syn-dashboard-inline-style";
  styleEl.textContent = MAP_INLINE_CSS;
  mount.appendChild(styleEl);

  const palette = data.palette || {
    background: "#0E1117", surface: "#161B22", text: "#E6EDF3",
    muted: "#A7B3C2", accent: "#55C2E8", border: "#303B49"
  };
  if (fullscreen) mount.style.background = palette.background;
  const editable = Boolean(data.editable);
  const fullscreenAspectRatio = Math.max(0.3, Number(data.fullscreen_aspect_ratio) || (16 / 9));
  let markers = (data.markers || []).map(m => ({ ...m }));
  let activeCleanup = null;
  let markerDraftTimer = null;
  const emitMarkerDraft = () => {
    if (markerDraftTimer) clearTimeout(markerDraftTimer);
    markerDraftTimer = setTimeout(() => {
      const clean = markers.map(m => ({
        id: m.id, kind: m.kind, label: m.label,
        machine_id: m.machine_id ?? null,
        service_name: m.service_name || "",
        snmp_target_name: m.snmp_target_name || "",
        source_kind: m.source_kind || "",
        source_key: m.source_key || "",
        unit: m.unit || "",
        x_pct: Number(m.x_pct), y_pct: Number(m.y_pct)
      }));
      setTriggerValue("markers_saved", clean);
    }, 300);
  };

  const wrap = document.createElement("div");
  wrap.className = "nv-wrap";
  wrap.style.color = palette.text;
  if (fullscreen) {
    wrap.style.height = "100%";
    wrap.style.display = "flex";
    wrap.style.flexDirection = "column";
    wrap.style.alignItems = "center";
    wrap.style.justifyContent = "center";
    wrap.style.overflow = "hidden";
  }
  mount.appendChild(wrap);

  if (editable) {
    const tb = document.createElement("div");
    tb.className = "nv-toolbar";
    const hint = document.createElement("span");
    hint.style.cssText = `font-size:12px;color:${palette.muted};`;
    hint.textContent = "Modo edição de Mapa: arraste os marcadores. As posições são guardadas temporariamente; use Salvar dashboard para torná-las permanentes.";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "nv-btn";
    btn.style.background = palette.accent;
    btn.style.color = "#0B1220";
    btn.textContent = "Guardar rascunho de posições";
    btn.onclick = emitMarkerDraft;
    tb.appendChild(hint);
    tb.appendChild(btn);
    wrap.appendChild(tb);
  }

  const scaleBar = document.createElement("div");
  scaleBar.style.cssText = `display:flex;align-items:center;gap:8px;margin:0 0 8px;color:${palette.muted};font-size:12px;`;
  const scaleLabel = document.createElement("label");
  scaleLabel.textContent = "Redimensionar imagem:";
  const scaleSelect = document.createElement("select");
  scaleSelect.style.cssText = `background:${palette.surface};color:${palette.text};border:1px solid ${palette.border};border-radius:6px;padding:5px 8px;`;
  [["fit","Ajustar à tela"],["50","50%"],["75","75%"],["100","100%"],["125","125%"],["150","150%"],["200","200%"]].forEach(([value,label]) => {
    const option = document.createElement("option"); option.value = value; option.textContent = label; scaleSelect.appendChild(option);
  });
  const scaleStorageKey = `synapse-map-scale-${String(data.map_id || "default")}`;
  try { const saved = localStorage.getItem(scaleStorageKey); if (["fit","50","75","100","125","150","200"].includes(saved)) scaleSelect.value = saved; } catch (_) {}
  scaleBar.appendChild(scaleLabel); scaleBar.appendChild(scaleSelect); wrap.appendChild(scaleBar);
  if (fullscreen) scaleBar.style.display = "none";

  const viewport = document.createElement("div");
  viewport.className = "nv-map-viewport";
  if (fullscreen) viewport.style.cssText = "flex:1 1 auto;min-height:0;height:100%;overflow:auto;display:flex;justify-content:center;align-items:center;";
  const stage = document.createElement("div");
  stage.className = "nv-stage";
  stage.style.position = "relative";
  stage.style.background = palette.surface;
  stage.style.border = `1px solid ${palette.border}`;
  viewport.appendChild(stage);
  wrap.appendChild(viewport);

  let bgImage = null;
  const resizeBackground = () => {
    if (fullscreen) {
      const availableWidth = Math.max(1, mount.clientWidth || layoutHost.clientWidth || wrap.clientWidth || window.innerWidth || 960);
      const availableHeight = Math.max(1, mount.clientHeight || layoutHost.clientHeight || wrap.clientHeight || window.innerHeight || 800);
      const frameWidth = fullscreenFull ? availableWidth : Math.min(availableWidth, availableHeight * fullscreenAspectRatio);
      const frameHeight = fullscreenFull ? availableHeight : Math.min(availableHeight, availableWidth / fullscreenAspectRatio);
      viewport.style.flex = "0 0 auto";
      viewport.style.width = `${Math.max(1, Math.floor(frameWidth))}px`;
      viewport.style.height = `${Math.max(1, Math.floor(frameHeight))}px`;
      viewport.style.maxWidth = "100%";
    }
    if (!bgImage || !bgImage.naturalWidth || !bgImage.naturalHeight) {
      if (fullscreen) { stage.style.width = `${viewport.clientWidth}px`; stage.style.height = `${viewport.clientHeight}px`; }
      return;
    }
    const fitScale = fullscreen
      ? Math.min((viewport.clientWidth || 800) / bgImage.naturalWidth, (viewport.clientHeight || 600) / bgImage.naturalHeight)
      : Math.min((wrap.clientWidth || 800) / bgImage.naturalWidth, 680 / bgImage.naturalHeight, 1);
    const factor = scaleSelect.value === "fit" ? 1 : Number(scaleSelect.value) / 100;
    const scale = fitScale * factor;
    const width = Math.max(1, Math.round(bgImage.naturalWidth * scale));
    const height = Math.max(1, Math.round(bgImage.naturalHeight * scale));
    stage.style.width = `${width}px`; stage.style.height = `${height}px`; stage.style.minWidth = "0"; stage.style.minHeight = "0";
    bgImage.style.width = `${width}px`; bgImage.style.height = `${height}px`;
    if (fullscreen) {
      viewport.style.justifyContent = width <= viewport.clientWidth ? "center" : "flex-start";
      viewport.style.alignItems = height <= viewport.clientHeight ? "center" : "flex-start";
    }
  };
  scaleSelect.addEventListener("change", () => {
    try { localStorage.setItem(scaleStorageKey, scaleSelect.value); } catch (_) {}
    resizeBackground();
  });
  const scaleResizeObserver = new ResizeObserver(resizeBackground);
  scaleResizeObserver.observe(wrap);

  if (data.bg_data_url) {
    const img = document.createElement("img");
    img.className = "nv-bg";
    img.src = data.bg_data_url;
    bgImage = img;
    img.onload = resizeBackground;
    img.alt = "Planta / Topologia de monitoramento";
    img.ondragstart = (ev) => { ev.preventDefault(); return false; };
    stage.appendChild(img);
  } else {
    const empty = document.createElement("div");
    empty.style.cssText = `padding:60px 24px;text-align:center;color:${palette.muted};font-size:13px;`;
    empty.textContent = "Envie uma imagem de fundo (planta, rack ou topologia de rede) para posicionar os marcadores de status.";
    stage.appendChild(empty);
  }

  for (const m of markers) {
    const color = m.color || "#94A3B8";
    const badge = document.createElement("div");
    badge.className = "nv-marker" + (editable ? " editable" : "");
    badge.style.position = "absolute";
    badge.style.left = `${m.x_pct}%`;
    badge.style.top = `${m.y_pct}%`;
    badge.style.background = `${palette.background}E6`;
    badge.style.border = `2px solid ${color}`;
    badge.style.color = palette.text;
    badge.title = m.tooltip || m.label;
    badge.setAttribute("aria-label", m.tooltip || m.label || "Marcador de monitoração");
    if (editable) {
      badge.tabIndex = 0;
      badge.setAttribute("role", "group");
      badge.setAttribute("aria-label", `${m.tooltip || m.label || "Marcador de monitoração"}. Use as setas para mover.`);
    }
    badge.ondragstart = (ev) => { ev.preventDefault(); return false; };

    const dot = document.createElement("span");
    dot.className = "nv-dot" + (m.status === "CRIT" ? " nv-pulse-crit" : "");
    dot.style.background = color;
    badge.appendChild(dot);

    const lbl = document.createElement("span");
    lbl.textContent = m.label || "Item";
    badge.appendChild(lbl);

    if (editable) {
      const removeMarker = document.createElement("button");
      removeMarker.type = "button";
      removeMarker.className = "syn-del";
      removeMarker.textContent = "×";
      removeMarker.title = "Remover marcador";
      removeMarker.setAttribute("aria-label", `Remover marcador ${m.label || "sem rótulo"}`);
      removeMarker.style.color = "#EF4444";
      removeMarker.addEventListener("pointerdown", ev => ev.stopPropagation());
      removeMarker.addEventListener("click", ev => {
        ev.stopPropagation();
        markers = markers.filter(item => item.id !== m.id);
        emitMarkerDraft();
        badge.remove();
      });
      badge.appendChild(removeMarker);
      badge.addEventListener("keydown", ev => {
        if (!ev.key.startsWith("Arrow")) return;
        ev.preventDefault();
        const step = ev.shiftKey ? 5 : 1;
        if (ev.key === "ArrowLeft") m.x_pct = Math.max(2, Number(m.x_pct) - step);
        if (ev.key === "ArrowRight") m.x_pct = Math.min(98, Number(m.x_pct) + step);
        if (ev.key === "ArrowUp") m.y_pct = Math.max(2, Number(m.y_pct) - step);
        if (ev.key === "ArrowDown") m.y_pct = Math.min(98, Number(m.y_pct) + step);
        badge.style.left = `${m.x_pct}%`;
        badge.style.top = `${m.y_pct}%`;
        emitMarkerDraft();
      });
      const startMarkerDrag = (ev) => {
        if (ev.button !== undefined && ev.button !== 0) return;
        ev.preventDefault();
        ev.stopPropagation();
        if (ev.pointerId !== undefined && typeof badge.setPointerCapture === "function") {
          try { badge.setPointerCapture(ev.pointerId); } catch (_) {}
        }
        const onMove = (me) => {
          me.preventDefault();
          const rect = stage.getBoundingClientRect();
          if (rect.width <= 0 || rect.height <= 0) return;
          const xp = Math.max(2, Math.min(98, ((me.clientX - rect.left) / rect.width) * 100));
          const yp = Math.max(2, Math.min(98, ((me.clientY - rect.top) / rect.height) * 100));
          m.x_pct = Math.round(xp * 100) / 100;
          m.y_pct = Math.round(yp * 100) / 100;
          badge.style.left = `${m.x_pct}%`;
          badge.style.top = `${m.y_pct}%`;
        };
        const onUp = () => {
          window.removeEventListener("pointermove", onMove, true);
          window.removeEventListener("pointerup", onUp, true);
          window.removeEventListener("pointercancel", onUp, true);
          window.removeEventListener("mousemove", onMove, true);
          window.removeEventListener("mouseup", onUp, true);
          activeCleanup = null;
          emitMarkerDraft();
        };
        activeCleanup = onUp;
        window.addEventListener("pointermove", onMove, true);
        window.addEventListener("pointerup", onUp, true);
        window.addEventListener("pointercancel", onUp, true);
        window.addEventListener("mousemove", onMove, true);
        window.addEventListener("mouseup", onUp, true);
      };
      badge.addEventListener("pointerdown", startMarkerDrag);
    }

    stage.appendChild(badge);
  }

  if (previousRoot) previousRoot.remove();
  if (fullscreen) {
    const doc = parentElement.ownerDocument || document;
    for (const oldHost of doc.querySelectorAll('[data-synapse-dashboard-fullscreen-host="1"]')) {
      if (oldHost === layoutHost) continue;
      const cleanup = oldHost.__synapseDashboardCleanup;
      if (typeof cleanup === "function") cleanup();
      delete oldHost.__synapseDashboardCleanup;
      const root = oldHost.__synapseDashboardRoot;
      if (root) root.remove();
      delete oldHost.__synapseDashboardRoot;
      if (oldHost.style) for (const property of ["position", "left", "right", "top", "bottom", "width", "height", "min-height", "max-height", "box-sizing", "z-index", "overflow"]) oldHost.style.removeProperty(property);
      oldHost.removeAttribute("data-synapse-dashboard-fullscreen-host");
    }
    doc.querySelectorAll(".syn-fullscreen-root").forEach(root => { if (root !== mount) root.remove(); });
    parentElement.querySelectorAll(":scope > .syn-wrap, :scope > .nv-wrap, :scope > .syn-dashboard-inline-style")
      .forEach(node => node.remove());
  }
  return () => {
    if (activeCleanup) activeCleanup();
    scaleResizeObserver.disconnect();
  };
}
"""

_GRID_COMPONENT = None
_MAP_COMPONENT = None


def get_dashboard_grid_component():
    global _GRID_COMPONENT
    if _GRID_COMPONENT is None:
        _GRID_COMPONENT = st.components.v2.component(
            "synapse_dashboard_grid",
            html='<div class="syn-mount"></div>',
            css=_GRID_CSS,
            js=_GRID_JS,
        )
    return _GRID_COMPONENT


def get_dashboard_map_component():
    global _MAP_COMPONENT
    if _MAP_COMPONENT is None:
        _MAP_COMPONENT = st.components.v2.component(
            "synapse_dashboard_map",
            html='<div class="nv-mount"></div>',
            css=_MAP_CSS,
            js=_MAP_JS,
        )
    return _MAP_COMPONENT
