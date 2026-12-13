"""Bidirectional Streamlit v2 components for Grafana-style drag/resize dashboards and NagVis-style maps."""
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
.syn-card-head { display:flex; align-items:center; justify-content:space-between; padding:7px 10px; font-size:13px; font-weight:600; gap:6px; flex:0 0 auto; touch-action:none; }
.syn-card-head.draggable { cursor:grab; }
.syn-card.dragging .syn-card-head.draggable { cursor:grabbing; }
.syn-card-body { flex:1 1 auto; padding:8px 10px; overflow:auto; display:flex; flex-direction:column; justify-content:center; align-items:stretch; min-height:0; }
.syn-card.editable .syn-card-body { pointer-events:none; }
.syn-resize { position:absolute; right:0; bottom:0; width:22px; height:22px; cursor:nwse-resize; display:flex; align-items:flex-end; justify-content:flex-end; padding:3px; opacity:0.85; touch-action:none; z-index:20; }
.syn-resize:hover { opacity:1; }
.syn-del { cursor:pointer; background:transparent; border:none; font-size:14px; line-height:1; padding:2px 6px; border-radius:4px; pointer-events:auto; }
.syn-del:hover { background:rgba(239,68,68,0.16); }
.syn-pill { display:inline-flex; align-items:center; gap:5px; padding:3px 9px; border-radius:999px; font-size:11.5px; font-weight:600; margin:2px; white-space:nowrap; }
.syn-dot { width:8px; height:8px; border-radius:50%; display:inline-block; flex:0 0 auto; }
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
.syn-card-head { display:flex; align-items:center; justify-content:space-between; padding:7px 10px; font-size:13px; font-weight:600; gap:6px; flex:0 0 auto; touch-action:none; }
.syn-card-head.draggable { cursor:grab; }
.syn-card.dragging .syn-card-head.draggable { cursor:grabbing; }
.syn-card-body { flex:1 1 auto; padding:8px 10px; overflow:auto; display:flex; flex-direction:column; justify-content:center; align-items:stretch; min-height:0; }
.syn-card.editable .syn-card-body { pointer-events:none; }
.syn-resize { position:absolute; right:0; bottom:0; width:22px; height:22px; cursor:nwse-resize; display:flex; align-items:flex-end; justify-content:flex-end; padding:3px; opacity:0.85; touch-action:none; z-index:20; }
.syn-resize:hover { opacity:1; }
.syn-del { cursor:pointer; background:transparent; border:none; font-size:14px; line-height:1; padding:2px 6px; border-radius:4px; pointer-events:auto; }
.syn-del:hover { background:rgba(239,68,68,0.16); }
.syn-pill { display:inline-flex; align-items:center; gap:5px; padding:3px 9px; border-radius:999px; font-size:11.5px; font-weight:600; margin:2px; white-space:nowrap; }
.syn-dot { width:8px; height:8px; border-radius:50%; display:inline-block; flex:0 0 auto; }
.syn-hint { font-size:12px; opacity:0.85; }
.syn-dirty { font-size:11.5px; font-weight:700; padding:3px 8px; border-radius:999px; }
`;

export default function(component) {
  const { data, parentElement, setTriggerValue } = component;
  parentElement.innerHTML = "";
  if (!data) return;

  const styleEl = document.createElement("style");
  styleEl.textContent = GRID_INLINE_CSS;
  parentElement.appendChild(styleEl);

  const palette = data.palette || {
    background: "#0E1117", surface: "#161B22", text: "#E6EDF3",
    muted: "#A7B3C2", accent: "#55C2E8", border: "#303B49"
  };
  const editable = Boolean(data.editable);
  const cols = 12;
  const rowHeight = 115;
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
  let activeCleanup = null;

  const wrap = document.createElement("div");
  wrap.className = "syn-wrap";
  wrap.style.color = palette.text;
  parentElement.appendChild(wrap);

  let dirtyBadge = null;
  let btnSave = null;

  function markDirty() {
    dirty = true;
    if (dirtyBadge) {
      dirtyBadge.style.display = "inline-flex";
    }
    if (btnSave) {
      btnSave.textContent = "Salvar layout *";
    }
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
    hint.textContent = "Modo edição: clique e arraste qualquer gráfico para reposicionar, redimensione pelo canto inferior direito (◢) e clique em Salvar layout.";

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
    btnSave.textContent = "Salvar layout";
    btnSave.onclick = () => {
      const clean = widgets.map(w => ({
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
      setTriggerValue("layout_saved", clean);
    };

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
    wrapEl.style.cssText = "display:flex;flex-direction:column;align-items:center;justify-content:center;width:100%;height:100%;gap:4px;overflow:hidden;box-sizing:border-box;";

    const svgBox = document.createElement("div");
    svgBox.style.cssText = "flex:1 1 auto;min-height:0;width:100%;display:flex;align-items:center;justify-content:center;overflow:hidden;";

    const cx = 120, cy = 110, r = 84, sw = 16;
    const svg = svgEl("svg", {
      viewBox: "0 0 240 132",
      preserveAspectRatio: "xMidYMid meet",
      style: "width:100%;height:100%;max-width:270px;max-height:175px;display:block;"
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
      subEl.style.cssText = `flex:0 0 auto;width:100%;text-align:center;font-size:11px;line-height:1.25;color:${palette.muted};overflow-wrap:anywhere;padding:0 4px;box-sizing:border-box;`;
      subEl.textContent = subText;
      wrapEl.appendChild(subEl);
    }

    container.appendChild(wrapEl);
  }

  function renderKPI(container, payload) {
    const box = document.createElement("div");
    box.style.cssText = "display:flex;flex-direction:column;align-items:center;justify-content:center;height:100%;text-align:center;gap:6px;";
    const color = payload.color || palette.accent;
    const valEl = document.createElement("div");
    valEl.style.cssText = `font-size:28px;font-weight:800;line-height:1.1;color:${color};`;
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
      sub.style.cssText = `font-size:11px;color:${palette.muted};`;
      sub.textContent = payload.subtitle;
      box.appendChild(sub);
    }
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
    const svg = svgEl("svg", { viewBox: "0 0 360 164", width: "100%", height: "100%", preserveAspectRatio: "xMidYMid meet" });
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
    leg.style.cssText = "display:flex;gap:10px;flex-wrap:wrap;font-size:11px;margin-top:4px;";
    for (const s of series) {
      const item = document.createElement("span");
      item.style.cssText = "display:inline-flex;align-items:center;gap:4px;";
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
    list.style.cssText = "display:flex;flex-direction:column;gap:6px;width:100%;";
    for (const it of items.slice(0, 8)) {
      const row = document.createElement("div");
      const top = document.createElement("div");
      top.style.cssText = "display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:2px;gap:8px;";
      const name = document.createElement("span");
      name.style.cssText = "overflow:hidden;text-overflow:ellipsis;white-space:nowrap;";
      name.textContent = it.label || "";
      const val = document.createElement("span");
      val.style.cssText = "font-weight:600;flex:0 0 auto;";
      val.textContent = it.display || String(it.value || 0);
      top.appendChild(name);
      top.appendChild(val);
      const track = document.createElement("div");
      track.style.cssText = `width:100%;height:9px;border-radius:5px;background:${palette.border};overflow:hidden;`;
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
    box.style.cssText = "display:flex;flex-wrap:wrap;gap:6px;align-content:flex-start;";
    for (const it of items) {
      const color = it.color || "#94A3B8";
      const pill = document.createElement("span");
      pill.className = "syn-pill";
      pill.style.border = `1px solid ${color}`;
      pill.style.background = `${color}22`;
      pill.style.color = palette.text;
      pill.title = it.tooltip || "";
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
    tbl.style.cssText = "display:grid;grid-template-columns:auto 1fr;gap:4px 10px;font-size:12px;";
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

  function computeGridHeight(extraRow = 0) {
    let maxRow = 4;
    for (const w of widgets) maxRow = Math.max(maxRow, Number(w.y || 0) + Number(w.h || 2));
    maxRow = Math.max(maxRow, extraRow);
    return (maxRow + (editable ? 2 : 0)) * (rowHeight + gap) + gap;
  }

  function renderGrid() {
    if (activeInteraction) return;
    grid.innerHTML = "";
    const gridWidth = Math.max(360, grid.clientWidth || wrap.clientWidth || parentElement.clientWidth || 960);
    lastGridWidth = Math.round(gridWidth);
    const colW = (gridWidth - gap * (cols + 1)) / cols;
    const cellX = colW + gap;
    const cellY = rowHeight + gap;
    grid.style.height = `${computeGridHeight()}px`;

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
      placeholder.style.top = `${gap + gy * cellY}px`;
      placeholder.style.width = `${gw * colW + (gw - 1) * gap}px`;
      placeholder.style.height = `${gh * rowHeight + (gh - 1) * gap}px`;
    }

    function hidePlaceholder() {
      placeholder.style.display = "none";
    }

    for (const w of widgets) {
      const card = document.createElement("div");
      card.className = "syn-card" + (editable ? " editable" : "");
      card.dataset.widgetId = String(w.id || "");
      card.style.position = "absolute";
      card.style.background = palette.surface;
      card.style.border = `1px solid ${palette.border}`;
      const leftPx = gap + w.x * cellX;
      const topPx = gap + w.y * cellY;
      const widthPx = w.w * colW + (w.w - 1) * gap;
      const heightPx = w.h * rowHeight + (w.h - 1) * gap;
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
        dim.style.cssText = `font-size:11px;color:${palette.muted};`;
        dim.textContent = `${w.w}x${w.h}`;
        del = document.createElement("button");
        del.type = "button";
        del.className = "syn-del";
        del.style.color = "#EF4444";
        del.textContent = "✕";
        del.title = "Remover painel";
        del.addEventListener("pointerdown", (ev) => { ev.stopPropagation(); });
        del.addEventListener("mousedown", (ev) => { ev.stopPropagation(); });
        del.onclick = (ev) => {
          ev.stopPropagation();
          widgets = widgets.filter(item => item.id !== w.id);
          markDirty();
          renderGrid();
        };
        right.appendChild(dim);
        right.appendChild(del);
        head.appendChild(right);
      }

      const body = document.createElement("div");
      body.className = "syn-card-body";
      const payload = w.data || {};
      if (payload.kind === "gauge") renderGauge(body, payload);
      else if (payload.kind === "line") renderLineChart(body, payload);
      else if (payload.kind === "bars") renderBars(body, payload);
      else if (payload.kind === "lights") renderLights(body, payload);
      else if (payload.kind === "kv") renderKV(body, payload);
      else if (payload.kind === "kpi") renderKPI(body, payload);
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
        rz.title = "Arraste para redimensionar";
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
          const origTop = gap + w.y * cellY;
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
            const curTop = Math.max(gap, origTop + dyPx);
            card.style.left = `${curLeft}px`;
            card.style.top = `${curTop}px`;

            targetX = Math.max(0, Math.min(cols - w.w, Math.round((curLeft - gap) / cellX)));
            targetY = Math.max(0, Math.round((curTop - gap) / cellY));
            showPlaceholder(targetX, targetY, w.w, w.h);

            const neededH = computeGridHeight(targetY + w.h + 1);
            if (neededH > grid.clientHeight) {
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
          const origHeightPx = origH * rowHeight + (origH - 1) * gap;
          let targetW = origW;
          let targetH = origH;
          showPlaceholder(w.x, w.y, targetW, targetH);

          if (ev.pointerId !== undefined && typeof rz.setPointerCapture === "function") {
            try { rz.setPointerCapture(ev.pointerId); } catch (_) {}
          }

          const onMove = (me) => {
            me.preventDefault();
            const curWpx = Math.max(2 * colW + gap, origWidthPx + (me.clientX - startX));
            const curHpx = Math.max(rowHeight, origHeightPx + (me.clientY - startY));
            const maxWpx = (cols - w.x) * colW + (cols - w.x - 1) * gap;
            card.style.width = `${Math.min(maxWpx, curWpx)}px`;
            card.style.height = `${Math.min(8 * rowHeight + 7 * gap, curHpx)}px`;

            targetW = Math.max(2, Math.min(cols - w.x, Math.round((curWpx + gap) / cellX)));
            targetH = Math.max(1, Math.min(8, Math.round((curHpx + gap) / cellY)));
            if (dim) dim.textContent = `${targetW}x${targetH}`;
            showPlaceholder(w.x, w.y, targetW, targetH);

            const neededH = computeGridHeight(w.y + targetH + 1);
            if (neededH > grid.clientHeight) {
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
    }
  }

  renderGrid();
  const ro = new ResizeObserver(() => {
    const newW = Math.round(wrap.clientWidth || grid.clientWidth || 0);
    if (!activeInteraction && newW > 100 && Math.abs(newW - lastGridWidth) > 3) {
      renderGrid();
    }
  });
  ro.observe(wrap);
  return () => {
    ro.disconnect();
    if (activeCleanup) activeCleanup();
  };
}
"""

_NAGVIS_CSS = """
.nv-wrap { font-family: system-ui, -apple-system, sans-serif; box-sizing:border-box; width:100%; }
.nv-toolbar { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:10px; flex-wrap:wrap; }
.nv-btn { cursor:pointer; border-radius:8px; padding:6px 14px; font-weight:600; font-size:13px; border:1px solid transparent; }
.nv-stage { position:relative; width:100%; min-height:360px; border-radius:10px; overflow:hidden; user-select:none; -webkit-user-select:none; display:flex; align-items:center; justify-content:center; }
.nv-bg { width:100%; height:auto; display:block; pointer-events:none; max-height:680px; object-fit:contain; }
.nv-marker { position:absolute; transform:translate(-50%, -50%); display:inline-flex; align-items:center; gap:6px; padding:5px 10px; border-radius:999px; font-size:12px; font-weight:700; box-shadow:0 4px 14px rgba(0,0,0,0.45); white-space:nowrap; z-index:10; }
.nv-marker.editable { cursor:grab; touch-action:none; }
.nv-marker.editable:active { cursor:grabbing; z-index:30; }
.nv-dot { width:11px; height:11px; border-radius:50%; display:inline-block; flex:0 0 auto; }
@keyframes nvPulse { 0% { box-shadow: 0 0 0 0 rgba(239,68,68,0.75); } 70% { box-shadow: 0 0 0 12px rgba(239,68,68,0); } 100% { box-shadow: 0 0 0 0 rgba(239,68,68,0); } }
.nv-pulse-crit { animation: nvPulse 1.5s infinite; }
"""

_NAGVIS_JS = r"""
const NAGVIS_INLINE_CSS = `
.nv-wrap { font-family: system-ui, -apple-system, sans-serif; box-sizing:border-box; width:100%; }
.nv-toolbar { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:10px; flex-wrap:wrap; }
.nv-btn { cursor:pointer; border-radius:8px; padding:6px 14px; font-weight:600; font-size:13px; border:1px solid transparent; }
.nv-stage { position:relative; width:100%; min-height:360px; border-radius:10px; overflow:hidden; user-select:none; -webkit-user-select:none; display:flex; align-items:center; justify-content:center; }
.nv-bg { width:100%; height:auto; display:block; pointer-events:none; max-height:680px; object-fit:contain; }
.nv-marker { position:absolute; transform:translate(-50%, -50%); display:inline-flex; align-items:center; gap:6px; padding:5px 10px; border-radius:999px; font-size:12px; font-weight:700; box-shadow:0 4px 14px rgba(0,0,0,0.45); white-space:nowrap; z-index:10; }
.nv-marker.editable { cursor:grab; touch-action:none; }
.nv-marker.editable:active { cursor:grabbing; z-index:30; }
.nv-dot { width:11px; height:11px; border-radius:50%; display:inline-block; flex:0 0 auto; }
@keyframes nvPulse { 0% { box-shadow: 0 0 0 0 rgba(239,68,68,0.75); } 70% { box-shadow: 0 0 0 12px rgba(239,68,68,0); } 100% { box-shadow: 0 0 0 0 rgba(239,68,68,0); } }
.nv-pulse-crit { animation: nvPulse 1.5s infinite; }
`;

export default function(component) {
  const { data, parentElement, setTriggerValue } = component;
  parentElement.innerHTML = "";
  if (!data) return;

  const styleEl = document.createElement("style");
  styleEl.textContent = NAGVIS_INLINE_CSS;
  parentElement.appendChild(styleEl);

  const palette = data.palette || {
    background: "#0E1117", surface: "#161B22", text: "#E6EDF3",
    muted: "#A7B3C2", accent: "#55C2E8", border: "#303B49"
  };
  const editable = Boolean(data.editable);
  let markers = (data.markers || []).map(m => ({ ...m }));
  let activeCleanup = null;

  const wrap = document.createElement("div");
  wrap.className = "nv-wrap";
  wrap.style.color = palette.text;
  parentElement.appendChild(wrap);

  if (editable) {
    const tb = document.createElement("div");
    tb.className = "nv-toolbar";
    const hint = document.createElement("span");
    hint.style.cssText = `font-size:12px;color:${palette.muted};`;
    hint.textContent = "Modo edição NagVis: arraste cada marcador sobre a imagem de fundo para posicioná-lo e clique em Salvar posições.";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "nv-btn";
    btn.style.background = palette.accent;
    btn.style.color = "#0B1220";
    btn.textContent = "Salvar posições dos marcadores";
    btn.onclick = () => {
      const clean = markers.map(m => ({
        id: m.id, kind: m.kind, label: m.label,
        machine_id: m.machine_id ?? null,
        service_name: m.service_name || "",
        snmp_target_name: m.snmp_target_name || "",
        x_pct: Number(m.x_pct), y_pct: Number(m.y_pct)
      }));
      setTriggerValue("markers_saved", clean);
    };
    tb.appendChild(hint);
    tb.appendChild(btn);
    wrap.appendChild(tb);
  }

  const stage = document.createElement("div");
  stage.className = "nv-stage";
  stage.style.position = "relative";
  stage.style.background = palette.surface;
  stage.style.border = `1px solid ${palette.border}`;
  wrap.appendChild(stage);

  if (data.bg_data_url) {
    const img = document.createElement("img");
    img.className = "nv-bg";
    img.src = data.bg_data_url;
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
    badge.ondragstart = (ev) => { ev.preventDefault(); return false; };

    const dot = document.createElement("span");
    dot.className = "nv-dot" + (m.status === "CRIT" ? " nv-pulse-crit" : "");
    dot.style.background = color;
    badge.appendChild(dot);

    const lbl = document.createElement("span");
    lbl.textContent = m.label || "Item";
    badge.appendChild(lbl);

    if (m.metric_short) {
      const met = document.createElement("span");
      met.style.cssText = `font-size:11px;color:${palette.muted};font-weight:500;`;
      met.textContent = m.metric_short;
      badge.appendChild(met);
    }

    if (editable) {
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

  return () => {
    if (activeCleanup) activeCleanup();
  };
}
"""

_GRID_COMPONENT = None
_NAGVIS_COMPONENT = None


def get_grafana_grid_component():
    global _GRID_COMPONENT
    if _GRID_COMPONENT is None:
        _GRID_COMPONENT = st.components.v2.component(
            "synapse_grafana_grid",
            html='<div class="syn-mount"></div>',
            css=_GRID_CSS,
            js=_GRID_JS,
        )
    return _GRID_COMPONENT


def get_nagvis_map_component():
    global _NAGVIS_COMPONENT
    if _NAGVIS_COMPONENT is None:
        _NAGVIS_COMPONENT = st.components.v2.component(
            "synapse_nagvis_map",
            html='<div class="nv-mount"></div>',
            css=_NAGVIS_CSS,
            js=_NAGVIS_JS,
        )
    return _NAGVIS_COMPONENT
