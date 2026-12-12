// Outage Map web dashboard (for It's always DNS). All API strings render via textContent (never HTML).
"use strict";

const REFRESH_MS = 30000;
const MAP_W = 1000;
const MAP_H = 420;
const LAT_N = 82;
const LAT_S = -60;
const MIN_ZOOM = 1;
const MAX_ZOOM = 8;
const SOURCES = ["radar", "ioda", "statuspage", "bluesky"];
const SRC_LABEL = { radar: "Radar", ioda: "IODA", statuspage: "Status", bluesky: "Bluesky" };
const SRC_COLOR = { radar: "--series-2", ioda: "--series-4", statuspage: "--critical", bluesky: "--series-1" };

const REGIONS = {
  world: { lon: 0, lat: 11, k: 1 },
  na: { lon: -98, lat: 41, k: 2.5 },
  eu: { lon: 14, lat: 51, k: 4.1 },
  me: { lon: 44, lat: 27, k: 4.5 },
  ap: { lon: 116, lat: 14, k: 2.3 },
  sa: { lon: -61, lat: -19, k: 2.6 },
};

const state = {
  viewName: window.location.hash === "#cves" ? "cves" : "outages",
  hours: 24,
  query: "",
  layer: "outages",
  region: "world",
  selectedCC: "",
  countryReqId: 0,
  countryDetail: null,
  countryLoading: false,
  overview: null,
  mapData: null,
  timeline: null,
  cvesData: null,
  cveLoading: false,
  cveError: "",
  cveReqId: 0,
  cveFilter: "all",
  cveSort: "date",
  expandedCve: "",
  showSrc: new Set(SOURCES),
  world: null,
  worldP: null,
  countryEls: new Map(),
  byCC: new Map(),
  view: { tx: 0, ty: 0, k: 1 },
  drag: { active: false, moved: false, pointerId: null, downCC: "", startX: 0, startY: 0, startTx: 0, startTy: 0 },
  timer: null,
};

const $ = (id) => document.getElementById(id);
const regionNames = (() => { try { return new Intl.DisplayNames(["en"], { type: "region" }); } catch { return null; } })();
const nf = new Intl.NumberFormat();
const fmtTime = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
const fmtHour = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
const fmtDay = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c !== null && c !== undefined) node.append(c);
  return node;
}

function svgEl(tag, attrs) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, String(v));
  return node;
}

function safeUrl(raw) {
  if (!raw || typeof raw !== "string") return "";
  const s = raw.trim();
  return (s.startsWith("https://") || s.startsWith("http://")) ? s : "";
}

function linkOrText(label, url) {
  const safe = safeUrl(url);
  if (!safe) return document.createTextNode(label);
  return el("a", { href: safe, target: "_blank", rel: "noopener noreferrer", text: label });
}

function flag(cc) {
  if (!cc || cc.length !== 2) return "";
  const up = cc.toUpperCase();
  if (!/^[A-Z]{2}$/.test(up)) return "";
  return String.fromCodePoint(...[...up].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

function countryName(cc) {
  if (!cc) return "";
  const up = cc.toUpperCase();
  const entry = state.world && state.world.byId.get(up);
  if (entry && entry.name) return entry.name;
  const top = state.mapData && state.mapData.top_locations && state.mapData.top_locations[up];
  if (top && top.name) return top.name;
  try { return (regionNames && regionNames.of(up)) || up; } catch { return up; }
}

function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 90) return `${Math.round(s)}s ago`;
  if (s < 5400) return `${Math.round(s / 60)}m ago`;
  if (s < 172800) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

function spanText(sec) {
  const m = Math.max(1, Math.round(sec / 60));
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60), rem = m % 60;
  return h < 24 ? `${h}h ${rem}m` : `${Math.floor(h / 24)}d ${h % 24}h`;
}

function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function matchesQuery(...fields) {
  if (!state.query) return true;
  const q = state.query.toLowerCase();
  return fields.some((f) => String(f || "").toLowerCase().includes(q));
}

function project(lon, lat) {
  return [((lon + 180) / 360) * MAP_W, ((LAT_N - lat) / (LAT_N - LAT_S)) * MAP_H];
}

// ---------- tooltip ----------
const tip = $("tip");
function showTip(evt, title, rows) {
  tip.replaceChildren(
    el("div", { class: "t", text: title }),
    ...rows.map((r) => el("div", { class: "r" },
      r.cls ? el("i", { class: r.cls }) : null,
      r.bold ? el("b", { text: r.bold }) : null,
      el("span", { text: r.text })))
  );
  tip.style.display = "block";
  const pad = 14, w = tip.offsetWidth, h = tip.offsetHeight;
  let x = evt.clientX + pad, y = evt.clientY + pad;
  if (x + w > window.innerWidth - 8) x = evt.clientX - w - pad;
  if (y + h > window.innerHeight - 8) y = evt.clientY - h - pad;
  tip.style.left = `${Math.max(8, x)}px`;
  tip.style.top = `${Math.max(8, y)}px`;
}
function hideTip() { tip.style.display = "none"; }

// ---------- API & world polygons ----------
async function getJSON(url) {
  const r = await fetch(url, { cache: "no-store" });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

function ringsToPath(rings) {
  const parts = [];
  for (const flat of rings) {
    let x = 0, y = 0;
    for (let i = 0; i < flat.length; i += 2) {
      x += flat[i];
      y += flat[i + 1];
      const [px, py] = project(x / 10, y / 10);
      parts.push(`${i ? "L" : "M"}${px.toFixed(1)},${py.toFixed(1)}`);
    }
    parts.push("Z");
  }
  return parts.join("");
}

function buildCountrySvg() {
  const layer = $("map-countries");
  if (!layer || !state.world) return;
  const frag = document.createDocumentFragment();
  state.countryEls.clear();
  for (const c of state.world.countries) {
    const attrs = { class: c.id ? "country" : "country no-id", d: c.d };
    if (c.id) attrs["data-cc"] = c.id;
    const p = svgEl("path", attrs);
    frag.append(p);
    if (c.id) state.countryEls.set(c.id, p);
  }
  layer.replaceChildren(frag);
}

function loadWorld() {
  if (!state.worldP) {
    state.worldP = getJSON("/world.json").then((w) => {
      const byId = new Map();
      const countries = (w.countries || []).map((c) => {
        const entry = { id: c.id || "", name: c.name || c.id || "", c: c.c, d: ringsToPath(c.r || []) };
        if (entry.id) byId.set(entry.id, entry);
        return entry;
      });
      state.world = { countries, byId, centroids: w.centroids || {} };
      buildCountrySvg();
    }).catch((err) => { state.worldP = null; throw err; });
  }
  return state.worldP;
}

// ---------- View Switching ----------
function setView(name, updateHash) {
  const target = name === "cves" ? "cves" : "outages";
  state.viewName = target;
  $("view-outages").hidden = target !== "outages";
  $("view-cves").hidden = target !== "cves";
  $("range").hidden = target !== "outages";
  for (const b of $("view-switch").querySelectorAll("button[data-view]")) {
    b.setAttribute("aria-pressed", String(b.dataset.view === target));
  }
  $("search").placeholder = target === "cves"
    ? "Filter CVE ID, vendor, product, CWE, description…"
    : "Filter services, ASNs, countries, causes…";
  if (updateHash) {
    const nextHash = target === "cves" ? "#cves" : "#outages";
    if (window.location.hash !== nextHash) {
      try { history.replaceState(null, "", nextHash); } catch { window.location.hash = nextHash; }
    }
  }
  hideTip();
  if (target === "cves") {
    const staleOrExpired = !state.cvesData
      || state.cvesData.stale
      || !(state.cvesData.cves && state.cvesData.cves.length)
      || (state.cvesData.cached_at && (Date.now() / 1000 - state.cvesData.cached_at) >= 3600);
    if (staleOrExpired && !state.cveLoading) loadCves(false);
    else renderCves();
  } else {
    renderTimeline();
  }
}

// ---------- Header, banners, KPI tiles ----------
function pill(cls, text, title) {
  return el("span", { class: `pill ${cls}`, title }, el("span", { class: "dot" }), text);
}

function renderStatus(o) {
  const s = o.sources || {};
  const k = o.kpis || {};
  const spCls = s.statuspage ? (s.statuspage.status === "ok" ? "ok" : s.statuspage.status === "degraded" ? "warn" : "bad") : "";
  const rdCls = s.radar ? (s.radar.status === "ok" ? "ok" : s.radar.status === "disabled" ? "" : "bad") : "";
  const ioCls = s.ioda ? (s.ioda.status === "ok" ? "ok" : "bad") : "";
  const bsCls = s.bluesky ? (s.bluesky.status === "ok" ? "ok" : "bad") : "";
  const ppm = k.bluesky_ppm ? `${nf.format(Math.round(k.bluesky_ppm))}/m` : "0/m";

  $("status").replaceChildren(
    pill(spCls, `Status ${k.feeds_ok || 0}/${k.feeds_total || 0}`),
    pill(rdCls, s.radar && s.radar.status === "disabled" ? "Radar disabled" : "Cloudflare Radar"),
    pill(ioCls, "IODA v2"),
    pill(bsCls, `Bluesky ${ppm}`)
  );

  const banners = [];
  for (const inc of o.active_outages || []) {
    if (inc.baselined) continue;
    const isWarn = inc.state === "early";
    banners.push(el("div", { class: `banner${isWarn ? " warn" : ""}` },
      el("strong", { text: `${isWarn ? "Early signal" : "Confirmed outage"}: ${inc.label}` }),
      `${inc.summary} (${(inc.sources || []).join(", ")}) `
    ));
  }
  for (const [, msg] of Object.entries(o.problems || {})) {
    banners.push(el("div", { class: "banner warn" }, el("strong", { text: "Collector problem:" }), msg));
  }
  $("banners").replaceChildren(...banners);
}

function tile(label, value, sub, extraClass) {
  return el("div", { class: `tile${extraClass ? " " + extraClass : ""}` },
    el("div", { class: "label", text: label }),
    el("div", { class: "value", text: value }),
    sub ? el("div", { class: "sub", text: sub }) : null);
}

function renderTiles(o) {
  const k = o.kpis || {};
  const rangeTxt = o.hours <= 24 ? "last 24 hours" : `last ${Math.round(o.hours / 24)} days`;
  const activeTotal = (k.active_confirmed || 0) + (k.active_early || 0);
  const heroCls = k.active_confirmed > 0 ? "hero alert" : "hero good";
  $("tiles").replaceChildren(
    tile("Active outages", nf.format(activeTotal), `${k.active_confirmed || 0} confirmed · ${k.active_early || 0} early`, heroCls),
    tile("Global Radar & IODA", nf.format(k.global_events || 0), `events in ${rangeTxt}`),
    tile("Official status feeds", `${k.feeds_ok || 0}/${k.feeds_total || 0}`, k.feeds_outage ? `${k.feeds_outage} impacted` : "all operational"),
    tile("Bluesky stream", `${nf.format(Math.round(k.bluesky_ppm || 0))}/m`, k.bluesky_spiking ? `${k.bluesky_spiking} spiking` : "baseline quiet"),
    tile("Resolved incidents", nf.format(k.resolved_in_range || 0), rangeTxt)
  );
  $("updated").textContent = o.agent && o.agent.last_poll_at
    ? `Last poll ${ago(o.agent.last_poll_at)} · every ${o.agent.poll_seconds}s`
    : "Waiting for first poll…";
}

// ---------- Interactive SVG map pan/zoom & choropleth ----------
function clampView(tx, ty, k) {
  const nk = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, k));
  const minTx = MAP_W * (1 - nk);
  const minTy = MAP_H * (1 - nk);
  return {
    k: nk,
    tx: Math.min(0, Math.max(minTx, tx)),
    ty: Math.min(0, Math.max(minTy, ty)),
  };
}

function applyTransform() {
  const vp = $("map-viewport");
  if (!vp) return;
  const { tx, ty, k } = state.view;
  vp.setAttribute("transform", `translate(${tx.toFixed(2)} ${ty.toFixed(2)}) scale(${k.toFixed(4)})`);
  const inv = 1 / Math.sqrt(k);
  const markers = $("map-markers");
  if (markers) {
    for (const g of markers.children) {
      const mx = g.getAttribute("data-x");
      const my = g.getAttribute("data-y");
      if (mx && my) {
        g.setAttribute("transform", `translate(${mx} ${my}) scale(${inv.toFixed(4)})`);
      }
    }
  }
}

function setRegion(regionKey) {
  const preset = REGIONS[regionKey] || REGIONS.world;
  state.region = regionKey;
  if (preset.k <= 1) {
    state.view = { tx: 0, ty: 0, k: 1 };
  } else {
    const [px, py] = project(preset.lon, preset.lat);
    state.view = clampView(MAP_W / 2 - px * preset.k, MAP_H / 2 - py * preset.k, preset.k);
  }
  for (const b of $("map-regions").querySelectorAll("button[data-region]")) {
    b.setAttribute("aria-pressed", String(b.dataset.region === regionKey));
  }
  applyTransform();
}

function zoomAt(factor, sx, sy) {
  const { tx, ty, k } = state.view;
  const nk = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, k * factor));
  if (Math.abs(nk - k) < 1e-4) return;
  const wx = (sx - tx) / k;
  const wy = (sy - ty) / k;
  state.view = clampView(sx - wx * nk, sy - wy * nk, nk);
  state.region = nk <= 1.01 ? "world" : "";
  for (const b of $("map-regions").querySelectorAll("button[data-region]")) {
    b.setAttribute("aria-pressed", String(b.dataset.region === state.region));
  }
  applyTransform();
}

function svgMetrics() {
  const rect = $("map-svg").getBoundingClientRect();
  const s = Math.max(1e-6, Math.min(rect.width / MAP_W, rect.height / MAP_H));
  const ox = rect.left + (rect.width - MAP_W * s) / 2;
  const oy = rect.top + (rect.height - MAP_H * s) / 2;
  return { s, ox, oy };
}

function clientToSvg(evt) {
  const { s, ox, oy } = svgMetrics();
  return [(evt.clientX - ox) / s, (evt.clientY - oy) / s];
}

function trafficBucket(share) {
  if (!share || share <= 0) return "";
  if (share >= 10) return "tr-5";
  if (share >= 3) return "tr-4";
  if (share >= 1) return "tr-3";
  if (share >= 0.25) return "tr-2";
  return "tr-1";
}

function updateLegend() {
  const leg = $("map-legend");
  if (!leg) return;
  if (state.layer === "traffic") {
    const ramp = el("span", { class: "ramp" },
      ...["--tr-1", "--tr-2", "--tr-3", "--tr-4", "--tr-5"].map((v) => {
        const s = el("span");
        s.style.background = `var(${v})`;
        return s;
      })
    );
    leg.replaceChildren("Low ", ramp, " High HTTP share · Pulsing = active outage");
  } else {
    leg.replaceChildren("Red = outage · Amber = warning · Pulsing = ongoing");
  }
}

function renderMapSvg() {
  if (!state.world) return;
  const d = state.mapData || {};
  const top = d.top_locations || {};
  const byCC = new Map();

  for (const p of d.points || []) {
    if (!state.showSrc.has(p.source)) continue;
    if (!matchesQuery(p.label, p.summary, p.country, p.source, p.outage_type, p.cause)) continue;
    const cc = (p.country || "").toUpperCase();
    if (!cc || (!state.world.centroids[cc] && !state.world.byId.has(cc))) continue;
    if (!byCC.has(cc)) byCC.set(cc, []);
    byCC.get(cc).push(p);
  }
  state.byCC = byCC;

  for (const [cc, pathEl] of state.countryEls.entries()) {
    let cls = "country";
    if (state.layer === "traffic") {
      const info = top[cc];
      const b = info ? trafficBucket(info.share) : "";
      if (b) cls += ` ${b}`;
    } else {
      const items = byCC.get(cc);
      if (items && items.length) {
        const hasOutage = items.some((i) => i.ongoing && i.severity === "error");
        const hasWarn = items.some((i) => i.ongoing);
        cls += hasOutage ? " sev-outage" : (hasWarn ? " sev-warning" : " sev-ended");
      }
    }
    if (cc === state.selectedCC) cls += " selected";
    pathEl.setAttribute("class", cls);
  }

  const markersLayer = $("map-markers");
  const frag = document.createDocumentFragment();
  const inv = 1 / Math.sqrt(state.view.k);

  if (state.layer === "traffic") {
    for (const [cc, info] of Object.entries(top)) {
      if (state.countryEls.has(cc) || byCC.has(cc)) continue;
      const ll = state.world.centroids[cc];
      const bucket = info ? trafficBucket(info.share) : "";
      if (!ll || !bucket) continue;
      const [x, y] = project(ll[0], ll[1]);
      const g = svgEl("g", {
        class: "marker",
        "data-cc": cc,
        "data-x": x.toFixed(2),
        "data-y": y.toFixed(2),
        transform: `translate(${x.toFixed(2)} ${y.toFixed(2)}) scale(${inv.toFixed(4)})`,
      });
      g.append(svgEl("circle", { class: "marker-dot", cx: 0, cy: 0, r: "3.4", fill: cssVar(`--${bucket}`) }));
      g.append(svgEl("circle", { class: "marker-hit", cx: 0, cy: 0, r: "8" }));
      frag.append(g);
    }
  }

  for (const [cc, items] of byCC.entries()) {
    const ll = state.world.centroids[cc] || (state.world.byId.get(cc) && state.world.byId.get(cc).c);
    if (!ll) continue;
    const [x, y] = project(ll[0], ll[1]);
    const primary = items[0];
    const ongoing = items.some((i) => i.ongoing);
    const color = cssVar(SRC_COLOR[primary.source] || "--critical");
    const r = Math.min(8.5, 3.8 + Math.log2(items.length + 1) * 1.4);

    const g = svgEl("g", {
      class: "marker",
      "data-cc": cc,
      "data-x": x.toFixed(2),
      "data-y": y.toFixed(2),
      transform: `translate(${x.toFixed(2)} ${y.toFixed(2)}) scale(${inv.toFixed(4)})`,
    });
    if (ongoing) {
      g.append(svgEl("circle", { class: "marker-pulse", cx: 0, cy: 0, r: (r + 1).toFixed(1), stroke: color }));
    }
    g.append(svgEl("circle", {
      class: "marker-dot",
      cx: 0,
      cy: 0,
      r: r.toFixed(1),
      fill: color,
      "fill-opacity": ongoing ? "0.95" : "0.62",
    }));
    g.append(svgEl("circle", { class: "marker-hit", cx: 0, cy: 0, r: Math.max(10, r + 4).toFixed(1) }));
    frag.append(g);
  }
  markersLayer.replaceChildren(frag);
  updateLegend();
}

function showCountryTooltip(evt, cc) {
  if (!cc || state.drag.active) return;
  const name = countryName(cc);
  const top = state.mapData && state.mapData.top_locations && state.mapData.top_locations[cc];
  const items = state.byCC.get(cc) || [];
  const rows = [];
  if (top && typeof top.share === "number") {
    rows.push({ bold: `#${top.rank} Radar HTTP`, text: `${top.share.toFixed(2)}% of global traffic` });
  }
  if (items.length) {
    for (const i of items.slice(0, 4)) {
      rows.push({ cls: `c-${i.source}`, bold: SRC_LABEL[i.source] || i.source, text: `${i.label}: ${i.summary}` });
    }
    if (items.length > 4) rows.push({ text: `+ ${items.length - 4} more signals` });
  } else {
    rows.push({ text: "No active signals — click to inspect Radar traffic" });
  }
  showTip(evt, `${flag(cc)} ${name} (${cc})`, rows);
}

// ---------- Inline Country Inspector bar ----------
function renderMiniTrafficChart(container, pts, rangeLabel, ok, reason) {
  if (!ok) {
    const msg = reason === "disabled"
      ? "Cloudflare Radar token not configured."
      : reason === "loading"
        ? "Loading live Cloudflare Radar HTTP traffic…"
        : "Per-country Radar traffic unavailable right now.";
    container.replaceChildren(el("div", { class: "empty", text: msg }));
    return;
  }
  if (!pts || !pts.length) {
    container.replaceChildren(el("div", { class: "empty", text: "No Radar HTTP data points returned for this country." }));
    return;
  }
  const W = 340, H = 96, padL = 32, padR = 8, padT = 8, padB = 18;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const tMin = pts[0].t, tMax = Math.max(tMin + 1, pts[pts.length - 1].t);
  const vals = pts.map((p) => p.v);
  const vMin = Math.max(0, Math.min(...vals) * 0.9), vMax = Math.max(vMin + 0.05, Math.max(...vals) * 1.05);
  const xOf = (t) => padL + ((t - tMin) / (tMax - tMin)) * plotW;
  const yOf = (v) => padT + plotH - ((v - vMin) / (vMax - vMin)) * plotH;

  const s = svgEl("svg", { viewBox: `0 0 ${W} ${H}` });
  for (let i = 0; i <= 2; i++) {
    const y = padT + (plotH * i) / 2;
    const v = vMax - ((vMax - vMin) * i) / 2;
    s.append(svgEl("line", { class: "gridline", x1: padL, x2: W - padR, y1: y, y2: y }));
    const lbl = svgEl("text", { x: padL - 4, y: y + 3, "text-anchor": "end" });
    lbl.textContent = v.toFixed(2);
    s.append(lbl);
  }
  if (pts.length === 1) {
    s.append(svgEl("circle", { cx: xOf(pts[0].t).toFixed(1), cy: yOf(pts[0].v).toFixed(1), r: 3.5, fill: cssVar("--series-2") }));
  } else {
    const coords = pts.map((p) => `${xOf(p.t).toFixed(1)},${yOf(p.v).toFixed(1)}`);
    const lineD = `M ${coords.join(" L ")}`;
    const areaD = `${lineD} L ${xOf(pts[pts.length - 1].t).toFixed(1)},${padT + plotH} L ${xOf(pts[0].t).toFixed(1)},${padT + plotH} Z`;
    s.append(svgEl("path", { class: "traffic-area", d: areaD }));
    s.append(svgEl("path", { class: "traffic-line", d: lineD }));
  }

  const tickIndices = [...new Set([0, Math.floor(pts.length / 2), pts.length - 1])];
  for (const idx of tickIndices) {
    const t = pts[idx].t;
    const anchor = tickIndices.length === 1 ? "middle" : (idx === 0 ? "start" : (idx === pts.length - 1 ? "end" : "middle"));
    const lbl = svgEl("text", { x: xOf(t), y: H - 4, "text-anchor": anchor });
    lbl.textContent = rangeLabel === "24h" ? fmtHour.format(new Date(t * 1000)) : fmtDay.format(new Date(t * 1000));
    s.append(lbl);
  }
  container.replaceChildren(s);
}

function renderInspector(cc, detail, loading) {
  const panel = $("country-inspector");
  if (!cc) {
    panel.hidden = true;
    panel.replaceChildren();
    return;
  }
  panel.hidden = false;

  const top = state.mapData && state.mapData.top_locations && state.mapData.top_locations[cc];
  const cachedEvents = state.byCC.get(cc) || [];
  const events = (detail && detail.events) || cachedEvents;
  const name = (detail && detail.name && detail.name !== cc) ? detail.name : countryName(cc);
  const share = detail && typeof detail.traffic_share === "number" ? detail.traffic_share : (top ? top.share : null);
  const rank = detail && detail.traffic_rank ? detail.traffic_rank : (top ? top.rank : null);

  const hasOutage = events.some((e) => e.ongoing && e.severity === "error");
  const hasWarn = events.some((e) => e.ongoing);
  const badgeCls = hasOutage ? "error" : (hasWarn ? "warning" : "ok");
  const badgeTxt = hasOutage ? "Outage" : (hasWarn ? "Warning" : "Normal");

  const closeBtn = el("button", { type: "button", class: "btn-subtle", text: "× Close" });
  closeBtn.addEventListener("click", closeInspector);

  const radarLink = safeUrl((detail && detail.links && detail.links.radar) || `https://radar.cloudflare.com/${cc.toLowerCase()}`);
  const iodaLink = safeUrl((detail && detail.links && detail.links.ioda) || `https://ioda.inetintel.cc.gatech.edu/country/${cc}`);

  const chartWrap = el("div", { class: "insp-chart" });
  const rangeLabel = (detail && detail.traffic_range) || (state.hours <= 24 ? "24h" : "7d");
  if (loading) {
    renderMiniTrafficChart(chartWrap, [], rangeLabel, false, "loading");
  } else if (detail) {
    renderMiniTrafficChart(chartWrap, detail.traffic, rangeLabel, detail.traffic_ok, detail.traffic_reason);
  } else {
    renderMiniTrafficChart(chartWrap, [], rangeLabel, false, "error");
  }

  const today = new Date().toDateString();
  const evList = el("ol", { class: "insp-events" });
  if (!events.length) {
    evList.append(el("li", { class: "empty", text: "No Radar, IODA, status, or Bluesky events in this window." }));
  } else {
    for (const e of events.slice(0, 20)) {
      const dt = new Date((e.at || 0) * 1000);
      const tStr = e.at ? (dt.toDateString() === today ? fmtHour.format(dt) : fmtDay.format(dt)) : "";
      evList.append(el("li", {},
        el("i", { class: `c-${e.source}` }),
        el("span", { class: "src" }, linkOrText(`${SRC_LABEL[e.source] || e.source} · ${e.label}`, e.url)),
        el("span", { class: "t", text: tStr }),
        el("span", { class: "what", text: e.summary })
      ));
    }
  }

  panel.replaceChildren(
    el("div", { class: "insp-top" },
      el("div", { class: "insp-head" },
        el("span", { class: "insp-flag", text: flag(cc) }),
        el("span", { class: "insp-name", text: name }),
        el("span", { class: "badge", text: cc }),
        el("span", { class: `badge ${badgeCls}`, text: badgeTxt })
      ),
      el("div", { class: "insp-actions" },
        radarLink ? el("a", { href: radarLink, target: "_blank", rel: "noopener noreferrer", text: "Cloudflare Radar ↗" }) : null,
        iodaLink ? el("a", { href: iodaLink, target: "_blank", rel: "noopener noreferrer", text: "IODA v2 ↗" }) : null,
        closeBtn
      )
    ),
    el("div", { class: "insp-grid" },
      el("div", { class: "insp-stats" },
        el("div", { class: "insp-stat" },
          el("div", { class: "k", text: "Radar HTTP traffic share" }),
          el("div", { class: "v", text: share !== null ? `${share.toFixed(2)}%${rank ? ` (#${rank})` : ""}` : "Outside top 100" })
        ),
        el("div", { class: "insp-stat" },
          el("div", { class: "k", text: "Signals in selected range" }),
          el("div", { class: "v", text: `${nf.format(events.length)} (${events.filter((e) => e.ongoing).length} active)` })
        )
      ),
      el("div", { class: "insp-chart-box" },
        el("div", { class: "insp-chart-title" },
          el("span", { text: "Cloudflare Radar HTTP traffic" }),
          el("span", { class: "muted", text: rangeLabel })
        ),
        chartWrap
      ),
      el("div", { class: "insp-events-box" },
        el("div", { class: "insp-chart-title" },
          el("span", { text: "Signals for this country" }),
          el("span", { class: "muted", text: `${events.length}` })
        ),
        evList
      )
    )
  );
}

async function selectCountry(cc) {
  const up = (cc || "").toUpperCase();
  if (!/^[A-Z]{2}$/.test(up)) return;
  state.selectedCC = up;
  state.countryDetail = null;
  state.countryLoading = true;
  renderMapSvg();
  renderInspector(up, null, true);

  const reqId = ++state.countryReqId;
  try {
    const detail = await getJSON(`/api/country?code=${encodeURIComponent(up)}&hours=${state.hours}`);
    if (reqId !== state.countryReqId || state.selectedCC !== up) return;
    state.countryDetail = detail;
    state.countryLoading = false;
    renderInspector(up, detail, false);
  } catch {
    if (reqId !== state.countryReqId || state.selectedCC !== up) return;
    state.countryLoading = false;
    renderInspector(up, null, false);
  }
}

function closeInspector() {
  state.selectedCC = "";
  state.countryDetail = null;
  state.countryLoading = false;
  state.countryReqId++;
  renderMapSvg();
  renderInspector("", null, false);
}

// ---------- Outage Center Table below map ----------
function renderMapSection() {
  const d = state.mapData;
  if (!d) return;
  for (const src of SOURCES) {
    const elCount = $(`map-n-${src}`);
    if (elCount) elCount.textContent = nf.format((d.counts && d.counts[src]) || 0);
  }
  const visible = (d.points || d.feed || []).filter((e) =>
    state.showSrc.has(e.source) && matchesQuery(e.label, e.summary, e.country, e.source, e.outage_type, e.cause)
  );
  $("map-hint").textContent = `${nf.format(visible.length)} visible signal${visible.length === 1 ? "" : "s"} across Cloudflare Radar, IODA v2, official status pages, and Bluesky`;
  const renderedCount = Math.min(visible.length, 120);
  const countLabel = visible.length > 120
    ? `Showing ${renderedCount} of ${nf.format(visible.length)} rows`
    : `${nf.format(visible.length)} row${visible.length === 1 ? "" : "s"}`;
  $("outage-table-count").textContent = `${countLabel} · click a location to inspect`;

  const tbl = $("outage-table");
  if (!visible.length) {
    tbl.replaceChildren(el("tbody", {}, el("tr", {}, el("td", { class: "empty", text: "No matching outages or signals in this window." }))));
  } else {
    const head = el("thead", {}, el("tr", {},
      el("th", { text: "Location" }),
      el("th", { text: "Source" }),
      el("th", { text: "Type" }),
      el("th", { text: "Cause / Detail" }),
      el("th", { text: "Started" }),
      el("th", { text: "Ended" }),
      el("th", { text: "Scope" })
    ));
    const body = el("tbody", {}, ...visible.slice(0, 120).map((e) => {
      const cc = (e.country || "").toUpperCase();
      const locText = e.label || countryName(cc) || "Global";
      const startStr = e.at ? fmtTime.format(new Date(e.at * 1000)) : "–";
      let endCell;
      if (e.ongoing) {
        endCell = el("td", {}, el("span", { class: "badge error", text: "Ongoing" }));
      } else if (e.ended_at) {
        const dur = e.at && e.ended_at > e.at ? ` (${spanText(e.ended_at - e.at)})` : "";
        endCell = el("td", { class: "when", text: `${fmtTime.format(new Date(e.ended_at * 1000))}${dur}` });
      } else {
        endCell = el("td", {}, el("span", { class: "badge ok", text: "Ended" }));
      }

      const summaryText = e.summary || "–";
      const showCausePrefix = Boolean(e.cause) && !summaryText.toLowerCase().includes(e.cause.toLowerCase());
      const detailCell = el("td", {},
        showCausePrefix ? el("span", { class: "cause-tag", text: `${e.cause}:` }) : null,
        linkOrText(summaryText, e.url)
      );

      const tr = el("tr", { class: cc ? "clickable" : "" },
        el("td", {}, cc ? el("span", { class: "flag", text: flag(cc) }) : null, el("strong", { text: locText })),
        el("td", {}, el("span", { class: "src-pill" }, el("i", { class: `c-${e.source}` }), SRC_LABEL[e.source] || e.source)),
        el("td", {}, el("span", { class: "badge", text: e.outage_type || "Outage" })),
        detailCell,
        el("td", { class: "when", text: startStr }),
        endCell,
        el("td", {}, el("span", { class: `badge ${e.in_scope ? "alerted" : "global"}`, text: e.in_scope ? "Alerted" : "Global" }))
      );
      if (cc) {
        tr.addEventListener("click", (evt) => {
          if (evt.target.closest("a")) return;
          selectCountry(cc);
        });
      }
      return tr;
    }));
    tbl.replaceChildren(head, body);
  }

  renderMapSvg();
  if (state.selectedCC) {
    renderInspector(state.selectedCC, state.countryDetail, state.countryLoading);
  }
}

// ---------- Exploited CVEs View ----------
async function loadCves(force) {
  const btn = $("cve-refresh");
  state.cveLoading = true;
  if (btn) btn.disabled = true;
  if (!state.cvesData) {
    $("cve-table").replaceChildren(el("tbody", {}, el("tr", {}, el("td", { class: "empty", text: "Loading CISA KEV, FIRST EPSS, and Cloudflare Radar CVE data…" }))));
  }
  const reqId = ++state.cveReqId;
  try {
    const url = force ? "/api/cves?refresh=1" : "/api/cves";
    const data = await getJSON(url);
    if (reqId !== state.cveReqId) return;
    state.cvesData = data;
    state.cveError = "";
    state.cveLoading = false;
    renderCves();
  } catch (err) {
    if (reqId !== state.cveReqId) return;
    state.cveLoading = false;
    state.cveError = `Failed to load /api/cves (${err.message}).`;
    if (state.cvesData) {
      renderCves();
    } else {
      $("cve-banners").replaceChildren(
        el("div", { class: "banner warn" }, el("strong", { text: "CVE feed error:" }), state.cveError)
      );
      $("cve-table").replaceChildren(el("tbody", {}, el("tr", {}, el("td", { class: "empty", text: "Unable to load exploited CVEs right now. Click Refresh to retry." }))));
    }
  } finally {
    if (btn && reqId === state.cveReqId) btn.disabled = false;
  }
}

function renderCves() {
  const d = state.cvesData;
  if (!d) return;
  const k = d.kpis || {};
  const srcs = d.sources || {};

  // Banners
  const banners = [];
  if (state.cveError) {
    banners.push(el("div", { class: "banner warn" }, el("strong", { text: "CVE refresh error:" }), state.cveError));
  }
  if (d.stale) {
    const hasRows = Boolean(d.cves && d.cves.length);
    banners.push(el("div", { class: "banner warn" },
      el("strong", { text: hasRows ? "Showing cached CVE data:" : "CVE feed unavailable:" }),
      (srcs.cisa_kev && srcs.cisa_kev.error) || "Upstream CISA KEV fetch failed; click Refresh to retry."
    ));
  }
  $("cve-banners").replaceChildren(...banners);

  // KPI tiles
  const recentN = k.displayed_count || 0;
  $("cve-tiles").replaceChildren(
    tile("CISA KEV catalog", nf.format(k.total_kev || 0), "confirmed exploited in the wild", "hero"),
    tile("Added last 30 days", nf.format(k.added_30d || 0), `${nf.format(k.added_7d || 0)} in last 7 days`),
    tile("Ransomware-linked", nf.format(k.ransomware_count || 0), "known ransomware campaigns", k.ransomware_count ? "alert" : ""),
    tile("High EPSS ≥ 50%", nf.format(k.high_epss_count || 0), `in recent ${recentN} KEVs`),
    tile("Critical CVSS", nf.format(k.critical_count || 0), `in recent ${recentN} KEVs (Radar)`)
  );

  // Source pills
  const pillStatus = (s) => !s ? "" : (s.status === "ok" ? "ok" : (s.status === "degraded" ? "warn" : (s.status === "disabled" ? "" : "bad")));
  $("cve-sources").replaceChildren(
    pill(pillStatus(srcs.cisa_kev), "CISA KEV"),
    pill(pillStatus(srcs.first_epss), "FIRST EPSS"),
    pill(pillStatus(srcs.cloudflare_radar), srcs.cloudflare_radar && srcs.cloudflare_radar.status === "disabled" ? "Radar CVEs off" : "Radar CVEs"),
    d.cached_at ? el("span", { class: "muted", text: `Updated ${ago(d.cached_at)}` }) : null
  );

  // Filter & sort
  const nowSec = Date.now() / 1000;
  const cutoff30 = nowSec - 30 * 86400;
  let list = (d.cves || []).filter((c) => {
    if (!matchesQuery(c.id, c.vendor, c.product, c.title, c.description, (c.cwes || []).join(" "))) return false;
    if (state.cveFilter === "30d") {
      const ts = c.date_added ? Date.parse(`${c.date_added}T00:00:00Z`) / 1000 : 0;
      return ts >= cutoff30;
    }
    if (state.cveFilter === "ransomware") return Boolean(c.ransomware);
    if (state.cveFilter === "epss") return typeof c.epss === "number" && c.epss >= 0.5;
    if (state.cveFilter === "critical") return c.severity === "CRITICAL" || (typeof c.cvss_score === "number" && c.cvss_score >= 9.0);
    return true;
  });

  if (state.cveSort === "epss") {
    list = [...list].sort((a, b) => (b.epss ?? -1) - (a.epss ?? -1) || String(b.date_added).localeCompare(String(a.date_added)));
  } else if (state.cveSort === "cvss") {
    list = [...list].sort((a, b) => (b.cvss_score ?? -1) - (a.cvss_score ?? -1) || (b.epss ?? -1) - (a.epss ?? -1));
  }

  $("cve-count").textContent = `${nf.format(list.length)} of ${nf.format((d.cves || []).length)} recent KEVs`;

  const tbl = $("cve-table");
  if (!list.length) {
    tbl.replaceChildren(el("tbody", {}, el("tr", {}, el("td", { class: "empty", text: "No matching exploited CVEs for this filter." }))));
    return;
  }

  const head = el("thead", {}, el("tr", {},
    el("th", { text: "CVE ID" }),
    el("th", { text: "Vendor & Product" }),
    el("th", { text: "Vulnerability" }),
    el("th", { text: "CVSS" }),
    el("th", { text: "EPSS (30d)" }),
    el("th", { text: "Ransomware" }),
    el("th", { text: "Added / Due" }),
    el("th", { text: "References" })
  ));

  const rows = [];
  for (const c of list) {
    const expanded = state.expandedCve === c.id;
    const sevCls = c.severity ? `sev-${c.severity}` : "";
    const cvssNode = typeof c.cvss_score === "number"
      ? el("span", { class: `badge ${sevCls}`, text: `${c.cvss_score.toFixed(1)}${c.severity ? ` ${c.severity}` : ""}` })
      : el("span", { class: "muted", text: "–" });

    let epssNode;
    if (typeof c.epss === "number") {
      const pctStr = `${(c.epss * 100).toFixed(1)}%`;
      const pctlStr = typeof c.epss_percentile === "number" ? `P${Math.round(c.epss_percentile * 100)}` : "";
      const fillCls = c.epss >= 0.5 ? "high" : (c.epss >= 0.25 ? "med" : "");
      const barFill = el("div", { class: `epss-fill ${fillCls}` });
      barFill.style.width = `${Math.max(2, Math.min(100, c.epss * 100)).toFixed(1)}%`;
      epssNode = el("div", { class: "epss-cell" },
        el("div", { class: "epss-top" }, el("strong", { text: pctStr }), el("span", { class: "muted", text: pctlStr })),
        el("div", { class: "epss-bar" }, barFill)
      );
    } else {
      epssNode = el("span", { class: "muted", text: "–" });
    }

    const links = c.links || {};
    const csUrl = safeUrl(links.crowdsec);
    const rdUrl = safeUrl(links.radar);
    const nvdUrl = safeUrl(links.nvd);
    const linksNode = el("div", { class: "cve-links" },
      csUrl ? el("a", { href: csUrl, target: "_blank", rel: "noopener noreferrer", text: "CrowdSec ↗" }) : null,
      rdUrl ? el("a", { href: rdUrl, target: "_blank", rel: "noopener noreferrer", text: "Radar ↗" }) : null,
      nvdUrl ? el("a", { href: nvdUrl, target: "_blank", rel: "noopener noreferrer", text: "NVD ↗" }) : null
    );

    const tr = el("tr", { class: `cve-row${expanded ? " expanded" : ""}` },
      el("td", { class: "mono" }, el("strong", { text: c.id })),
      el("td", {}, el("div", { class: "cve-vendor", text: c.vendor }), el("div", { class: "cve-prod", text: c.product })),
      el("td", { text: c.title }),
      el("td", {}, cvssNode),
      el("td", {}, epssNode),
      el("td", {}, c.ransomware ? el("span", { class: "badge ransomware", text: "Known" }) : el("span", { class: "muted", text: "Unknown" })),
      el("td", { class: "when" },
        el("div", { text: c.date_added || "–" }),
        c.due_date ? el("div", { class: "muted", text: `due ${c.due_date}` }) : null
      ),
      el("td", {}, linksNode)
    );
    tr.addEventListener("click", (evt) => {
      if (evt.target.closest("a")) return;
      state.expandedCve = expanded ? "" : c.id;
      renderCves();
    });
    rows.push(tr);

    if (expanded) {
      const cweWrap = (c.cwes && c.cwes.length)
        ? el("div", { class: "cve-cwes" }, ...c.cwes.map((cw) => el("span", { class: "badge", text: cw })))
        : null;
      const fixBadge = c.fix_available === true
        ? el("span", { class: "badge ok", text: "Fix available" })
        : c.fix_available === false ? el("span", { class: "badge warning", text: "No fix recorded" }) : null;
      rows.push(el("tr", { class: "cve-detail-row" },
        el("td", { colspan: "8" },
          el("div", { class: "cve-detail-grid" },
            el("div", {},
              el("div", { class: "cve-detail-label", text: "Description" }),
              el("div", { class: "cve-detail-text", text: c.description || "No description provided." }),
              cweWrap
            ),
            el("div", {},
              el("div", { class: "cve-detail-label", text: "CISA required action" }),
              el("div", { class: "cve-detail-text", text: c.required_action || "Apply vendor mitigations." }),
              fixBadge
            )
          )
        )
      ));
    }
  }
  tbl.replaceChildren(head, el("tbody", {}, ...rows));
}

// ---------- Global HTTP Traffic & Outage Timeline ----------
function renderTimeline() {
  const tl = state.timeline;
  if (!tl) return;
  const chartBox = $("traffic-chart");
  const pts = tl.traffic || [];
  if (!pts.length) {
    chartBox.replaceChildren(el("div", { class: "empty", text: "Cloudflare Radar global HTTP traffic curve will appear after the next Radar refresh." }));
  } else {
    const W = Math.max(400, chartBox.clientWidth || 800), H = 150;
    const padL = 42, padR = 14, padT = 12, padB = 24;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const tMin = pts[0].t, tMax = Math.max(tMin + 1, pts[pts.length - 1].t);
    const vals = pts.map((p) => p.v);
    const vMin = Math.max(0, Math.min(...vals) * 0.92), vMax = Math.max(vMin + 0.05, Math.max(...vals) * 1.05);
    const xOf = (t) => padL + ((t - tMin) / (tMax - tMin)) * plotW;
    const yOf = (v) => padT + plotH - ((v - vMin) / (vMax - vMin)) * plotH;

    const s = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, height: H });
    for (let i = 0; i <= 3; i++) {
      const y = padT + (plotH * i) / 3;
      const v = vMax - ((vMax - vMin) * i) / 3;
      s.append(svgEl("line", { class: "gridline", x1: padL, x2: W - padR, y1: y, y2: y }));
      const lbl = svgEl("text", { x: padL - 6, y: y + 4, "text-anchor": "end" });
      lbl.textContent = v.toFixed(2);
      s.append(lbl);
    }
    const coords = pts.map((p) => `${xOf(p.t).toFixed(1)},${yOf(p.v).toFixed(1)}`);
    const lineD = `M ${coords.join(" L ")}`;
    const areaD = `${lineD} L ${xOf(pts[pts.length - 1].t).toFixed(1)},${padT + plotH} L ${xOf(pts[0].t).toFixed(1)},${padT + plotH} Z`;
    s.append(svgEl("path", { class: "traffic-area", d: areaD }));
    s.append(svgEl("path", { class: "traffic-line", d: lineD }));

    for (const b of tl.bars || []) {
      if (b.started_at < tMin || b.started_at > tMax) continue;
      const cx = xOf(b.started_at);
      const dot = svgEl("circle", { cx, cy: padT + 8, r: 4.5, fill: cssVar(SRC_COLOR[b.source] || "--critical") });
      dot.addEventListener("mousemove", (evt) => showTip(evt, b.label, [
        { cls: `c-${b.source}`, bold: SRC_LABEL[b.source] || b.source, text: b.summary },
        { text: b.ongoing ? "Ongoing" : `Ended ${fmtTime.format(new Date(b.ended_at * 1000))}` },
      ]));
      dot.addEventListener("mouseleave", hideTip);
      s.append(dot);
    }

    for (let i = 0; i <= 4; i++) {
      const t = tMin + ((tMax - tMin) * i) / 4;
      const lbl = svgEl("text", { x: xOf(t), y: H - 6, "text-anchor": i === 0 ? "start" : i === 4 ? "end" : "middle" });
      lbl.textContent = tl.traffic_range === "24h" ? fmtHour.format(new Date(t * 1000)) : fmtDay.format(new Date(t * 1000));
      s.append(lbl);
    }
    chartBox.replaceChildren(s);
  }

  const bars = (tl.bars || []).filter((b) => matchesQuery(b.label, b.summary, b.source)).slice(0, 12);
  const startAt = tl.start_at || (tl.generated_at - tl.hours * 3600);
  const spanSec = Math.max(1, (tl.generated_at || Date.now() / 1000) - startAt);
  if (!bars.length) {
    $("timeline-bars").replaceChildren(el("div", { class: "empty", text: "No outage timeline bars in this range." }));
  } else {
    $("timeline-bars").replaceChildren(...bars.map((b) => {
      const leftPct = Math.max(0, Math.min(98, ((b.started_at - startAt) / spanSec) * 100));
      const endTs = b.ongoing ? (tl.generated_at || Date.now() / 1000) : (b.ended_at || b.started_at);
      const widthPct = Math.max(1.5, Math.min(100 - leftPct, ((endTs - Math.max(startAt, b.started_at)) / spanSec) * 100));
      const fill = el("div", { class: "tbar-fill" });
      fill.style.left = `${leftPct}%`;
      fill.style.width = `${widthPct}%`;
      fill.style.background = cssVar(SRC_COLOR[b.source] || "--critical");
      fill.title = `${b.label} (${b.source}): ${b.summary}`;
      return el("div", { class: "tbar-row" },
        el("div", { class: "tbar-name" }, linkOrText(b.label, b.url)),
        el("div", { class: "tbar-track" }, fill),
        el("div", { class: "tbar-meta", text: b.ongoing ? "ongoing" : spanText(Math.max(60, endTs - b.started_at)) })
      );
    }));
  }
}

// ---------- Bluesky Crowd Pulse ----------
function sparklineSvg(series, threshold) {
  const s = svgEl("svg", { class: "spark", viewBox: "0 0 160 28", preserveAspectRatio: "none" });
  const vals = (series || []).map((pt) => Number(pt[1]) || 0);
  if (!vals.length) return s;
  const maxV = Math.max(threshold || 1, ...vals, 4);
  const step = vals.length > 1 ? 160 / (vals.length - 1) : 160;
  const pts = vals.map((v, i) => `${(i * step).toFixed(1)},${(26 - (v / maxV) * 24).toFixed(1)}`);
  const ty = (26 - (Math.min(maxV, threshold || 15) / maxV) * 24).toFixed(1);
  s.append(svgEl("line", { class: "spark-thresh", x1: 0, x2: 160, y1: ty, y2: ty }));
  s.append(svgEl("path", { d: vals.length > 1 ? `M ${pts.join(" L ")}` : `M 0,${pts[0].split(",")[1]} L 160,${pts[0].split(",")[1]}` }));
  return s;
}

function renderBluesky(o) {
  const b = o.bluesky || {};
  $("bluesky-rate").textContent = b.posts_seen
    ? `${nf.format(b.posts_seen)} posts sampled · ${nf.format(Math.round(b.posts_per_min || 0))} posts/min`
    : "Connecting to Jetstream…";
  const targets = (b.targets || []).filter((t) => matchesQuery(t.label, t.target_key));
  if (!targets.length) {
    $("bluesky-grid").replaceChildren(el("div", { class: "empty", text: "Waiting for Bluesky Jetstream baseline samples…" }));
    return;
  }
  $("bluesky-grid").replaceChildren(...targets.map((t) =>
    el("div", { class: `pulse-card${t.spiking ? " spiking" : ""}` },
      el("div", { class: "pulse-head" },
        el("span", { class: "pulse-title", text: t.label }),
        el("span", { class: "pulse-num", text: `${t.current_authors} / ${t.threshold}` })
      ),
      el("div", { class: "pulse-sub", text: `baseline ~${t.baseline_median} · ${t.ratio}x` }),
      sparklineSvg(t.series, t.threshold)
    )
  ));
}

// ---------- Official Status Pages + Watched ASNs + Correlated History ----------
function renderStatusFeeds(o) {
  const feeds = (o.status_feeds || []).filter((f) => matchesQuery(f.label, f.slug, f.error, (f.incidents || []).map((i) => i.summary).join(" ")));
  if (!feeds.length) {
    $("status-feeds").replaceChildren(el("div", { class: "empty", text: "No matching status feeds." }));
    return;
  }
  $("status-feeds").replaceChildren(...feeds.map((f) => {
    const detail = f.status === "outage"
      ? (f.incidents && f.incidents[0] ? f.incidents[0].summary : "Active incident")
      : f.status === "error" ? (f.error || "Feed error") : `${f.latency_ms ?? "–"} ms · operational`;
    return el("div", { class: `svc-tile ${f.status}`, title: detail },
      el("div", { class: "svc-top" }, el("span", { class: "svc-dot" }), linkOrText(f.label, f.status_url)),
      el("div", { class: "svc-meta", text: detail })
    );
  }));
}

function renderAsns(o) {
  const rows = (o.asn_rows || []).filter((r) => matchesQuery(r.name, `AS${r.asn}`, r.summary, r.status));
  const tbl = $("asn-table");
  const head = el("thead", {}, el("tr", {},
    el("th", { text: "ASN" }), el("th", { text: "Network" }), el("th", { text: "Status" }), el("th", { text: "Detail" })
  ));
  const body = el("tbody", {}, ...rows.map((r) => el("tr", {},
    el("td", { class: "mono" }, linkOrText(`AS${r.asn}`, r.url)),
    el("td", { text: r.name }),
    el("td", {}, el("span", { class: `badge ${r.status}`, text: r.status.toUpperCase() })),
    el("td", { text: r.summary })
  )));
  tbl.replaceChildren(head, body);
}

function renderHistory(o) {
  const combined = [
    ...(o.active_outages || []).map((a) => ({ ...a, ongoing: true })),
    ...(o.history || []).map((h) => ({ ...h, ongoing: false })),
  ].filter((x) => matchesQuery(x.label, x.summary, (x.sources || []).join(" "), x.state));

  const tbl = $("history-table");
  if (!combined.length) {
    tbl.replaceChildren(el("tbody", {}, el("tr", {}, el("td", { class: "empty", text: "No correlated outages recorded in this window." }))));
    return;
  }
  const head = el("thead", {}, el("tr", {},
    el("th", { text: "Opened" }), el("th", { text: "Target" }), el("th", { text: "Status" }),
    el("th", { text: "Sources" }), el("th", { text: "Duration" }), el("th", { text: "Summary" })
  ));
  const body = el("tbody", {}, ...combined.map((x) => {
    const endTs = x.ongoing ? (o.generated_at || Date.now() / 1000) : (x.resolved_at || x.opened_at);
    const dur = x.opened_at ? spanText(Math.max(60, endTs - x.opened_at)) : "–";
    const badgeCls = x.ongoing ? (x.state === "early" ? "warning" : "error") : "ok";
    const badgeTxt = x.ongoing ? (x.baselined ? "Baselined" : x.state) : "Resolved";
    return el("tr", {},
      el("td", { class: "when", text: x.opened_at ? fmtTime.format(new Date(x.opened_at * 1000)) : "–" }),
      el("td", {}, linkOrText(x.label || x.target_key, x.url)),
      el("td", {}, el("span", { class: `badge ${badgeCls}`, text: badgeTxt })),
      el("td", { class: "mono", text: (x.sources || []).join(", ") }),
      el("td", { class: "when", text: dur }),
      el("td", { text: x.summary || "" })
    );
  }));
  tbl.replaceChildren(head, body);
}

function renderAll() {
  if (state.overview) {
    renderStatus(state.overview);
    renderTiles(state.overview);
    renderBluesky(state.overview);
    renderStatusFeeds(state.overview);
    renderAsns(state.overview);
    renderHistory(state.overview);
  }
  renderMapSection();
  renderTimeline();
}

async function refresh() {
  clearTimeout(state.timer);
  try {
    await loadWorld();
    const q = `hours=${state.hours}`;
    const [ov, mp, tl] = await Promise.all([
      getJSON(`/api/overview?${q}`),
      getJSON(`/api/map?${q}`),
      getJSON(`/api/timeline?${q}`),
    ]);
    state.overview = ov;
    state.mapData = mp;
    state.timeline = tl;
    $("map-live").className = "pill live ok";
    $("map-live").lastChild.textContent = "Live";
    renderAll();
    if (state.selectedCC) {
      const cc = state.selectedCC;
      const reqId = ++state.countryReqId;
      getJSON(`/api/country?code=${encodeURIComponent(cc)}&hours=${state.hours}`)
        .then((detail) => {
          if (reqId === state.countryReqId && state.selectedCC === cc) {
            state.countryDetail = detail;
            state.countryLoading = false;
            renderInspector(cc, detail, false);
          }
        })
        .catch(() => {
          if (reqId === state.countryReqId && state.selectedCC === cc) {
            state.countryLoading = false;
            if (!state.countryDetail) renderInspector(cc, null, false);
          }
        });
    }
  } catch (err) {
    $("map-live").className = "pill live bad";
    $("map-live").lastChild.textContent = "Offline";
  } finally {
    if (!document.hidden) state.timer = setTimeout(refresh, REFRESH_MS);
  }
}

// ---------- Wiring ----------
(function init() {
  const root = document.documentElement;
  const saved = (() => { try { return localStorage.getItem("theme"); } catch { return null; } })();
  if (saved === "dark" || saved === "light") root.setAttribute("data-theme", saved);

  $("theme").addEventListener("click", () => {
    const isDark = root.getAttribute("data-theme") === "dark"
      || (!root.getAttribute("data-theme") && window.matchMedia("(prefers-color-scheme: dark)").matches);
    const next = isDark ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("theme", next); } catch { /* ignore */ }
    renderMapSvg();
    renderTimeline();
  });

  $("view-switch").addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-view]");
    if (!btn) return;
    setView(btn.dataset.view, true);
  });
  window.addEventListener("hashchange", () => {
    setView(window.location.hash === "#cves" ? "cves" : "outages", false);
  });

  $("range").addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-hours]");
    if (!btn) return;
    state.hours = Number(btn.dataset.hours) || 24;
    for (const b of $("range").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b === btn));
    refresh();
  });

  $("search").addEventListener("input", (evt) => {
    state.query = evt.target.value.trim();
    if (state.viewName === "cves") renderCves();
    else renderAll();
  });

  $("map-layer").addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-layer]");
    if (!btn) return;
    state.layer = btn.dataset.layer === "traffic" ? "traffic" : "outages";
    for (const b of $("map-layer").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b === btn));
    renderMapSvg();
  });

  $("map-filters").addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-src]");
    if (!btn) return;
    const src = btn.dataset.src;
    if (state.showSrc.has(src)) state.showSrc.delete(src); else state.showSrc.add(src);
    btn.setAttribute("aria-pressed", String(state.showSrc.has(src)));
    renderMapSection();
  });

  $("map-regions").addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-region]");
    if (!btn) return;
    setRegion(btn.dataset.region);
  });

  $("zoom-in").addEventListener("click", () => zoomAt(1.5, MAP_W / 2, MAP_H / 2));
  $("zoom-out").addEventListener("click", () => zoomAt(1 / 1.5, MAP_W / 2, MAP_H / 2));
  $("zoom-reset").addEventListener("click", () => setRegion("world"));

  // CVE view controls
  $("cve-filters").addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-filter]");
    if (!btn) return;
    state.cveFilter = btn.dataset.filter || "all";
    for (const b of $("cve-filters").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b === btn));
    renderCves();
  });

  $("cve-sort").addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-sort]");
    if (!btn) return;
    state.cveSort = btn.dataset.sort || "date";
    for (const b of $("cve-sort").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b === btn));
    renderCves();
  });

  $("cve-refresh").addEventListener("click", () => loadCves(true));

  // Interactive SVG map pan, wheel-zoom, hover & click-to-inspect
  const svg = $("map-svg");
  svg.addEventListener("wheel", (evt) => {
    if (!evt.deltaY) return;
    evt.preventDefault();
    const [sx, sy] = clientToSvg(evt);
    const factor = evt.deltaY < 0 ? 1.25 : 0.8;
    zoomAt(factor, sx, sy);
  }, { passive: false });

  svg.addEventListener("pointerdown", (evt) => {
    if (evt.button !== 0) return;
    const hit = evt.target.closest("[data-cc]");
    state.drag = {
      active: true,
      moved: false,
      pointerId: evt.pointerId,
      downCC: hit ? (hit.getAttribute("data-cc") || "") : "",
      startX: evt.clientX,
      startY: evt.clientY,
      startTx: state.view.tx,
      startTy: state.view.ty,
    };
  });

  svg.addEventListener("pointermove", (evt) => {
    if (state.drag.active) {
      if (evt.pointerId !== state.drag.pointerId) return;
      const dxPx = evt.clientX - state.drag.startX;
      const dyPx = evt.clientY - state.drag.startY;
      if (!state.drag.moved && Math.hypot(dxPx, dyPx) > 4) {
        state.drag.moved = true;
        svg.classList.add("dragging");
        hideTip();
        try { svg.setPointerCapture(evt.pointerId); } catch { /* ignore */ }
      }
      if (state.drag.moved) {
        const { s } = svgMetrics();
        state.view = clampView(state.drag.startTx + dxPx / s, state.drag.startTy + dyPx / s, state.view.k);
        if (state.view.k > 1 && state.region) {
          state.region = "";
          for (const b of $("map-regions").querySelectorAll("button[data-region]")) {
            b.setAttribute("aria-pressed", "false");
          }
        }
        applyTransform();
      }
      return;
    }
    const target = evt.target.closest("[data-cc]");
    if (!target) return hideTip();
    showCountryTooltip(evt, target.getAttribute("data-cc"));
  });

  function finishDrag(evt, canceled) {
    if (!state.drag.active || evt.pointerId !== state.drag.pointerId) return;
    const wasMoved = state.drag.moved;
    const downCC = state.drag.downCC;
    state.drag.active = false;
    state.drag.moved = false;
    state.drag.pointerId = null;
    state.drag.downCC = "";
    svg.classList.remove("dragging");
    if (wasMoved) {
      try { svg.releasePointerCapture(evt.pointerId); } catch { /* ignore */ }
      return;
    }
    if (canceled || evt.button !== 0) return;
    const target = evt.target && evt.target.closest ? evt.target.closest("[data-cc]") : null;
    const cc = (target && target.getAttribute("data-cc")) || (svg.contains(evt.target) ? downCC : "");
    if (cc) selectCountry(cc);
  }

  window.addEventListener("pointerup", (evt) => finishDrag(evt, false));
  window.addEventListener("pointercancel", (evt) => finishDrag(evt, true));
  svg.addEventListener("mouseleave", hideTip);

  document.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape" && state.selectedCC) closeInspector();
  });

  window.addEventListener("resize", () => { if (state.viewName === "outages") renderTimeline(); });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) { clearTimeout(state.timer); }
    else { refresh(); }
  });

  setView(state.viewName, false);
  refresh();
})();
