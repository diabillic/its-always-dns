// It's always DNS web dashboard. All API strings render via textContent (never HTML).
"use strict";

const REFRESH_MS = 30000;
const LAT_N = 82;
const LAT_S = -60;
const SOURCES = ["radar", "ioda", "statuspage", "bluesky"];
const SRC_LABEL = { radar: "Radar", ioda: "IODA", statuspage: "Status", bluesky: "Bluesky" };
const SRC_COLOR = { radar: "--series-2", ioda: "--series-4", statuspage: "--critical", bluesky: "--series-1" };

const state = {
  hours: 24,
  query: "",
  overview: null,
  mapData: null,
  timeline: null,
  showSrc: new Set(SOURCES),
  world: null,
  worldP: null,
  hits: [],
  timer: null,
  raf: 0,
};

const $ = (id) => document.getElementById(id);
const regionNames = (() => { try { return new Intl.DisplayNames(["en"], { type: "region" }); } catch { return null; } })();
const nf = new Intl.NumberFormat();
const fmtTime = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
const fmtHour = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
const fmtDay = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });
const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)");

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
  try { return (regionNames && regionNames.of(cc.toUpperCase())) || cc; } catch { return cc; }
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

// ---------- tooltip ----------
const tip = $("tip");
function showTip(evt, title, rows) {
  tip.replaceChildren(
    el("div", { class: "t", text: title }),
    ...rows.map((r) => el("div", { class: "r" }, r.cls ? el("i", { class: r.cls }) : null, r.bold ? el("b", { text: r.bold }) : null, el("span", { text: r.text })))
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

// ---------- API ----------
async function getJSON(url) {
  const r = await fetch(url, { cache: "no-store" });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

function loadWorld() {
  if (!state.worldP) {
    state.worldP = getJSON("/world.json").then((w) => {
      const land = w.land.map((flat) => {
        const ring = [];
        let x = 0, y = 0;
        for (let i = 0; i < flat.length; i += 2) {
          x += flat[i]; y += flat[i + 1];
          ring.push([x / 10, y / 10]);
        }
        return ring;
      });
      state.world = { land, centroids: w.centroids || {} };
    }).catch((err) => { state.worldP = null; throw err; });
  }
  return state.worldP;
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

// ---------- World map ----------
function project(lonlat, W, H) {
  return [((lonlat[0] + 180) / 360) * W, ((LAT_N - lonlat[1]) / (LAT_N - LAT_S)) * H];
}

function drawMap() {
  const box = $("map"), base = $("map-base"), fx = $("map-fx");
  const W = box.clientWidth, H = box.clientHeight;
  if (!W || !H || !state.world) return;
  const dpr = window.devicePixelRatio || 1, PW = Math.round(W * dpr), PH = Math.round(H * dpr);
  for (const c of [base, fx]) if (c.width !== PW || c.height !== PH) { c.width = PW; c.height = PH; }

  const ctx = base.getContext("2d");
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.clearRect(0, 0, PW, PH);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  ctx.beginPath();
  for (const ring of state.world.land) {
    ring.forEach((pt, i) => {
      const [x, y] = project(pt, W, H);
      if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y);
    });
    ctx.closePath();
  }
  ctx.fillStyle = cssVar("--land");
  ctx.fill();
  ctx.strokeStyle = cssVar("--surface");
  ctx.lineWidth = 0.6;
  ctx.stroke();

  // Group visible points by country centroid so markers stack cleanly
  const byCC = new Map();
  for (const p of (state.mapData && state.mapData.points) || []) {
    if (!state.showSrc.has(p.source)) continue;
    if (!matchesQuery(p.label, p.summary, p.country, p.source)) continue;
    const cc = (p.country || "").toUpperCase();
    const ll = cc && state.world.centroids[cc];
    if (!ll) continue;
    if (!byCC.has(cc)) byCC.set(cc, { cc, ll, items: [] });
    byCC.get(cc).items.push(p);
  }

  state.hits = [];
  const surface = cssVar("--surface");
  for (const grp of byCC.values()) {
    const [x, y] = project(grp.ll, W, H);
    const primary = grp.items[0];
    const ongoing = grp.items.some((i) => i.ongoing);
    const color = cssVar(SRC_COLOR[primary.source] || "--series-1");
    const r = Math.min(11, 4.5 + Math.log2(grp.items.length + 1) * 2);
    state.hits.push({ x, y, r: r + 5, grp, color, ongoing });

    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.globalAlpha = ongoing ? 0.92 : 0.55;
    ctx.fill();
    ctx.globalAlpha = 1;
    ctx.strokeStyle = surface;
    ctx.lineWidth = 1.5;
    ctx.stroke();
  }

  if (!state.raf && (!reducedMotion || !reducedMotion.matches) && state.hits.some((h) => h.ongoing)) {
    state.raf = requestAnimationFrame(animatePulses);
  } else {
    const fctx = fx.getContext("2d");
    fctx.setTransform(1, 0, 0, 1, 0, 0);
    fctx.clearRect(0, 0, fx.width, fx.height);
  }
}

function animatePulses(ts) {
  const fx = $("map-fx"), box = $("map");
  if (!fx || !box || document.hidden || !state.hits.some((h) => h.ongoing)) {
    state.raf = 0;
    return;
  }
  const dpr = window.devicePixelRatio || 1;
  const ctx = fx.getContext("2d");
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.clearRect(0, 0, fx.width, fx.height);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const phase = (ts % 2200) / 2200;
  for (const h of state.hits) {
    if (!h.ongoing) continue;
    ctx.beginPath();
    ctx.arc(h.x, h.y, h.r + phase * 18, 0, Math.PI * 2);
    ctx.strokeStyle = h.color;
    ctx.globalAlpha = 0.65 * (1 - phase);
    ctx.lineWidth = 1.8;
    ctx.stroke();
  }
  ctx.globalAlpha = 1;
  state.raf = requestAnimationFrame(animatePulses);
}

function renderMapSection() {
  const d = state.mapData;
  if (!d) return;
  for (const src of SOURCES) {
    const elCount = $(`map-n-${src}`);
    if (elCount) elCount.textContent = nf.format((d.counts && d.counts[src]) || 0);
  }
  const visible = (d.points || d.feed || []).filter((e) => state.showSrc.has(e.source) && matchesQuery(e.label, e.summary, e.country, e.source));
  $("map-hint").textContent = `${nf.format(visible.length)} visible signal${visible.length === 1 ? "" : "s"} across Cloudflare Radar, IODA v2, official status pages, and Bluesky`;

  if (!visible.length) {
    $("map-feed").replaceChildren(el("li", { class: "empty", text: "No matching signals in this window." }));
  } else {
    const today = new Date().toDateString();
    $("map-feed").replaceChildren(...visible.slice(0, 40).map((e) => {
      const dt = new Date((e.at || 0) * 1000);
      const tStr = e.at ? (dt.toDateString() === today ? fmtHour.format(dt) : fmtDay.format(dt)) : "";
      const place = e.country ? `${flag(e.country)} ${e.label}` : e.label;
      return el("li", {},
        el("i", { class: `c-${e.source}` }),
        el("span", { class: "src" }, linkOrText(`${SRC_LABEL[e.source] || e.source} · ${place}`, e.url)),
        el("span", { class: "t", text: tStr }),
        el("span", { class: "what", text: e.summary })
      );
    }));
  }
  drawMap();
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

    // Overlay outage start markers on the traffic timeline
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

    // X-axis ticks
    for (let i = 0; i <= 4; i++) {
      const t = tMin + ((tMax - tMin) * i) / 4;
      const lbl = svgEl("text", { x: xOf(t), y: H - 6, "text-anchor": i === 0 ? "start" : i === 4 ? "end" : "middle" });
      lbl.textContent = tl.traffic_range === "24h" ? fmtHour.format(new Date(t * 1000)) : fmtDay.format(new Date(t * 1000));
      s.append(lbl);
    }
    chartBox.replaceChildren(s);
  }

  // Horizontal outage duration bars across all 4 sources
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

// ---------- Official Status Pages + Watched ASNs ----------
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

// ---------- Global Telemetry & Correlated History Tables ----------
function renderTelemetryTable() {
  const events = ((state.timeline && state.timeline.events) || []).filter((e) =>
    matchesQuery(e.label, e.summary, e.country, e.source, e.asn ? `AS${e.asn}` : "")
  );
  const tbl = $("telemetry-table");
  if (!events.length) {
    tbl.replaceChildren(el("tbody", {}, el("tr", {}, el("td", { class: "empty", text: "No Radar or IODA telemetry events recorded in this range yet." }))));
    return;
  }
  const head = el("thead", {}, el("tr", {},
    el("th", { text: "When" }), el("th", { text: "Source" }), el("th", { text: "Scope" }),
    el("th", { text: "Target" }), el("th", { text: "State" }), el("th", { text: "Summary" })
  ));
  const body = el("tbody", {}, ...events.slice(0, 120).map((e) => {
    const place = e.country ? `${flag(e.country)} ${e.label}` : e.label;
    return el("tr", {},
      el("td", { class: "when", text: e.started_at ? fmtTime.format(new Date(e.started_at * 1000)) : "–" }),
      el("td", {}, el("span", { class: "badge", text: SRC_LABEL[e.source] || e.source })),
      el("td", {}, el("span", { class: `badge ${e.in_scope ? "alerted" : "global"}`, text: e.in_scope ? "Alerted" : "Global" })),
      el("td", {}, el("span", { class: "flag", text: e.country ? flag(e.country) : "" }), linkOrText(e.label || countryName(e.country) || "Global", e.url)),
      el("td", {}, el("span", { class: `badge ${e.ongoing ? "error" : "ok"}`, text: e.ongoing ? "Ongoing" : "Ended" })),
      el("td", { text: e.summary })
    );
  }));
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
  renderTelemetryTable();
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
    drawMap();
    renderTimeline();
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
    renderAll();
  });

  $("map-filters").addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-src]");
    if (!btn) return;
    const src = btn.dataset.src;
    if (state.showSrc.has(src)) state.showSrc.delete(src); else state.showSrc.add(src);
    btn.setAttribute("aria-pressed", String(state.showSrc.has(src)));
    renderMapSection();
  });

  $("map-fx").addEventListener("mousemove", (evt) => {
    const rect = $("map-fx").getBoundingClientRect();
    const mx = evt.clientX - rect.left, my = evt.clientY - rect.top;
    let best = null, bestD = Infinity;
    for (const h of state.hits) {
      const d = Math.hypot(mx - h.x, my - h.y);
      if (d <= h.r + 6 && d < bestD) { best = h; bestD = d; }
    }
    if (!best) return hideTip();
    const { cc, items } = best.grp;
    const rows = items.slice(0, 5).map((i) => ({
      cls: `c-${i.source}`,
      bold: SRC_LABEL[i.source] || i.source,
      text: `${i.label}: ${i.summary}`,
    }));
    if (items.length > 5) rows.push({ text: `+ ${items.length - 5} more events` });
    showTip(evt, `${flag(cc)} ${countryName(cc) || cc}`, rows);
  });
  $("map-fx").addEventListener("mouseleave", hideTip);

  window.addEventListener("resize", () => { drawMap(); renderTimeline(); });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) { clearTimeout(state.timer); }
    else { refresh(); }
  });

  refresh();
})();
