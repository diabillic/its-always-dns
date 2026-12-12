"""Embedded read-only web dashboard: static assets (web/) plus JSON APIs for all four outage sources.

  GET /                        the dashboard UI
  GET /api/overview?hours=24   agent info, collector health, KPIs, active/history outages, status grid, ASNs, Bluesky
  GET /api/map?hours=24        geo-located events across all four sources + Radar top locations + signal feed
  GET /api/country?code=US     per-country Radar HTTP traffic curve (cached) + 4-source events + links
  GET /api/cves                known exploited CVEs (CISA KEV + FIRST EPSS + Cloudflare Radar, cached 1h)
  GET /api/timeline?hours=24   Cloudflare Radar global HTTP traffic curve + multi-source outage timeline bars & events
  GET /health                  200 {"ok": true} (container health; never requires auth)

Basic auth guards everything except /health when DASHBOARD_PASSWORD is set.
"""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .models import ASN_TO_SERVICE, ISO2_RE, infer_country

log = logging.getLogger("its_always_dns.dashboard")

WEB = os.path.join(os.path.dirname(__file__), "web")
STATIC: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/world.json": ("world.json", "application/json"),
    "/flags.woff2": ("flags.woff2", "font/woff2"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

# Country attribution helper is shared via models.infer_country so map and country inspector stay in sync.
_infer_country = infer_country


def _enrich_asns(snap: dict[str, Any]) -> list[dict[str, Any]]:
    active_by_key = {inc["target_key"]: inc for inc in snap.get("active_outages") or []}
    events_by_asn: dict[int, dict[str, Any]] = {}
    for ev in snap.get("display_events") or []:
        asn = ev.get("asn")
        if isinstance(asn, int) and ev.get("ongoing"):
            prev = events_by_asn.get(asn)
            if prev is None or ev.get("severity") == "error":
                events_by_asn[asn] = ev

    rows: list[dict[str, Any]] = []
    for raw_asn, name in (snap.get("watch_asns") or {}).items():
        try:
            asn = int(raw_asn)
        except (TypeError, ValueError):
            continue
        tkey = ASN_TO_SERVICE[asn][0] if asn in ASN_TO_SERVICE else f"asn:{asn}"
        inc = active_by_key.get(tkey)
        ev = events_by_asn.get(asn)
        status = "ok"
        summary = "Normal"
        if inc:
            status = "outage" if inc.get("state") == "confirmed" else "warning"
            summary = inc.get("summary") or "Active incident"
        elif ev:
            status = "outage" if ev.get("severity") == "error" else "warning"
            summary = ev.get("summary") or "Active signal"
        rows.append({
            "asn": asn,
            "name": name,
            "target_key": tkey,
            "status": status,
            "summary": summary,
            "url": f"https://radar.cloudflare.com/as{asn}",
        })
    rows.sort(key=lambda r: (0 if r["status"] == "outage" else (1 if r["status"] == "warning" else 2), r["name"].lower()))
    return rows


def build_overview(snap: dict[str, Any], hours: int) -> dict[str, Any]:
    active = snap.get("active_outages") or []
    active_confirmed = sum(1 for a in active if a.get("state") == "confirmed")
    active_early = sum(1 for a in active if a.get("state") == "early")
    feeds = snap.get("status_feeds") or []
    feeds_ok = sum(1 for f in feeds if f.get("status") == "ok")
    feeds_outage = sum(1 for f in feeds if f.get("status") == "outage")
    feeds_error = sum(1 for f in feeds if f.get("status") == "error")
    events = snap.get("display_events") or []
    bsky = snap.get("bluesky") or {}
    return {
        "generated_at": snap.get("generated_at", time.time()),
        "hours": hours,
        "agent": snap.get("agent") or {},
        "sources": snap.get("sources") or {},
        "problems": snap.get("problems") or {},
        "kpis": {
            "active_confirmed": active_confirmed,
            "active_early": active_early,
            "resolved_in_range": len(snap.get("history") or []),
            "global_events": len(events),
            "feeds_total": len(feeds),
            "feeds_ok": feeds_ok,
            "feeds_outage": feeds_outage,
            "feeds_error": feeds_error,
            "bluesky_ppm": bsky.get("posts_per_min", 0.0),
            "bluesky_spiking": sum(1 for t in (bsky.get("targets") or []) if t.get("spiking")),
        },
        "active_outages": active,
        "history": snap.get("history") or [],
        "status_feeds": feeds,
        "watch_asns": snap.get("watch_asns") or {},
        "asn_rows": _enrich_asns(snap),
        "bluesky": bsky,
    }


def build_map(snap: dict[str, Any], hours: int) -> dict[str, Any]:
    points: list[dict[str, Any]] = []
    counts = {"radar": 0, "ioda": 0, "statuspage": 0, "bluesky": 0}

    # 1. Global Radar + IODA display events
    for ev in snap.get("display_events") or []:
        src = str(ev.get("source") or "")
        if src in counts:
            counts[src] += 1
        cc = str(ev.get("country") or "").upper() or _infer_country(ev.get("summary") or "", ev.get("asn"))
        ev_type = str(ev.get("outage_type") or ev.get("event_type") or "").strip()
        if ev_type and ev_type.islower():
            ev_type = ev_type.replace("_", " ").capitalize()
        points.append({
            "id": ev.get("id") or "",
            "source": src,
            "country": cc,
            "label": ev.get("label") or cc or "Global",
            "outage_type": ev_type or "Outage",
            "cause": str(ev.get("cause") or ""),
            "summary": ev.get("summary") or "",
            "severity": ev.get("severity") or "error",
            "ongoing": bool(ev.get("ongoing")),
            "in_scope": bool(ev.get("in_scope")),
            "at": ev.get("started_at") or ev.get("seen_at") or snap.get("generated_at", 0.0),
            "ended_at": ev.get("ended_at"),
            "url": ev.get("url") or "",
        })

    # 2. Active status page incidents
    for feed in snap.get("status_feeds") or []:
        for inc in feed.get("incidents") or []:
            counts["statuspage"] += 1
            cc = _infer_country(inc.get("summary") or "", target_key=f"svc:{feed.get('slug', '')}")
            points.append({
                "id": f"sp:{feed.get('slug')}:{inc.get('id')}",
                "source": "statuspage",
                "country": cc,
                "label": feed.get("label") or feed.get("slug") or "Service",
                "outage_type": "Service",
                "cause": "Official incident",
                "summary": inc.get("summary") or "Service outage",
                "severity": "error",
                "ongoing": True,
                "in_scope": True,
                "at": feed.get("checked_at") or snap.get("generated_at", 0.0),
                "ended_at": None,
                "url": inc.get("url") or feed.get("status_url") or "",
            })

    # 3. Active Bluesky spikes (plus any Bluesky-backed active outage)
    seen_bsky: set[str] = set()
    for target in (snap.get("bluesky") or {}).get("targets") or []:
        if target.get("spiking"):
            tk = target["target_key"]
            seen_bsky.add(tk)
            counts["bluesky"] += 1
            cc = _infer_country(target.get("label") or "", target_key=tk)
            points.append({
                "id": f"bsky:{tk}",
                "source": "bluesky",
                "country": cc,
                "label": target.get("label") or tk,
                "outage_type": "Crowd spike",
                "cause": "Bluesky report surge",
                "summary": f"{target.get('current_authors', 0)} unique Bluesky reports (baseline ~{target.get('baseline_median', 0)})",
                "severity": "warning",
                "ongoing": True,
                "in_scope": True,
                "at": snap.get("generated_at", 0.0),
                "ended_at": None,
                "url": "",
            })
    for inc in snap.get("active_outages") or []:
        if "bluesky" in (inc.get("sources") or []) and inc.get("target_key") not in seen_bsky:
            counts["bluesky"] += 1
            cc = _infer_country(inc.get("summary") or "", target_key=inc.get("target_key") or "")
            points.append({
                "id": f"bsky:{inc.get('target_key')}",
                "source": "bluesky",
                "country": cc,
                "label": inc.get("label") or "",
                "outage_type": "Crowd spike",
                "cause": "Bluesky report surge",
                "summary": inc.get("summary") or "",
                "severity": inc.get("severity") or "warning",
                "ongoing": True,
                "in_scope": True,
                "at": inc.get("opened_at") or snap.get("generated_at", 0.0),
                "ended_at": None,
                "url": inc.get("url") or "",
            })

    points.sort(key=lambda p: (0 if p["ongoing"] else 1, -(p["at"] or 0.0)))
    return {
        "generated_at": snap.get("generated_at", time.time()),
        "hours": hours,
        "counts": counts,
        "top_locations": dict(snap.get("radar_top_locations") or {}),
        "points": points,
        "feed": points[:60],
    }


def build_timeline(snap: dict[str, Any], hours: int) -> dict[str, Any]:
    now = snap.get("generated_at") or time.time()
    traffic_map = snap.get("radar_traffic") or {}
    traffic_key = "24h" if hours <= 24 else "7d"
    traffic = traffic_map.get(traffic_key) or traffic_map.get("24h") or []

    bars: list[dict[str, Any]] = []
    # Correlated active & resolved incidents
    for inc in snap.get("active_outages") or []:
        bars.append({
            "id": f"inc:{inc.get('target_key')}",
            "label": inc.get("label") or inc.get("target_key"),
            "source": (inc.get("sources") or ["statuspage"])[0],
            "sources": list(inc.get("sources") or []),
            "severity": inc.get("severity") or "error",
            "in_scope": True,
            "ongoing": True,
            "started_at": inc.get("opened_at") or now,
            "ended_at": now,
            "summary": inc.get("summary") or "",
            "url": inc.get("url") or "",
        })
    for h in snap.get("history") or []:
        bars.append({
            "id": f"hist:{h.get('target_key')}:{int(h.get('opened_at') or 0)}",
            "label": h.get("label") or h.get("target_key"),
            "source": (h.get("sources") or ["statuspage"])[0],
            "sources": list(h.get("sources") or []),
            "severity": "error" if h.get("state") == "confirmed" else "warning",
            "in_scope": True,
            "ongoing": False,
            "started_at": h.get("opened_at") or h.get("resolved_at") or now,
            "ended_at": h.get("resolved_at") or now,
            "summary": h.get("summary") or "",
            "url": "",
        })

    # Global Radar + IODA events
    events = list(snap.get("display_events") or [])
    for ev in events[:60]:
        bars.append({
            "id": ev.get("id") or "",
            "label": ev.get("label") or "Global",
            "source": ev.get("source") or "radar",
            "sources": [ev.get("source") or "radar"],
            "severity": ev.get("severity") or "error",
            "in_scope": bool(ev.get("in_scope")),
            "ongoing": bool(ev.get("ongoing")),
            "started_at": ev.get("started_at") or now,
            "ended_at": now if ev.get("ongoing") else (ev.get("ended_at") or ev.get("started_at") or now),
            "summary": ev.get("summary") or "",
            "url": ev.get("url") or "",
        })

    bars.sort(key=lambda b: (0 if b["ongoing"] else 1, -(b["started_at"] or 0.0)))
    return {
        "generated_at": now,
        "hours": hours,
        "start_at": now - hours * 3600,
        "traffic_range": traffic_key,
        "traffic": traffic,
        "bars": bars[:40],
        "events": events,
    }


def make_handler(agent: Any, password: str = "", web_dir: str | None = None):
    static_root = web_dir or WEB

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 10
        server_version = "its-always-dns"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            log.debug("web %s - " + fmt, self.address_string(), *args)

        def _send(self, status: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, data: Any) -> None:
            self._send(status, json.dumps(data, default=str).encode("utf-8"), "application/json")

        def _authorized(self) -> bool:
            if not password:
                return True
            header = self.headers.get("Authorization", "")
            if not header.startswith("Basic "):
                return False
            try:
                supplied = base64.b64decode(header[6:]).decode("utf-8").partition(":")[2]
            except (ValueError, UnicodeDecodeError):
                return False
            return hmac.compare_digest(supplied.encode("utf-8"), password.encode("utf-8"))

        def _hours(self, params: dict[str, list[str]]) -> int:
            try:
                hours = int((params.get("hours") or ["24"])[0])
            except (TypeError, ValueError):
                hours = 24
            return min(max(hours, 1), 720)

        def do_HEAD(self) -> None:
            self.do_GET()

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/health":
                return self._json(200, {"ok": True})

            if not self._authorized():
                return self._send(
                    401,
                    b"Authentication required",
                    "text/plain; charset=utf-8",
                    {"WWW-Authenticate": 'Basic realm="It\'s always DNS"'},
                )

            if parsed.path in STATIC:
                filename, ctype = STATIC[parsed.path]
                full = os.path.join(static_root, filename)
                if not os.path.isfile(full):
                    return self._send(404, b"Not found", "text/plain; charset=utf-8")
                with open(full, "rb") as fh:
                    return self._send(200, fh.read(), ctype)

            params = parse_qs(parsed.query)
            hours = self._hours(params)
            if parsed.path == "/api/overview":
                return self._json(200, build_overview(agent.dashboard_snapshot(hours=hours), hours))
            if parsed.path == "/api/map":
                return self._json(200, build_map(agent.dashboard_snapshot(hours=hours), hours))
            if parsed.path == "/api/country":
                raw_code = (params.get("code") or [""])[0]
                cc = raw_code.upper()
                if not ISO2_RE.fullmatch(cc):
                    return self._json(400, {"error": "Invalid ISO-2 country code"})
                return self._json(200, agent.country_detail(cc, hours=hours))
            if parsed.path == "/api/cves":
                force = (params.get("refresh") or [""])[0] in ("1", "true", "yes")
                return self._json(200, agent.get_cves(force=force))
            if parsed.path == "/api/timeline":
                return self._json(200, build_timeline(agent.dashboard_snapshot(hours=hours), hours))

            return self._send(404, b"Not found", "text/plain; charset=utf-8")

    return Handler


def serve_dashboard(host: str, port: int, agent: Any, password: str = "", web_dir: str | None = None) -> ThreadingHTTPServer:
    """Start the embedded dashboard HTTP server in a daemon thread and return the server."""
    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((host, port), make_handler(agent, password=password, web_dir=web_dir))
    t = threading.Thread(target=srv.serve_forever, name="dashboard-http", daemon=True)
    t.start()
    log.info("Web dashboard listening on http://%s:%d (auth=%s)", host, srv.server_address[1], bool(password))
    return srv
