"""Main agent loop, source health tracking, durable Discord outbox, and read-only MCP bus."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from .bus import BusTool, Runtime, schema
from .config import Config
from .correlator import AUTHOR, Correlator
from .cves import CveFeed
from .findings import Finding
from .models import Signal, SourceResult, infer_country
from .notice import ICONS, Message, Outbox, Section
from .state import State

log = logging.getLogger("its_always_dns")

TICK = 5
FLUSH_RETRY_SECONDS = 60
DISPLAY_EVENTS_CAP = 500
DISPLAY_RETENTION_SECONDS = 30 * 86400
AVATAR = ICONS.format("cloudflare")


class Agent:
    def __init__(
        self,
        cfg: Config,
        state: State,
        outbox: Outbox,
        collectors: list[Any],
        correlator: Correlator | None = None,
        runtime: Runtime | None = None,
        cve_feed: CveFeed | None = None,
    ):
        self.cfg = cfg
        self.state = state
        self.outbox = outbox
        self.collectors = collectors
        self.correlator = correlator or Correlator(cfg, state)
        self.runtime = runtime or Runtime("its-always-dns")
        self.cve_feed = cve_feed or CveFeed(cfg)
        self.lock = threading.RLock()
        self._last_poll = 0.0
        self._next_flush_at = 0.0
        self._status_feeds: list[dict[str, Any]] = []
        self._radar_traffic: dict[str, list[dict[str, float]]] = {"24h": [], "7d": []}
        self._radar_top_locations: dict[str, dict[str, Any]] = {}
        self._bluesky_display: dict[str, Any] = {}
        self._prune_out_of_scope_incidents()

    def _prune_out_of_scope_incidents(self) -> None:
        incidents = self.state["incidents"]
        stale_keys = [
            k for k in list(incidents)
            if (k.startswith("country:") and k != "country:US")
            or (k.startswith("region:") and not k.startswith("region:US-"))
        ]
        if stale_keys:
            for k in stale_keys:
                incidents.pop(k, None)
            self.state.save()

    # --- Durable Discord outbox (survives Discord outages and container restarts) ---

    def say(self, msg: Message) -> None:
        self.state["pending"].setdefault("messages", []).append({
            "title": msg.title,
            "level": msg.level,
            "footer": msg.footer,
            "sections": [
                {"heading": s.heading, "lines": s.lines, "note": s.note, "bullets": s.bullets}
                for s in msg.sections
            ],
        })
        self.state.save()

    def flush(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if now < self._next_flush_at:
            return
        while True:
            with self.lock:
                queue = self.state["pending"].get("messages", [])
                if not queue:
                    return
                m = dict(queue[0])
            msg = Message(
                m["title"],
                m["level"],
                [Section(**s) for s in m["sections"]],
                AUTHOR,
                footer=m.get("footer") or "",
            )
            if not self.outbox.send(msg):
                self._next_flush_at = now + FLUSH_RETRY_SECONDS
                return
            self._next_flush_at = 0.0
            with self.lock:
                queue = self.state["pending"].get("messages", [])
                if queue:
                    queue.pop(0)
                    self.state.save()

    def problem(self, key: str, title: str, lines: list[str]) -> None:
        known = self.state["problems"]
        if known.get(key) != title:
            known[key] = title
            self.say(Message(f"❌ {title}", "error", [Section("", lines, bullets=False)], AUTHOR))

    def clear_problem(self, key: str) -> None:
        title = self.state["problems"].pop(key, None)
        if title:
            self.say(Message(f"✅ Resolved: {title}", "ok", [], AUTHOR))

    # --- Poll cycle ---

    def cycle(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        self.flush(now=now)

        all_signals: list[Signal] = []
        results: list[tuple[Any, SourceResult]] = []
        unavailable_sources: set[str] = set()
        unavailable_targets: set[str] = set()
        for col in self.collectors:
            try:
                res = col.poll(now=now)
            except Exception as exc:
                msg = f"{type(exc).__name__}: {exc}"
                log.exception("Collector %s raised unexpectedly", getattr(col, "name", col))
                res = SourceResult(source=getattr(col, "name", "unknown"), ok=False, error=msg)
            results.append((col, res))
            if not res.disabled:
                # Retain signals from healthy feeds even if statuspage hit bulk_failed
                all_signals.extend(res.signals)
                if res.source == "statuspage":
                    for slug in res.feed_errors:
                        unavailable_targets.add(f"svc:{slug}")
                    if not res.ok and not res.feed_ok:
                        unavailable_sources.add("statuspage")
                elif not res.ok:
                    unavailable_sources.add(res.source)

        with self.lock:
            self._last_poll = now
            for col, res in results:
                self._track_source(col, res, now)
                self._record_display(res, now)

            baseline_only = not bool(self.state["meta"].get("initialized"))
            msg = self.correlator.process(
                all_signals,
                now=now,
                baseline_only=baseline_only,
                unavailable_sources=unavailable_sources,
                unavailable_targets=unavailable_targets,
            )
            if baseline_only:
                self.state["meta"]["initialized"] = True
            if msg is not None:
                self.say(msg)

            self.state.save()
            self._record_runtime()

        self.flush(now=now)

    def _track_source(self, col: Any, res: SourceResult, now: float) -> None:
        sources = self.state["sources"]
        entry = sources.setdefault(res.source, {
            "status": "unknown",
            "last_ok_at": None,
            "failing_since": None,
            "consecutive_errors": 0,
            "last_error": "",
            "items_checked": 0,
            "failing_feeds": {},
        })
        entry["items_checked"] = res.items_checked

        if res.disabled:
            entry["status"] = "disabled"
            entry["last_error"] = ""
            entry["failing_since"] = None
            entry["consecutive_errors"] = 0
            self.clear_problem(f"auth:{res.source}")
            self.clear_problem(f"source:{res.source}")
            return

        # Immediate single alert for Radar auth rejection (don't wait 2 h)
        if getattr(col, "auth_failed", False):
            entry["status"] = "error"
            entry["last_error"] = res.error
            entry["consecutive_errors"] = int(entry.get("consecutive_errors") or 0) + 1
            self.problem(f"auth:{res.source}", "Cloudflare Radar token rejected", [res.error])
            return

        stale_sec = self.cfg.source_stale_minutes * 60
        if res.ok:
            entry["last_ok_at"] = now
            entry["failing_since"] = None
            entry["consecutive_errors"] = 0
            entry["last_error"] = ""
            self.clear_problem(f"auth:{res.source}")
            self.clear_problem(f"source:{res.source}")
        else:
            entry["consecutive_errors"] = int(entry.get("consecutive_errors") or 0) + 1
            entry["last_error"] = res.error
            if not entry.get("failing_since"):
                entry["failing_since"] = now
            entry["status"] = "error"
            if (now - entry["failing_since"]) >= stale_sec:
                self.problem(
                    f"source:{res.source}",
                    f"{res.source} unreachable for {self.cfg.source_stale_minutes} min",
                    [res.error or "No error detail"],
                )
            return

        # Per-feed tracking for status_pages (24 h single-feed stale alert)
        feed_stale_sec = self.cfg.feed_stale_hours * 3600
        failing_feeds: dict[str, dict[str, Any]] = entry.setdefault("failing_feeds", {})
        for slug in res.feed_ok:
            if slug in failing_feeds:
                del failing_feeds[slug]
            self.clear_problem(f"feed:{slug}")
        for slug, err in res.feed_errors.items():
            fmeta = failing_feeds.setdefault(slug, {"since": now, "error": err})
            fmeta["error"] = err
            if (now - fmeta["since"]) >= feed_stale_sec:
                self.problem(
                    f"feed:{slug}",
                    f"Status feed '{slug}' failing for {self.cfg.feed_stale_hours} h",
                    [f"Last error: {err}", "Feed URL or response format may have changed."],
                )

        entry["status"] = "degraded" if failing_feeds else "ok"

    def _record_display(self, res: SourceResult, now: float) -> None:
        disp = res.display if isinstance(res.display, dict) else {}
        if not disp:
            return
        if res.source == "statuspage" and isinstance(disp.get("feeds"), list):
            self._status_feeds = [dict(f) for f in disp["feeds"]]
        elif res.source == "bluesky":
            self._bluesky_display = dict(disp)
        elif res.source == "radar":
            tr = disp.get("traffic")
            if isinstance(tr, dict):
                if tr.get("24h"):
                    self._radar_traffic["24h"] = list(tr["24h"])
                if tr.get("7d"):
                    self._radar_traffic["7d"] = list(tr["7d"])
            top = disp.get("top_locations")
            if isinstance(top, dict) and top:
                self._radar_top_locations = {k: dict(v) for k, v in top.items() if isinstance(v, dict)}

        incoming = disp.get("events")
        if res.ok and isinstance(incoming, list):
            cutoff = now - DISPLAY_RETENTION_SECONDS
            existing = self.state["meta"].get("display_events")
            by_key: dict[tuple[str, str], dict[str, Any]] = {}
            if isinstance(existing, list):
                for ev in existing:
                    if isinstance(ev, dict) and (ev.get("started_at") or ev.get("seen_at") or 0.0) >= cutoff:
                        by_key[(str(ev.get("source") or ""), str(ev.get("id") or ""))] = ev
            # Mark prior ongoing IODA events as no longer ongoing if omitted from latest IODA poll
            if res.source == "ioda":
                fresh_ids = {str(e.get("id") or "") for e in incoming if isinstance(e, dict)}
                for (src, eid), ev in by_key.items():
                    if src == "ioda" and ev.get("ongoing") and eid not in fresh_ids:
                        ev["ongoing"] = False
                        ev["ended_at"] = ev.get("ended_at") or now
            for ev in incoming:
                if not isinstance(ev, dict) or not ev.get("id"):
                    continue
                item = dict(ev)
                item["seen_at"] = now
                by_key[(str(item.get("source") or res.source), str(item["id"]))] = item
            merged = sorted(
                by_key.values(),
                key=lambda e: (e.get("started_at") or e.get("seen_at") or 0.0),
                reverse=True,
            )[:DISPLAY_EVENTS_CAP]
            self.state["meta"]["display_events"] = merged

    def dashboard_snapshot(self, hours: int = 24, now: float | None = None) -> dict[str, Any]:
        """Thread-safe read-only snapshot for the web dashboard (zero network calls)."""
        now = time.time() if now is None else now
        span = max(1, min(int(hours), 720))
        cutoff = now - span * 3600
        bsky_live: dict[str, Any] = {}
        for col in self.collectors:
            if getattr(col, "name", "") == "bluesky" and hasattr(col, "live_stats"):
                try:
                    bsky_live = col.live_stats(now)
                except Exception:
                    bsky_live = {}
        with self.lock:
            raw_events = self.state["meta"].get("display_events")
            events = [
                dict(e) for e in (raw_events if isinstance(raw_events, list) else [])
                if isinstance(e, dict) and (
                    e.get("ongoing")
                    or (e.get("ended_at") or e.get("started_at") or e.get("seen_at") or 0.0) >= cutoff
                )
            ]
            bluesky = dict(self._bluesky_display)
            bluesky.update(bsky_live)
            return {
                "generated_at": now,
                "hours": span,
                "agent": {
                    "name": AUTHOR,
                    "revision": self.runtime.revision or "dev",
                    "started_at": self.runtime.started_at,
                    "last_poll_at": self._last_poll or None,
                    "poll_seconds": self.cfg.poll_seconds,
                },
                "sources": {k: dict(v) for k, v in self.state["sources"].items()},
                "problems": dict(self.state["problems"]),
                "active_outages": self.correlator.active_outages(),
                "history": self.correlator.history(hours=span, now=now),
                "status_feeds": [dict(f) for f in self._status_feeds],
                "watch_asns": {str(k): v for k, v in sorted(self.cfg.watch_asns.items())},
                "bluesky": bluesky,
                "radar_traffic": {
                    "24h": list(self._radar_traffic["24h"]),
                    "7d": list(self._radar_traffic["7d"]),
                },
                "radar_top_locations": {k: dict(v) for k, v in self._radar_top_locations.items()},
                "display_events": events,
            }

    def country_detail(self, code: str, hours: int = 24, now: float | None = None) -> dict[str, Any]:
        """Country drill-down combining cached 4-source snapshot with lock-free Radar country traffic."""
        cc = str(code or "").strip().upper()
        now = time.time() if now is None else now
        span = max(1, min(int(hours), 720))
        snap = self.dashboard_snapshot(hours=span, now=now)

        # Perform on-demand Radar HTTP fetch completely outside self.lock
        default_rng = "24h" if span <= 24 else "7d"
        traffic_res: dict[str, Any] = {"ok": False, "reason": "unavailable", "range": default_rng, "traffic": []}
        for col in self.collectors:
            if getattr(col, "name", "") == "radar" and hasattr(col, "fetch_country_traffic"):
                try:
                    traffic_res = col.fetch_country_traffic(cc, hours=span, now=now)
                except Exception as exc:
                    log.debug("Country traffic fetch for %s failed: %s", cc, exc)
                    traffic_res = {"ok": False, "reason": "error", "range": default_rng, "traffic": []}
                break

        events: list[dict[str, Any]] = []
        for ev in snap.get("display_events") or []:
            ev_cc = str(ev.get("country") or "").upper() or infer_country(ev.get("summary") or "", ev.get("asn"))
            if ev_cc == cc:
                events.append({
                    "id": ev.get("id") or "",
                    "source": str(ev.get("source") or ""),
                    "country": cc,
                    "label": ev.get("label") or cc,
                    "summary": ev.get("summary") or "",
                    "severity": ev.get("severity") or "error",
                    "ongoing": bool(ev.get("ongoing")),
                    "in_scope": bool(ev.get("in_scope")),
                    "at": ev.get("started_at") or ev.get("seen_at") or snap.get("generated_at", 0.0),
                    "url": ev.get("url") or "",
                })
        for feed in snap.get("status_feeds") or []:
            for inc in feed.get("incidents") or []:
                ev_cc = infer_country(inc.get("summary") or "", target_key=f"svc:{feed.get('slug', '')}")
                if ev_cc == cc:
                    events.append({
                        "id": f"sp:{feed.get('slug')}:{inc.get('id')}",
                        "source": "statuspage",
                        "country": cc,
                        "label": feed.get("label") or feed.get("slug") or "Service",
                        "summary": inc.get("summary") or "Service outage",
                        "severity": "error",
                        "ongoing": True,
                        "in_scope": True,
                        "at": feed.get("checked_at") or snap.get("generated_at", 0.0),
                        "url": inc.get("url") or feed.get("status_url") or "",
                    })
        seen_bsky: set[str] = set()
        for target in (snap.get("bluesky") or {}).get("targets") or []:
            if target.get("spiking"):
                tk = target["target_key"]
                seen_bsky.add(tk)
                if infer_country(target.get("label") or "", target_key=tk) == cc:
                    events.append({
                        "id": f"bsky:{tk}",
                        "source": "bluesky",
                        "country": cc,
                        "label": target.get("label") or tk,
                        "summary": f"{target.get('current_authors', 0)} unique Bluesky reports (baseline ~{target.get('baseline_median', 0)})",
                        "severity": "warning",
                        "ongoing": True,
                        "in_scope": True,
                        "at": snap.get("generated_at", 0.0),
                        "url": "",
                    })
        active_outages: list[dict[str, Any]] = []
        for inc in snap.get("active_outages") or []:
            inc_cc = infer_country(inc.get("summary") or "", target_key=inc.get("target_key") or "")
            if inc_cc == cc:
                active_outages.append(dict(inc))
                if "bluesky" in (inc.get("sources") or []) and inc.get("target_key") not in seen_bsky:
                    events.append({
                        "id": f"bsky:{inc.get('target_key')}",
                        "source": "bluesky",
                        "country": cc,
                        "label": inc.get("label") or "",
                        "summary": inc.get("summary") or "",
                        "severity": inc.get("severity") or "warning",
                        "ongoing": True,
                        "in_scope": True,
                        "at": inc.get("opened_at") or snap.get("generated_at", 0.0),
                        "url": inc.get("url") or "",
                    })

        events.sort(key=lambda e: (0 if e["ongoing"] else 1, -(e["at"] or 0.0)))
        top = (snap.get("radar_top_locations") or {}).get(cc) or {}
        return {
            "generated_at": snap.get("generated_at", now),
            "code": cc,
            "name": top.get("name") or cc,
            "hours": span,
            "traffic_share": top.get("share"),
            "traffic_rank": top.get("rank"),
            "traffic_ok": bool(traffic_res.get("ok")),
            "traffic_reason": str(traffic_res.get("reason") or ""),
            "traffic_range": str(traffic_res.get("range") or default_rng),
            "traffic": list(traffic_res.get("traffic") or []),
            "events": events,
            "active_outages": active_outages,
            "links": {
                "radar": f"https://radar.cloudflare.com/{cc.lower()}",
                "ioda": f"https://ioda.inetintel.cc.gatech.edu/country/{cc}",
            },
        }

    def get_cves(self, force: bool = False, now: float | None = None) -> dict[str, Any]:
        """Dashboard-only exploited CVE catalog (cached 1h, completely outside Agent.lock)."""
        return self.cve_feed.get(now=now, force=force)

    def _record_runtime(self) -> None:
        findings = [Finding(k, v, "error") for k, v in self.state["problems"].items()]
        for inc in self.correlator.active_outages():
            if not inc.get("baselined"):
                findings.append(Finding(
                    f"outage:{inc['target_key']}",
                    f"{inc['label']}: {inc['summary']}",
                    inc.get("severity", "warning"),
                ))
        self.runtime.record(findings, None)

    def _due(self, now: float) -> bool:
        return self._last_poll == 0.0 or (now - self._last_poll) >= self.cfg.poll_seconds

    def tick(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        woke = self.runtime.wake.is_set()
        if woke:
            self.runtime.wake.clear()
        if woke or self._due(now):
            self.cycle(now=now)
        else:
            self.flush(now=now)

    def run(self) -> None:
        from . import health
        within = max(300, self.cfg.poll_seconds * 3)
        while True:
            health.beat("poll", within)
            try:
                self.tick()
            except Exception:
                log.exception("Poll tick failed")
            self.runtime.wake.wait(TICK)

    # --- Read-only MCP bus helpers & tools ---

    def get_active_outages(self) -> dict[str, Any]:
        with self.lock:
            active = self.correlator.active_outages()
            return {"active": active, "count": len(active), "problems": list(self.state["problems"].values())}

    def get_history(self, hours: int | None = 24) -> dict[str, Any]:
        span = 24 if hours is None else max(1, min(int(hours), 720))
        with self.lock:
            items = self.correlator.history(hours=span)
            return {"hours": span, "history": items, "count": len(items)}

    def get_sources(self) -> dict[str, Any]:
        with self.lock:
            return {"sources": {k: dict(v) for k, v in self.state["sources"].items()}}

    def get_watchlist(self) -> dict[str, Any]:
        feeds = []
        queries = []
        for col in self.collectors:
            if col.name == "statuspage" and hasattr(col, "watchlist"):
                feeds = col.watchlist()
            elif col.name == "bluesky" and hasattr(col, "watchlist"):
                queries = col.watchlist()
        return {
            "status_pages": feeds,
            "watch_asns": {str(k): v for k, v in sorted(self.cfg.watch_asns.items())},
            "bluesky_queries": queries,
            "status_min_impact": self.cfg.status_min_impact,
        }

    def tools(self) -> list[BusTool]:
        return self.runtime.common_tools(check_is_destructive=False) + [
            BusTool(
                "outage_active",
                "Active emerging and confirmed major internet, cloud, ISP, and SaaS outages tracked by It's always DNS. Read-only.",
                schema(),
                self.get_active_outages,
                read_only=True,
            ),
            BusTool(
                "outage_history",
                "Recent resolved outages tracked by It's always DNS over the last N hours (default 24, max 720). Read-only.",
                schema({"hours": {"type": "integer", "description": "Lookback window in hours (default 24)."}}),
                lambda hours=24: self.get_history(hours=hours),
                read_only=True,
            ),
            BusTool(
                "outage_sources",
                "Health, last poll time, and error status for all four outage collectors (statuspage, radar, ioda, bluesky). Read-only.",
                schema(),
                self.get_sources,
                read_only=True,
            ),
            BusTool(
                "outage_watchlist",
                "Configured status pages, watched US ISP and global cloud/CDN ASNs, and Bluesky spike queries. Read-only.",
                schema(),
                self.get_watchlist,
                read_only=True,
            ),
        ]
