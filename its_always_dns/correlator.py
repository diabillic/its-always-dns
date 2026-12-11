"""Incident state machine: early-to-confirmed upgrades, deduplication, cascade damping, and digest batching."""

from __future__ import annotations

import time
from typing import Any

from .config import Config
from .models import UPSTREAM_PILLARS, Signal
from .notice import Message, Section
from .state import State

AUTHOR = "It's always DNS"
HISTORY_RETENTION_SECONDS = 30 * 86400
CASCADE_ROLLUP_SECONDS = 1800
CASCADE_FREE_DOWNSTREAM = 2


def _span(seconds: float) -> str:
    minutes = max(1, round(seconds / 60))
    d, rest = divmod(minutes, 1440)
    h, m = divmod(rest, 60)
    if d:
        return f"{d} d {h} h" if h else f"{d} d"
    return f"{h} h {m} min" if h else f"{m} min"


def _fmt_sources(sources: list[str]) -> str:
    return ", ".join(sorted(set(sources)))


def _fmt_line(inc: dict[str, Any], prefix: str = "") -> str:
    head = f"{prefix}{inc['label']}" if prefix else inc["label"]
    summary = inc.get("summary") or "Outage detected"
    srcs = _fmt_sources(inc.get("sources") or [])
    link = f" · [details]({inc['url']})" if inc.get("url") else ""
    return f"**{head}** — {summary} · {srcs}{link}"


class Correlator:
    def __init__(self, cfg: Config, state: State):
        self.cfg = cfg
        self.state = state

    @property
    def incidents(self) -> dict[str, dict[str, Any]]:
        return self.state["incidents"]

    def _cooldowns(self) -> dict[str, float]:
        return self.state["meta"].setdefault("cooldowns", {})

    def _history_list(self) -> list[dict[str, Any]]:
        return self.state["history"].setdefault("items", [])

    def active_outages(self) -> list[dict[str, Any]]:
        return sorted(
            (dict(v) for v in self.incidents.values()),
            key=lambda x: (0 if x.get("state") == "confirmed" else 1, x.get("opened_at", 0.0)),
        )

    def history(self, hours: int | None = 24, now: float | None = None) -> list[dict[str, Any]]:
        items = self._history_list()
        if not items:
            return []
        span_hours = 24 if hours is None else max(1, min(int(hours), 720))
        ref_now = time.time() if now is None else now
        cutoff = ref_now - span_hours * 3600
        return [dict(i) for i in items if (i.get("resolved_at") or 0.0) >= cutoff]

    def _active_upstream_key(self) -> str | None:
        active = [
            (inc.get("opened_at", 0.0), k)
            for k, inc in self.incidents.items()
            if k in UPSTREAM_PILLARS and inc.get("state") == "confirmed" and not inc.get("baselined")
        ]
        if not active:
            return None
        active.sort()
        return active[0][1]

    def _any_confirmed_open(self) -> bool:
        return any(inc.get("state") == "confirmed" and not inc.get("baselined") for inc in self.incidents.values())

    def process(
        self,
        signals: list[Signal],
        now: float,
        baseline_only: bool = False,
        unavailable_sources: set[str] | None = None,
        unavailable_targets: set[str] | None = None,
    ) -> Message | None:
        # Prune 30-day history
        hist_cutoff = now - HISTORY_RETENTION_SECONDS
        self.state["history"]["items"] = [
            h for h in self._history_list()
            if (h.get("resolved_at") or h.get("opened_at") or 0.0) >= hist_cutoff
        ]
        # Prune expired cooldowns
        cooldowns = self._cooldowns()
        for k in [k for k, until in cooldowns.items() if until <= now]:
            del cooldowns[k]

        # Group incoming signals by target_key; process upstream pillars first so cascades see them in the same cycle.
        grouped: dict[str, list[Signal]] = {}
        for s in signals:
            grouped.setdefault(s.target_key, []).append(s)

        ordered_keys = sorted(grouped.keys(), key=lambda k: (0 if k in UPSTREAM_PILLARS else 1, k))

        confirmed_lines: list[str] = []
        early_lines: list[str] = []
        resolved_lines: list[str] = []

        clear_sec = self.cfg.clear_minutes * 60
        cooldown_sec = self.cfg.cooldown_minutes * 60

        # 1. Process incoming active signals
        for target_key in ordered_keys:
            sigs = grouped[target_key]
            # Suppress broad:internet early signals while any confirmed outage is active
            if target_key == "broad:internet" and self._any_confirmed_open() and all(s.kind == "early" for s in sigs):
                continue

            has_confirmed = any(s.kind == "confirmed" for s in sigs)
            distinct_sources = sorted({s.source for s in sigs})
            best_sig = next((s for s in sigs if s.kind == "confirmed"), sigs[0])

            existing = self.incidents.get(target_key)
            if existing is not None:
                existing["last_seen"] = now
                for s in sigs:
                    if s.source not in existing["sources"]:
                        existing["sources"].append(s.source)
                    if s.external_id and s.external_id not in existing["external_ids"]:
                        existing["external_ids"].append(s.external_id)
                if best_sig.url and not existing.get("url"):
                    existing["url"] = best_sig.url

                # Upgrade early -> confirmed if a confirmed signal arrives OR >= 2 independent sources agree
                should_confirm = has_confirmed or len(set(existing["sources"])) >= 2
                if existing["state"] == "early" and should_confirm:
                    existing["state"] = "confirmed"
                    existing["severity"] = "error"
                    existing["summary"] = best_sig.summary
                    if best_sig.url:
                        existing["url"] = best_sig.url
                    if not baseline_only and not existing.get("folded_under"):
                        confirmed_lines.append(_fmt_line(existing, prefix="Confirmed: "))
                continue

            # Brand-new incident
            is_confirmed = has_confirmed or len(distinct_sources) >= 2
            if not is_confirmed and cooldowns.get(target_key, 0.0) > now:
                continue

            inc: dict[str, Any] = {
                "target_key": target_key,
                "label": best_sig.label,
                "state": "confirmed" if is_confirmed else "early",
                "severity": "error" if is_confirmed else "warning",
                "summary": best_sig.summary,
                "url": best_sig.url,
                "sources": list(distinct_sources),
                "external_ids": [s.external_id for s in sigs if s.external_id],
                "opened_at": now,
                "last_seen": now,
                "baselined": baseline_only,
                "folded_under": None,
            }
            if target_key in UPSTREAM_PILLARS:
                inc["downstream_announced"] = []
                inc["downstream_folded"] = {}
                inc["last_rollup_at"] = now
                inc["last_rollup_count"] = 0

            self.incidents[target_key] = inc
            if baseline_only:
                continue

            # Check upstream cloud/CDN cascade damping for downstream status-page openings
            upstream_key = self._active_upstream_key()
            is_downstream_sp = (
                upstream_key is not None
                and target_key.startswith("svc:")
                and target_key not in UPSTREAM_PILLARS
                and "statuspage" in distinct_sources
            )
            if is_downstream_sp:
                up = self.incidents[upstream_key]
                announced = up.setdefault("downstream_announced", [])
                folded = up.setdefault("downstream_folded", {})
                if len(announced) < CASCADE_FREE_DOWNSTREAM:
                    announced.append(target_key)
                else:
                    inc["folded_under"] = upstream_key
                    folded[target_key] = {"label": inc["label"], "resolved": False}
                    continue

            if is_confirmed:
                confirmed_lines.append(_fmt_line(inc))
            else:
                early_lines.append(_fmt_line(inc))

        # 2. Check resolutions (process downstream before upstreams so rollups reflect same-cycle clears)
        bad_sources = unavailable_sources or set()
        bad_targets = unavailable_targets or set()
        to_resolve: list[str] = []
        for k, inc in self.incidents.items():
            if k in grouped or (now - inc["last_seen"]) < clear_sec:
                continue
            inc_sources = set(inc.get("sources") or [])
            # Never falsely mark an outage resolved if every source backing it is currently failing
            if inc_sources and inc_sources.issubset(bad_sources):
                continue
            if k in bad_targets and inc_sources.issubset(bad_sources | {"statuspage"}):
                continue
            to_resolve.append(k)
        to_resolve.sort(key=lambda k: (1 if k in UPSTREAM_PILLARS else 0, k))

        for k in to_resolve:
            inc = self.incidents.pop(k)
            duration = _span(now - inc["opened_at"])
            record = {
                "target_key": inc["target_key"],
                "label": inc["label"],
                "state": inc["state"],
                "summary": inc["summary"],
                "sources": list(inc["sources"]),
                "opened_at": inc["opened_at"],
                "resolved_at": now,
            }
            self._history_list().append(record)
            if cooldown_sec > 0:
                cooldowns[k] = now + cooldown_sec

            folded_under = inc.get("folded_under")
            if folded_under and folded_under in self.incidents:
                up_folded = self.incidents[folded_under].setdefault("downstream_folded", {})
                if k in up_folded:
                    up_folded[k]["resolved"] = True
                continue  # suppressed while parent upstream outage is still active

            # Always un-mute any still-active folded downstreams when an upstream resolves (even if baselined)
            rollup_note = ""
            if k in UPSTREAM_PILLARS:
                folded = inc.get("downstream_folded") or {}
                if folded:
                    parts = []
                    for dk, meta in folded.items():
                        if dk in self.incidents:
                            self.incidents[dk]["folded_under"] = None
                            parts.append(f"{meta['label']} (still active)")
                        else:
                            parts.append(f"{meta['label']} (resolved)")
                    rollup_note = f" · Also affected ({len(folded)}): {', '.join(parts)}"

            if inc.get("baselined"):
                continue

            resolved_lines.append(f"**{inc['label']}** (lasted {duration} · {_fmt_sources(inc['sources'])}){rollup_note}")

        # 3. Periodic 30-minute cascade rollups for still-active upstreams whose folded count grew
        if not baseline_only:
            for k, inc in self.incidents.items():
                if k not in UPSTREAM_PILLARS or inc.get("state") != "confirmed" or inc.get("baselined"):
                    continue
                folded = inc.get("downstream_folded") or {}
                if len(folded) > inc.get("last_rollup_count", 0) and (now - inc.get("last_rollup_at", inc["opened_at"])) >= CASCADE_ROLLUP_SECONDS:
                    names = [m["label"] for m in folded.values()]
                    confirmed_lines.append(f"**{inc['label']} cascade** — Also affected ({len(names)}): {', '.join(names)}")
                    inc["last_rollup_at"] = now
                    inc["last_rollup_count"] = len(folded)

        if not (confirmed_lines or early_lines or resolved_lines):
            return None

        sections: list[Section] = []
        if confirmed_lines:
            sections.append(Section("❌ Confirmed outages", confirmed_lines))
        if early_lines:
            sections.append(Section("⚠️ Early signals", early_lines))
        if resolved_lines:
            sections.append(Section("✅ Resolved", resolved_lines))

        level = "error" if confirmed_lines else ("warning" if early_lines else "ok")
        title_parts = []
        if confirmed_lines:
            n = len(confirmed_lines)
            title_parts.append(f"❌ {n} confirmed outage{'s' if n != 1 else ''}")
        if early_lines:
            n = len(early_lines)
            title_parts.append(f"⚠️ {n} early signal{'s' if n != 1 else ''}")
        if resolved_lines:
            n = len(resolved_lines)
            title_parts.append(f"✅ {n} resolved")
        title = ", ".join(title_parts)
        return Message(title=title, level=level, sections=sections, author=AUTHOR)
