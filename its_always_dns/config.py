"""Configuration loaded from environment variables."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from zoneinfo import ZoneInfo

from .models import DEFAULT_WATCH_ASNS


def _split(value: str) -> list[str]:
    return [part.strip() for part in value.replace("\n", ",").split(",") if part.strip()]


def _int(env: Mapping[str, str], key: str, default: int, minimum: int = 1) -> int:
    raw = (env.get(key) or "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _float(env: Mapping[str, str], key: str, default: float, minimum: float = 0.1) -> float:
    raw = (env.get(key) or "").strip()
    if not raw:
        return default
    try:
        return max(minimum, float(raw))
    except ValueError:
        return default


def _parse_watch_asns(raw: str) -> dict[int, str]:
    merged = dict(DEFAULT_WATCH_ASNS)
    for item in _split(raw):
        if ":" in item:
            asn_part, label = item.split(":", 1)
        else:
            asn_part, label = item, ""
        asn_part = asn_part.strip().upper().removeprefix("AS")
        if asn_part.isdigit():
            asn = int(asn_part)
            merged[asn] = label.strip() or merged.get(asn, f"AS{asn}")
    return merged


def _parse_extra_urls(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in _split(raw):
        if "=" in item:
            slug, url = item.split("=", 1)
            slug, url = slug.strip().lower(), url.strip()
            if slug and url.startswith(("http://", "https://")):
                out[slug] = url
    return out


@dataclass(frozen=True)
class Config:
    notify_urls: list[str]
    bus_token: str
    bus_port: int
    dashboard_port: int
    dashboard_password: str
    state_path: str
    poll_seconds: int
    clear_minutes: int
    cooldown_minutes: int
    source_stale_minutes: int
    feed_stale_hours: int
    status_min_impact: str
    status_extra_urls: dict[str, str]
    status_disable: frozenset[str]
    radar_token: str
    watch_asns: dict[int, str]
    bluesky_window_minutes: int
    bluesky_min_authors: int
    bluesky_spike_ratio: float
    bluesky_warmup_polls: int
    timezone: str

    @property
    def tz(self) -> ZoneInfo:
        try:
            return ZoneInfo(self.timezone)
        except Exception:
            return ZoneInfo("UTC")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Config:
        e = os.environ if env is None else env
        impact = (e.get("STATUS_MIN_IMPACT") or "major").strip().lower()
        if impact not in ("minor", "major", "critical"):
            impact = "major"
        return cls(
            notify_urls=_split(e.get("NOTIFY_URLS") or ""),
            bus_token=(e.get("AGENT_BUS_TOKEN") or "").strip(),
            bus_port=_int(e, "AGENT_BUS_PORT", 8765, minimum=0),
            dashboard_port=_int(e, "DASHBOARD_PORT", 8080, minimum=0),
            dashboard_password=(e.get("DASHBOARD_PASSWORD") or "").strip(),
            state_path=(e.get("STATE_PATH") or "/var/lib/its-always-dns/state.json").strip(),
            poll_seconds=_int(e, "POLL_SECONDS", 300, minimum=10),
            clear_minutes=_int(e, "CLEAR_MINUTES", 15, minimum=1),
            cooldown_minutes=_int(e, "COOLDOWN_MINUTES", 30, minimum=0),
            source_stale_minutes=_int(e, "SOURCE_STALE_MINUTES", 120, minimum=5),
            feed_stale_hours=_int(e, "FEED_STALE_HOURS", 24, minimum=1),
            status_min_impact=impact,
            status_extra_urls=_parse_extra_urls(e.get("STATUS_EXTRA_URLS") or ""),
            status_disable=frozenset(s.lower() for s in _split(e.get("STATUS_DISABLE") or "")),
            radar_token=(e.get("CLOUDFLARE_RADAR_TOKEN") or "").strip(),
            watch_asns=_parse_watch_asns(e.get("WATCH_ASNS") or ""),
            bluesky_window_minutes=_int(e, "BLUESKY_WINDOW_MINUTES", 15, minimum=1),
            bluesky_min_authors=_int(e, "BLUESKY_MIN_AUTHORS", 15, minimum=1),
            bluesky_spike_ratio=_float(e, "BLUESKY_SPIKE_RATIO", 4.0, minimum=1.0),
            bluesky_warmup_polls=_int(e, "BLUESKY_WARMUP_POLLS", 6, minimum=0),
            timezone=(e.get("TIMEZONE") or e.get("TZ") or "America/New_York").strip(),
        )
