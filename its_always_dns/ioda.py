"""Georgia Tech IODA v2 collector: keyless macro internet, US regional, and watched-ASN outage alerts."""

from __future__ import annotations

import logging
import time
from datetime import datetime
from typing import Any

import requests

from .config import Config
from .models import Signal, SourceResult, canonical_asn_target
from .status_pages import USER_AGENT

log = logging.getLogger("its_always_dns.ioda")

IODA_ALERTS_URL = "https://api.ioda.inetintel.cc.gatech.edu/v2/outages/alerts"
LOOKBACK_SECONDS = 3600
MAX_DISPLAY_EVENTS = 150

_IODA_TYPES: dict[str, str] = {"country": "Country", "region": "Region", "asn": "ASN"}
_IODA_CAUSES: dict[str, str] = {
    "bgp": "BGP routing drop",
    "ping-slash24": "Active probing drop",
    "merit-nt": "Darknet telescope drop",
    "gtr": "Google transparency drop",
}


def _row_time(raw: Any, fallback: float) -> float:
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        s = raw.strip()
        if s.isdigit():
            return float(int(s))
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return fallback
    return fallback


def _us_region_code(entity: dict[str, Any], code: str) -> str | None:
    """Return canonical US region code (e.g. US-CA or US-3222) if entity is a US region, else None."""
    upper = code.upper()
    if upper.startswith("US-"):
        return upper
    attrs = entity.get("attrs") if isinstance(entity.get("attrs"), dict) else {}
    fqid = str(attrs.get("fqid") or entity.get("fqid") or "")
    country = str(attrs.get("country_code") or entity.get("country") or "").upper()
    if country == "US" or ".US." in fqid.upper():
        return f"US-{upper}"
    return None


def _entity_country(entity: dict[str, Any], etype: str, code: str) -> str:
    upper = code.upper()
    if etype == "country" and len(upper) == 2:
        return upper
    if etype == "region" and "-" in upper and len(upper.split("-", 1)[0]) == 2:
        return upper.split("-", 1)[0]
    attrs = entity.get("attrs") if isinstance(entity.get("attrs"), dict) else {}
    cc = str(attrs.get("country_code") or entity.get("country") or "").strip().upper()
    if len(cc) == 2:
        return cc
    fqid = str(attrs.get("fqid") or entity.get("fqid") or "").upper()
    parts = fqid.split(".")
    for i, part in enumerate(parts):
        if len(part) == 2 and i >= 2 and part.isalpha() and part not in ("NA", "EU", "AS", "AF", "SA", "OC"):
            return part
    return ""


class IodaCollector:
    name = "ioda"

    def __init__(self, cfg: Config, session: requests.Session | None = None):
        self.cfg = cfg
        self.session = session or requests.Session()

    def poll(self, now: float | None = None) -> SourceResult:
        now = time.time() if now is None else now
        params = {
            "from": int(now - LOOKBACK_SECONDS),
            "until": int(now),
            "limit": 500,
        }
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        try:
            resp = self.session.get(IODA_ALERTS_URL, params=params, headers=headers, timeout=20)
            if resp.status_code >= 400:
                raise ValueError(f"HTTP {resp.status_code}")
            payload = resp.json()
            rows = payload.get("data") if isinstance(payload, dict) else payload
            if not isinstance(rows, list):
                return SourceResult(source=self.name, ok=False, error="Invalid IODA v2 response shape")

            latest_by_series: dict[tuple[str, str, str], tuple[float, dict[str, Any]]] = {}
            for row in rows:
                if not isinstance(row, dict):
                    continue
                entity = row.get("entity") if isinstance(row.get("entity"), dict) else {}
                etype = str(entity.get("type") or "").lower()
                code = str(entity.get("code") or "").strip()
                if not etype or not code:
                    continue
                ds = str(row.get("datasource") or "telemetry").strip()
                ts = _row_time(row.get("time"), now)
                key = (etype, code.upper(), ds)
                prev = latest_by_series.get(key)
                if prev is None or ts >= prev[0]:
                    latest_by_series[key] = (ts, row)

            seen_targets: dict[str, Signal] = {}
            display_events: list[dict[str, Any]] = []
            for ts, row in latest_by_series.values():
                sig = self._parse_alert(row, ts, now)
                if sig and sig.target_key not in seen_targets:
                    seen_targets[sig.target_key] = sig
                disp = self._build_display_event(row, ts, in_scope=sig is not None)
                if disp:
                    display_events.append(disp)

            display_events.sort(key=lambda e: (0 if e["level"] == "critical" else 1, -(e["started_at"] or 0.0)))
            return SourceResult(
                source=self.name,
                ok=True,
                signals=list(seen_targets.values()),
                items_checked=len(rows),
                display={"events": display_events[:MAX_DISPLAY_EVENTS]},
            )
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"
            log.warning("IODA v2 poll failed: %s", msg)
            return SourceResult(source=self.name, ok=False, error=msg)

    def _parse_alert(self, row: dict[str, Any], alert_ts: float, now: float) -> Signal | None:
        level = str(row.get("level") or "").lower()
        if level not in ("critical", "warning"):
            return None
        entity = row.get("entity") if isinstance(row.get("entity"), dict) else {}
        etype = str(entity.get("type") or "").lower()
        code = str(entity.get("code") or "").strip()
        name = str(entity.get("name") or code).strip()
        if not etype or not code:
            return None
        datasource = str(row.get("datasource") or "telemetry").strip()
        alert_hour = int(alert_ts) // 3600

        if etype == "country":
            c = code.upper()
            if level != "critical" or c != "US":
                return None
            return Signal(
                source=self.name,
                target_key=f"country:{c}",
                label=name or c,
                external_id=f"ioda:country:{c}:{alert_hour}",
                kind="confirmed",
                severity="error",
                summary=f"IODA critical nationwide drop ({datasource})",
                url=f"https://ioda.inetintel.cc.gatech.edu/country/{c}",
                observed_at=now,
            )

        if etype == "region":
            us_code = _us_region_code(entity, code)
            if level != "critical" or not us_code:
                return None
            return Signal(
                source=self.name,
                target_key=f"region:{us_code}",
                label=f"{name} ({us_code})" if name and name.upper() != us_code else us_code,
                external_id=f"ioda:region:{us_code}:{alert_hour}",
                kind="confirmed",
                severity="error",
                summary=f"IODA critical regional drop ({datasource})",
                url=f"https://ioda.inetintel.cc.gatech.edu/region/{code}",
                observed_at=now,
            )

        if etype == "asn":
            clean = code.upper().removeprefix("AS")
            if not clean.isdigit():
                return None
            asn = int(clean)
            if asn not in self.cfg.watch_asns:
                return None
            if level != "critical":
                val, hist = row.get("value"), row.get("historyValue")
                if isinstance(val, (int, float)) and isinstance(hist, (int, float)) and hist > 0:
                    if val / hist > 0.65:
                        return None
            target_key, label = canonical_asn_target(asn, self.cfg.watch_asns.get(asn) or name)
            return Signal(
                source=self.name,
                target_key=target_key,
                label=label,
                external_id=f"ioda:asn:{asn}:{alert_hour}",
                kind="confirmed",
                severity="error",
                summary=f"IODA {level} ASN drop ({datasource})",
                url=f"https://ioda.inetintel.cc.gatech.edu/asn/{asn}",
                observed_at=now,
            )

        return None

    def _build_display_event(self, row: dict[str, Any], alert_ts: float, in_scope: bool) -> dict[str, Any] | None:
        level = str(row.get("level") or "").lower()
        if level not in ("critical", "warning"):
            return None
        entity = row.get("entity") if isinstance(row.get("entity"), dict) else {}
        etype = str(entity.get("type") or "").lower()
        code = str(entity.get("code") or "").strip()
        name = str(entity.get("name") or code).strip()
        if not etype or not code:
            return None
        datasource = str(row.get("datasource") or "telemetry").strip()
        country = _entity_country(entity, etype, code)
        asn = None
        label = name or code
        if etype == "asn":
            clean = code.upper().removeprefix("AS")
            if clean.isdigit():
                asn = int(clean)
                _, label = canonical_asn_target(asn, self.cfg.watch_asns.get(asn) or name)
        url_path = f"{etype}/{code}" if etype in ("country", "region", "asn") else ""
        return {
            "id": f"ioda:{etype}:{code.upper()}:{datasource}",
            "source": self.name,
            "event_type": etype,
            "outage_type": _IODA_TYPES.get(etype, etype.title()),
            "cause": _IODA_CAUSES.get(datasource.lower(), f"{datasource} drop"),
            "level": level,
            "severity": "error" if level == "critical" else "warning",
            "ongoing": True,
            "in_scope": in_scope,
            "entity_type": etype,
            "code": code,
            "country": country,
            "asn": asn,
            "label": label,
            "summary": f"IODA {level} {etype} drop ({datasource})",
            "datasource": datasource,
            "started_at": alert_ts,
            "ended_at": None,
            "url": f"https://ioda.inetintel.cc.gatech.edu/{url_path}" if url_path else "https://ioda.inetintel.cc.gatech.edu/",
        }
