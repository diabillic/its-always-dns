"""Cloudflare Radar outage collector: traffic anomalies (early/confirmed) and ongoing outage annotations."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any

import requests

from .config import Config
from .models import Signal, SourceResult, canonical_asn_target
from .status_pages import USER_AGENT

log = logging.getLogger("its_always_dns.radar")

RADAR_BASE = "https://api.cloudflare.com/client/v4/radar"


def _parse_iso(value: Any) -> float | None:
    if not value or not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _is_ongoing(end_date: Any, now: float) -> bool:
    if not end_date:
        return True
    end_ts = _parse_iso(end_date)
    return end_ts is not None and end_ts > now


class RadarCollector:
    name = "radar"

    def __init__(self, cfg: Config, session: requests.Session | None = None):
        self.cfg = cfg
        self.session = session or requests.Session()
        self.auth_failed = False

    def poll(self, now: float | None = None) -> SourceResult:
        now = time.time() if now is None else now
        if not self.cfg.radar_token:
            return SourceResult(source=self.name, ok=True, signals=[], disabled=True)
        if self.auth_failed:
            return SourceResult(source=self.name, ok=False, error="Cloudflare Radar token rejected (paused until restart)")

        headers = {
            "Authorization": f"Bearer {self.cfg.radar_token}",
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        }
        try:
            anomalies = self._get(f"{RADAR_BASE}/traffic_anomalies", {"dateRange": "1d", "limit": 50}, headers)
            annotations = self._get(f"{RADAR_BASE}/annotations/outages", {"dateRange": "1d", "limit": 50}, headers)
            signals: list[Signal] = []
            anom_result = anomalies.get("result") if isinstance(anomalies, dict) else None
            anom_list = anom_result.get("trafficAnomalies") if isinstance(anom_result, dict) else []
            if isinstance(anom_list, list):
                for item in anom_list:
                    sig = self._parse_anomaly(item, now)
                    if sig:
                        signals.append(sig)

            ann_result = annotations.get("result") if isinstance(annotations, dict) else None
            ann_list = ann_result.get("annotations") if isinstance(ann_result, dict) else []
            if isinstance(ann_list, list):
                for item in ann_list:
                    signals.extend(self._parse_annotation(item, now))

            checked = (len(anom_list) if isinstance(anom_list, list) else 0) + (len(ann_list) if isinstance(ann_list, list) else 0)
            return SourceResult(source=self.name, ok=True, signals=signals, items_checked=checked)
        except _AuthError as exc:
            self.auth_failed = True
            return SourceResult(source=self.name, ok=False, error=str(exc))
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"
            log.warning("Cloudflare Radar poll failed: %s", msg)
            return SourceResult(source=self.name, ok=False, error=msg)

    def _get(self, url: str, params: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        resp = self.session.get(url, params=params, headers=headers, timeout=15)
        if resp.status_code in (401, 403):
            raise _AuthError(f"Cloudflare Radar token rejected (HTTP {resp.status_code})")
        if resp.status_code >= 400:
            raise ValueError(f"HTTP {resp.status_code}")
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("Invalid Radar JSON response")
        return data

    def _parse_anomaly(self, item: Any, now: float) -> Signal | None:
        if not isinstance(item, dict):
            return None
        if not _is_ongoing(item.get("endDate"), now):
            return None
        uid = str(item.get("uuid") or "").strip()
        if not uid:
            return None
        status = str(item.get("status") or "UNVERIFIED").upper()
        kind = "confirmed" if status == "VERIFIED" else "early"
        severity = "error" if kind == "confirmed" else "warning"

        asn_details = item.get("asnDetails") if isinstance(item.get("asnDetails"), dict) else None
        asn_raw = asn_details.get("asn") if asn_details else None
        # Mutually exclusive entity scope: ASN events filter strictly against WATCH_ASNS.
        if asn_raw is not None:
            try:
                asn = int(asn_raw)
            except (TypeError, ValueError):
                return None
            if asn not in self.cfg.watch_asns:
                return None
            name = str(asn_details.get("name") or self.cfg.watch_asns.get(asn) or "")
            target_key, label = canonical_asn_target(asn, name)
            summary = f"Cloudflare Radar traffic anomaly ({status.lower()})"
            url = f"https://radar.cloudflare.com/as{asn}"
            return Signal(self.name, target_key, label, f"radar-anom:{uid}", kind, severity, summary, url, now)

        loc_details = item.get("locationDetails") if isinstance(item.get("locationDetails"), dict) else None
        code = str((loc_details or {}).get("code") or "").strip().upper()
        if not code:
            return None
        loc_name = str((loc_details or {}).get("name") or code).strip()
        # Location-scoped anomaly: US or country-level (2-letter ISO code = nationwide).
        if code == "US" or code.startswith("US-") or len(code) == 2:
            target_key = f"region:{code}" if "-" in code else f"country:{code}"
            summary = f"Cloudflare Radar traffic anomaly in {loc_name} ({status.lower()})"
            url = f"https://radar.cloudflare.com/{code.lower()}"
            return Signal(self.name, target_key, loc_name, f"radar-anom:{uid}", kind, severity, summary, url, now)
        return None

    def _parse_annotation(self, item: Any, now: float) -> list[Signal]:
        if not isinstance(item, dict):
            return []
        if not _is_ongoing(item.get("endDate"), now):
            return []
        aid = str(item.get("id") or "").strip()
        if not aid:
            return []
        desc = str(item.get("description") or "Cloudflare Radar outage").strip()
        outage = item.get("outage") if isinstance(item.get("outage"), dict) else {}
        outage_type = str(outage.get("outageType") or "").upper()
        cause = str(outage.get("outageCause") or "").replace("_", " ").strip().lower()
        summary = f"{desc} ({cause})" if cause and cause not in desc.lower() else desc

        raw_asns = item.get("asns")
        asns: list[int] = []
        if isinstance(raw_asns, list):
            for a in raw_asns:
                if isinstance(a, int) and not isinstance(a, bool):
                    asns.append(a)
                elif isinstance(a, str):
                    clean = a.strip().upper().removeprefix("AS")
                    if clean.isdigit():
                        asns.append(int(clean))
        # Mutually exclusive: ASN-scoped outage annotations filter strictly against WATCH_ASNS.
        if asns:
            out: list[Signal] = []
            for asn in asns:
                if asn not in self.cfg.watch_asns:
                    continue
                target_key, label = canonical_asn_target(asn, self.cfg.watch_asns.get(asn, ""))
                out.append(Signal(
                    self.name, target_key, label, f"radar-out:{aid}", "confirmed", "error",
                    summary, "https://radar.cloudflare.com/outage-center", now,
                ))
            return out

        raw_locs = item.get("locations")
        locations = [str(c).strip().upper() for c in raw_locs if c] if isinstance(raw_locs, list) else []
        out = []
        for code in locations:
            if code == "US" or code.startswith("US-") or outage_type == "NATIONWIDE":
                target_key = f"region:{code}" if "-" in code else f"country:{code}"
                out.append(Signal(
                    self.name, target_key, code, f"radar-out:{aid}", "confirmed", "error",
                    summary, "https://radar.cloudflare.com/outage-center", now,
                ))
        return out


class _AuthError(Exception):
    pass
