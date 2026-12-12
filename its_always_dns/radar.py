"""Cloudflare Radar outage collector: traffic anomalies (early/confirmed), outage annotations, and HTTP traffic."""

from __future__ import annotations

import logging
import math
import threading
import time
from collections import OrderedDict
from datetime import datetime
from typing import Any

import requests

from .config import Config
from .models import ISO2_RE, Signal, SourceResult, canonical_asn_target
from .status_pages import USER_AGENT

log = logging.getLogger("its_always_dns.radar")

RADAR_BASE = "https://api.cloudflare.com/client/v4/radar"
TRAFFIC_REFRESH_SECONDS = 900
COUNTRY_TRAFFIC_TTL = 600
COUNTRY_TRAFFIC_MAX_CACHE = 64
MAX_DISPLAY_EVENTS = 100


def _humanize_enum(raw: Any) -> str:
    txt = str(raw or "").replace("_", " ").strip()
    if not txt:
        return ""
    return txt[0].upper() + txt[1:].lower()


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


def _parse_timeseries(data: Any) -> list[dict[str, float]]:
    if not isinstance(data, dict):
        return []
    result = data.get("result")
    if not isinstance(result, dict):
        return []
    series = result.get("serie_0") or result.get("main") or next(
        (v for v in result.values() if isinstance(v, dict) and "timestamps" in v and "values" in v),
        None,
    )
    if not isinstance(series, dict):
        return []
    ts_list = series.get("timestamps")
    val_list = series.get("values")
    if not isinstance(ts_list, list) or not isinstance(val_list, list):
        return []
    out: list[dict[str, float]] = []
    for raw_t, raw_v in zip(ts_list, val_list):
        t = _parse_iso(raw_t)
        try:
            v = float(raw_v)
        except (TypeError, ValueError):
            continue
        if t is not None and math.isfinite(v):
            out.append({"t": t, "v": round(v, 4)})
    return out


def _parse_top_locations(data: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(data, dict):
        return {}
    result = data.get("result")
    if not isinstance(result, dict):
        return {}
    items = result.get("top_0")
    if not isinstance(items, list):
        return {}
    out: dict[str, dict[str, Any]] = {}
    rank = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        cc = str(item.get("clientCountryAlpha2") or "").strip().upper()
        if not ISO2_RE.fullmatch(cc):
            continue
        try:
            share = float(item.get("value"))
        except (TypeError, ValueError):
            continue
        if not math.isfinite(share) or share < 0:
            continue
        rank += 1
        name = str(item.get("clientCountryName") or cc).strip() or cc
        out[cc] = {"name": name, "share": round(share, 3), "rank": rank}
    return out


class RadarCollector:
    name = "radar"

    def __init__(self, cfg: Config, session: requests.Session | None = None):
        self.cfg = cfg
        self._injected_session = session
        self._tls = threading.local()
        self.auth_failed = False
        self._traffic_cache: dict[str, list[dict[str, float]]] = {"24h": [], "7d": []}
        self._top_locations: dict[str, dict[str, Any]] = {}
        self._traffic_at: float = 0.0
        self._country_cache: OrderedDict[tuple[str, str], tuple[float, dict[str, Any]]] = OrderedDict()
        self._country_lock = threading.Lock()

    def _get_session(self) -> requests.Session:
        if self._injected_session is not None:
            return self._injected_session
        sess = getattr(self._tls, "session", None)
        if sess is None:
            sess = requests.Session()
            self._tls.session = sess
        return sess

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
            annotations = self._get(f"{RADAR_BASE}/annotations/outages", {"dateRange": "7d", "limit": 50}, headers)
            signals: list[Signal] = []
            display_events: list[dict[str, Any]] = []

            anom_result = anomalies.get("result") if isinstance(anomalies, dict) else None
            anom_list = anom_result.get("trafficAnomalies") if isinstance(anom_result, dict) else []
            if isinstance(anom_list, list):
                for item in anom_list:
                    sig, disp = self._parse_anomaly(item, now)
                    if sig:
                        signals.append(sig)
                    if disp:
                        display_events.append(disp)

            ann_result = annotations.get("result") if isinstance(annotations, dict) else None
            ann_list = ann_result.get("annotations") if isinstance(ann_result, dict) else []
            if isinstance(ann_list, list):
                for item in ann_list:
                    sigs, disps = self._parse_annotation(item, now)
                    signals.extend(sigs)
                    display_events.extend(disps)

            display_events.sort(key=lambda e: e.get("started_at") or 0.0, reverse=True)
            checked = (len(anom_list) if isinstance(anom_list, list) else 0) + (len(ann_list) if isinstance(ann_list, list) else 0)
        except _AuthError as exc:
            self.auth_failed = True
            return SourceResult(source=self.name, ok=False, error=str(exc))
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"
            log.warning("Cloudflare Radar poll failed: %s", msg)
            return SourceResult(source=self.name, ok=False, error=msg)

        # Optional HTTP global traffic curve & top locations for dashboard (cached 15 min, isolated from poll ok)
        if now - self._traffic_at >= TRAFFIC_REFRESH_SECONDS or not self._traffic_cache["24h"]:
            self._refresh_traffic(headers, now)

        return SourceResult(
            source=self.name,
            ok=True,
            signals=signals,
            items_checked=checked,
            display={
                "events": display_events[:MAX_DISPLAY_EVENTS],
                "traffic": {"24h": list(self._traffic_cache["24h"]), "7d": list(self._traffic_cache["7d"])},
                "top_locations": {k: dict(v) for k, v in self._top_locations.items()},
            },
        )

    def _refresh_traffic(self, headers: dict[str, str], now: float) -> None:
        updated = False
        for key, date_range, interval in (("24h", "1d", "15m"), ("7d", "7d", "1h")):
            try:
                data = self._get(
                    f"{RADAR_BASE}/http/timeseries",
                    {"dateRange": date_range, "aggInterval": interval, "format": "json"},
                    headers,
                )
                pts = _parse_timeseries(data)
                if pts:
                    self._traffic_cache[key] = pts
                    updated = True
            except Exception as exc:
                log.debug("Cloudflare Radar HTTP timeseries (%s) skipped: %s", key, exc)
        try:
            top_data = self._get(
                f"{RADAR_BASE}/http/top/locations",
                {"dateRange": "1d", "limit": 100, "format": "json"},
                headers,
            )
            parsed_top = _parse_top_locations(top_data)
            if parsed_top:
                self._top_locations = parsed_top
                updated = True
        except Exception as exc:
            log.debug("Cloudflare Radar top locations skipped: %s", exc)
        if updated:
            self._traffic_at = now

    def fetch_country_traffic(self, code: str, hours: int = 24, now: float | None = None) -> dict[str, Any]:
        """On-demand Cloudflare Radar HTTP timeseries for one ISO-2 country (10-min TTL, 64-entry LRU)."""
        now = time.time() if now is None else now
        rng, date_range, interval = ("24h", "1d", "15m") if hours <= 24 else ("7d", "7d", "1h")
        if not isinstance(code, str) or not ISO2_RE.fullmatch(code):
            return {"ok": False, "reason": "invalid_code", "range": rng, "traffic": []}
        if not self.cfg.radar_token:
            return {"ok": False, "reason": "disabled", "range": rng, "traffic": []}
        if self.auth_failed:
            return {"ok": False, "reason": "auth_failed", "range": rng, "traffic": []}

        key = (code, rng)
        with self._country_lock:
            cached = self._country_cache.get(key)
            if cached is not None and (now - cached[0]) < COUNTRY_TRAFFIC_TTL:
                self._country_cache.move_to_end(key)
                res = cached[1]
                return {"ok": res["ok"], "reason": res["reason"], "range": res["range"], "traffic": list(res["traffic"])}

        headers = {
            "Authorization": f"Bearer {self.cfg.radar_token}",
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        }
        try:
            data = self._get(
                f"{RADAR_BASE}/http/timeseries",
                {"location": code, "dateRange": date_range, "aggInterval": interval, "format": "json"},
                headers,
            )
            pts = _parse_timeseries(data)
        except _AuthError:
            return {"ok": False, "reason": "auth_failed", "range": rng, "traffic": []}
        except Exception as exc:
            log.debug("Cloudflare Radar country timeseries (%s/%s) failed: %s", code, rng, exc)
            return {"ok": False, "reason": "error", "range": rng, "traffic": []}

        result = {"ok": True, "reason": "", "range": rng, "traffic": pts}
        with self._country_lock:
            self._country_cache[key] = (now, result)
            self._country_cache.move_to_end(key)
            while len(self._country_cache) > COUNTRY_TRAFFIC_MAX_CACHE:
                self._country_cache.popitem(last=False)
        return {"ok": True, "reason": "", "range": rng, "traffic": list(pts)}

    def _get(self, url: str, params: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        resp = self._get_session().get(url, params=params, headers=headers, timeout=15)
        if resp.status_code in (401, 403):
            raise _AuthError(f"Cloudflare Radar token rejected (HTTP {resp.status_code})")
        if resp.status_code >= 400:
            raise ValueError(f"HTTP {resp.status_code}")
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("Invalid Radar JSON response")
        return data

    def _parse_anomaly(self, item: Any, now: float) -> tuple[Signal | None, dict[str, Any] | None]:
        if not isinstance(item, dict):
            return None, None
        uid = str(item.get("uuid") or "").strip()
        if not uid:
            return None, None
        ongoing = _is_ongoing(item.get("endDate"), now)
        started_at = _parse_iso(item.get("startDate")) or now
        ended_at = _parse_iso(item.get("endDate"))
        status = str(item.get("status") or "UNVERIFIED").upper()
        kind = "confirmed" if status == "VERIFIED" else "early"
        severity = "error" if kind == "confirmed" else "warning"

        asn_details = item.get("asnDetails") if isinstance(item.get("asnDetails"), dict) else None
        asn_raw = asn_details.get("asn") if asn_details else None
        loc_details = item.get("locationDetails") if isinstance(item.get("locationDetails"), dict) else None
        loc_code = str((loc_details or {}).get("code") or "").strip().upper()
        country = loc_code.split("-", 1)[0] if len(loc_code.split("-", 1)[0]) == 2 else ""

        # Mutually exclusive entity scope: ASN events filter strictly against WATCH_ASNS.
        if asn_raw is not None:
            try:
                asn = int(asn_raw)
            except (TypeError, ValueError):
                return None, None
            name = str(asn_details.get("name") or self.cfg.watch_asns.get(asn) or "")
            target_key, label = canonical_asn_target(asn, name)
            in_scope = asn in self.cfg.watch_asns
            summary = f"Cloudflare Radar traffic anomaly ({status.lower()})"
            url = f"https://radar.cloudflare.com/as{asn}"
            disp = {
                "id": f"radar-anom:{uid}",
                "source": self.name,
                "event_type": "anomaly",
                "outage_type": "Traffic anomaly",
                "cause": f"Traffic drop ({status.lower()})",
                "status": status.lower(),
                "severity": severity,
                "ongoing": ongoing,
                "in_scope": in_scope and ongoing,
                "label": label,
                "summary": summary,
                "country": country,
                "asn": asn,
                "started_at": started_at,
                "ended_at": ended_at,
                "url": url,
            }
            sig = Signal(self.name, target_key, label, f"radar-anom:{uid}", kind, severity, summary, url, now) if (in_scope and ongoing) else None
            return sig, disp

        if not loc_code:
            return None, None
        loc_name = str((loc_details or {}).get("name") or loc_code).strip()
        in_scope = loc_code == "US" or loc_code.startswith("US-") or len(loc_code) == 2
        target_key = f"region:{loc_code}" if "-" in loc_code else f"country:{loc_code}"
        summary = f"Cloudflare Radar traffic anomaly in {loc_name} ({status.lower()})"
        url = f"https://radar.cloudflare.com/{loc_code.lower()}"
        disp = {
            "id": f"radar-anom:{uid}",
            "source": self.name,
            "event_type": "anomaly",
            "outage_type": "Traffic anomaly",
            "cause": f"Traffic drop ({status.lower()})",
            "status": status.lower(),
            "severity": severity,
            "ongoing": ongoing,
            "in_scope": in_scope and ongoing,
            "label": loc_name,
            "summary": summary,
            "country": country,
            "asn": None,
            "started_at": started_at,
            "ended_at": ended_at,
            "url": url,
        }
        sig = Signal(self.name, target_key, loc_name, f"radar-anom:{uid}", kind, severity, summary, url, now) if (in_scope and ongoing) else None
        return sig, disp

    def _parse_annotation(self, item: Any, now: float) -> tuple[list[Signal], list[dict[str, Any]]]:
        if not isinstance(item, dict):
            return [], []
        aid = str(item.get("id") or "").strip()
        if not aid:
            return [], []
        ongoing = _is_ongoing(item.get("endDate"), now)
        started_at = _parse_iso(item.get("startDate")) or now
        ended_at = _parse_iso(item.get("endDate"))
        desc = str(item.get("description") or "Cloudflare Radar outage").strip()
        outage = item.get("outage") if isinstance(item.get("outage"), dict) else {}
        outage_type = str(outage.get("outageType") or "").upper()
        cause = str(outage.get("outageCause") or "").replace("_", " ").strip().lower()
        cause_label = _humanize_enum(outage.get("outageCause"))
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

        raw_locs = item.get("locations")
        locations = [str(c).strip().upper() for c in raw_locs if c] if isinstance(raw_locs, list) else []
        first_country = next((c.split("-", 1)[0] for c in locations if len(c.split("-", 1)[0]) == 2), "")
        type_label = _humanize_enum(outage_type) or ("Network" if asns else "Location")

        sigs: list[Signal] = []
        disps: list[dict[str, Any]] = []

        if asns:
            for asn in asns:
                in_scope = asn in self.cfg.watch_asns
                target_key, label = canonical_asn_target(asn, self.cfg.watch_asns.get(asn, ""))
                disps.append({
                    "id": f"radar-out:{aid}:as{asn}",
                    "source": self.name,
                    "event_type": "outage",
                    "outage_type": type_label,
                    "cause": cause_label,
                    "status": "ongoing" if ongoing else "ended",
                    "severity": "error",
                    "ongoing": ongoing,
                    "in_scope": in_scope and ongoing,
                    "label": label,
                    "summary": summary,
                    "country": first_country,
                    "asn": asn,
                    "started_at": started_at,
                    "ended_at": ended_at,
                    "url": "https://radar.cloudflare.com/outage-center",
                })
                if in_scope and ongoing:
                    sigs.append(Signal(
                        self.name, target_key, label, f"radar-out:{aid}", "confirmed", "error",
                        summary, "https://radar.cloudflare.com/outage-center", now,
                    ))
            return sigs, disps

        for code in locations:
            in_scope = code == "US" or code.startswith("US-") or outage_type == "NATIONWIDE"
            country = code.split("-", 1)[0] if len(code.split("-", 1)[0]) == 2 else ""
            target_key = f"region:{code}" if "-" in code else f"country:{code}"
            disps.append({
                "id": f"radar-out:{aid}" if len(locations) == 1 else f"radar-out:{aid}:{code}",
                "source": self.name,
                "event_type": "outage",
                "outage_type": type_label,
                "cause": cause_label,
                "status": "ongoing" if ongoing else "ended",
                "severity": "error",
                "ongoing": ongoing,
                "in_scope": in_scope and ongoing,
                "label": code,
                "summary": summary,
                "country": country,
                "asn": None,
                "started_at": started_at,
                "ended_at": ended_at,
                "url": "https://radar.cloudflare.com/outage-center",
            })
            if in_scope and ongoing:
                sigs.append(Signal(
                    self.name, target_key, code, f"radar-out:{aid}", "confirmed", "error",
                    summary, "https://radar.cloudflare.com/outage-center", now,
                ))
        return sigs, disps


class _AuthError(Exception):
    pass
