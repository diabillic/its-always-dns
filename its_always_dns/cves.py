"""Dashboard-only feed of actively exploited CVEs in the wild (CISA KEV + FIRST EPSS + Cloudflare Radar).

Completely decoupled from the 5-minute outage alerting loop: cached 1 hour server-side with a
5-minute cooldown on manual refreshes, single-flight coalescing across concurrent HTTP requests,
and stale-on-error fallback so transient upstream issues never blank the dashboard.
"""

from __future__ import annotations

import logging
import math
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any

import requests

from .config import Config
from .status_pages import USER_AGENT

log = logging.getLogger("its_always_dns.cves")

CVE_ID_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
RADAR_CVES_URL = "https://api.cloudflare.com/client/v4/radar/cves"

CVE_CACHE_TTL = 3600
MIN_FORCE_REFRESH_SECONDS = 300
ERROR_RETRY_SECONDS = 300
DISPLAY_CAP = 200
EPSS_BATCH_SIZE = 100


def _parse_date(raw: Any) -> float | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if len(s) >= 10:
        try:
            return datetime.strptime(s[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            return None
    return None


def _finite_float(raw: Any) -> float | None:
    try:
        v = float(raw)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def _cve_links(cve_id: str) -> dict[str, str]:
    return {
        "crowdsec": f"https://app.crowdsec.net/cti/cve-explorer/{cve_id}",
        "radar": f"https://radar.cloudflare.com/zero-wire/{cve_id}",
        "nvd": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


class CveFeed:
    def __init__(self, cfg: Config, session: requests.Session | None = None):
        self.cfg = cfg
        self._injected_session = session
        self._tls = threading.local()
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._cache: dict[str, Any] | None = None
        self._cached_at: float = 0.0
        self._stale: bool = False
        self._last_error_at: float = 0.0

    def _get_session(self) -> requests.Session:
        if self._injected_session is not None:
            return self._injected_session
        sess = getattr(self._tls, "session", None)
        if sess is None:
            sess = requests.Session()
            self._tls.session = sess
        return sess

    def _cache_valid(self, now: float, force: bool) -> bool:
        if self._cache is None:
            return False
        if self._stale:
            if force:
                return False
            return (now - self._last_error_at) < ERROR_RETRY_SECONDS
        age = now - self._cached_at
        if force:
            return age < MIN_FORCE_REFRESH_SECONDS
        return age < CVE_CACHE_TTL

    def _copy_cache(self, now: float) -> dict[str, Any]:
        assert self._cache is not None
        out = dict(self._cache)
        out["generated_at"] = now
        out["stale"] = self._stale
        out["sources"] = {k: dict(v) for k, v in (out.get("sources") or {}).items()}
        out["kpis"] = dict(out.get("kpis") or {})
        out["cves"] = [dict(c) for c in (out.get("cves") or [])]
        return out

    def get(self, now: float | None = None, force: bool = False) -> dict[str, Any]:
        explicit_now = now
        cur = time.time() if explicit_now is None else explicit_now
        with self._lock:
            if self._cache_valid(cur, force):
                return self._copy_cache(cur)

        with self._refresh_lock:
            cur = time.time() if explicit_now is None else explicit_now
            with self._lock:
                if self._cache_valid(cur, force):
                    return self._copy_cache(cur)
            return self._refresh(explicit_now)

    def _refresh(self, explicit_now: float | None) -> dict[str, Any]:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        sess = self._get_session()

        # 1. CISA KEV (primary authoritative catalog)
        try:
            resp = sess.get(CISA_KEV_URL, headers=headers, timeout=15)
            if resp.status_code >= 400:
                raise ValueError(f"HTTP {resp.status_code}")
            kev_payload = resp.json()
            raw_vulns = kev_payload.get("vulnerabilities") if isinstance(kev_payload, dict) else None
            if not isinstance(raw_vulns, list) or not raw_vulns:
                raise ValueError("Empty or invalid CISA KEV JSON shape")
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            log.warning("CISA KEV fetch failed: %s", err_msg)
            done_at = time.time() if explicit_now is None else explicit_now
            with self._lock:
                self._last_error_at = done_at
                self._stale = True
                if self._cache is not None:
                    self._cache["sources"]["cisa_kev"] = {"status": "error", "error": err_msg}
                    return self._copy_cache(done_at)
                self._cache = {
                    "generated_at": done_at,
                    "cached_at": None,
                    "stale": True,
                    "sources": {
                        "cisa_kev": {"status": "error", "error": err_msg},
                        "first_epss": {"status": "unknown", "error": ""},
                        "cloudflare_radar": {"status": "disabled" if not self.cfg.radar_token else "unknown", "error": ""},
                    },
                    "kpis": {
                        "total_kev": 0,
                        "added_30d": 0,
                        "added_7d": 0,
                        "ransomware_count": 0,
                        "displayed_count": 0,
                        "high_epss_count": 0,
                        "critical_count": 0,
                    },
                    "cves": [],
                }
                return self._copy_cache(done_at)

        now = time.time() if explicit_now is None else explicit_now
        cutoff_30d = now - 30 * 86400
        cutoff_7d = now - 7 * 86400
        parsed_all: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        added_30d = 0
        added_7d = 0
        ransomware_count = 0

        for item in raw_vulns:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cveID") or "").strip().upper()
            if not CVE_ID_RE.fullmatch(cve_id) or cve_id in seen_ids:
                continue
            seen_ids.add(cve_id)

            date_added = str(item.get("dateAdded") or "").strip()
            added_ts = _parse_date(date_added)
            if added_ts is not None:
                if added_ts >= cutoff_30d:
                    added_30d += 1
                if added_ts >= cutoff_7d:
                    added_7d += 1
            ransomware = str(item.get("knownRansomwareCampaignUse") or "").strip().lower() == "known"
            if ransomware:
                ransomware_count += 1

            raw_cwes = item.get("cwes")
            cwes = [str(c).strip() for c in raw_cwes if isinstance(c, str) and c.strip()] if isinstance(raw_cwes, list) else []

            parsed_all.append({
                "id": cve_id,
                "vendor": str(item.get("vendorProject") or "").strip() or "Unknown",
                "product": str(item.get("product") or "").strip() or "Unknown",
                "title": str(item.get("vulnerabilityName") or cve_id).strip(),
                "description": str(item.get("shortDescription") or "").strip(),
                "required_action": str(item.get("requiredAction") or "").strip(),
                "date_added": date_added,
                "due_date": str(item.get("dueDate") or "").strip(),
                "ransomware": ransomware,
                "cwes": cwes,
                "epss": None,
                "epss_percentile": None,
                "cvss_score": None,
                "severity": "",
                "fix_available": None,
                "links": _cve_links(cve_id),
                "_sort_ts": added_ts or 0.0,
            })

        parsed_all.sort(key=lambda c: (c["_sort_ts"], c["id"]), reverse=True)
        displayed = parsed_all[:DISPLAY_CAP]
        for c in displayed:
            c.pop("_sort_ts", None)

        # 2. FIRST EPSS enrichment (batched in chunks of 100, failure-isolated)
        epss_map, epss_status = self._fetch_epss([c["id"] for c in displayed], headers, sess)

        # 3. Cloudflare Radar CVE enrichment (optional, failure-isolated, never touches RadarCollector.auth_failed)
        radar_map, radar_status = self._fetch_radar_cves(headers, sess)

        high_epss_count = 0
        critical_count = 0
        for c in displayed:
            cid = c["id"]
            if cid in epss_map:
                ep, pct = epss_map[cid]
                c["epss"] = ep
                c["epss_percentile"] = pct
                if ep is not None and ep >= 0.50:
                    high_epss_count += 1
            if cid in radar_map:
                rm = radar_map[cid]
                c["cvss_score"] = rm.get("cvss_score")
                c["severity"] = rm.get("severity") or ""
                c["fix_available"] = rm.get("fix_available")
                if c["severity"] == "CRITICAL":
                    critical_count += 1

        done_at = time.time() if explicit_now is None else explicit_now
        snapshot = {
            "generated_at": done_at,
            "cached_at": done_at,
            "stale": False,
            "catalog_version": str(kev_payload.get("catalogVersion") or ""),
            "sources": {
                "cisa_kev": {"status": "ok", "error": ""},
                "first_epss": epss_status,
                "cloudflare_radar": radar_status,
            },
            "kpis": {
                "total_kev": len(parsed_all),
                "added_30d": added_30d,
                "added_7d": added_7d,
                "ransomware_count": ransomware_count,
                "displayed_count": len(displayed),
                "high_epss_count": high_epss_count,
                "critical_count": critical_count,
            },
            "cves": displayed,
        }
        with self._lock:
            self._cache = snapshot
            self._cached_at = done_at
            self._stale = False
            self._last_error_at = 0.0
            return self._copy_cache(done_at)

    def _fetch_epss(
        self, cve_ids: list[str], headers: dict[str, str], sess: requests.Session
    ) -> tuple[dict[str, tuple[float | None, float | None]], dict[str, str]]:
        if not cve_ids:
            return {}, {"status": "ok", "error": ""}
        out: dict[str, tuple[float | None, float | None]] = {}
        ok_batches = 0
        last_err = ""
        for i in range(0, len(cve_ids), EPSS_BATCH_SIZE):
            chunk = cve_ids[i : i + EPSS_BATCH_SIZE]
            try:
                resp = sess.get(FIRST_EPSS_URL, params={"cve": ",".join(chunk)}, headers=headers, timeout=12)
                if resp.status_code >= 400:
                    raise ValueError(f"HTTP {resp.status_code}")
                payload = resp.json()
                rows = payload.get("data") if isinstance(payload, dict) else None
                if not isinstance(rows, list):
                    raise ValueError("Invalid EPSS response shape")
                ok_batches += 1
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    cid = str(row.get("cve") or "").strip().upper()
                    if not CVE_ID_RE.fullmatch(cid):
                        continue
                    ep = _finite_float(row.get("epss"))
                    pct = _finite_float(row.get("percentile"))
                    if ep is not None:
                        ep = round(max(0.0, min(1.0, ep)), 5)
                    if pct is not None:
                        pct = round(max(0.0, min(1.0, pct)), 5)
                    out[cid] = (ep, pct)
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                log.debug("FIRST EPSS batch failed: %s", last_err)
        if ok_batches == 0:
            return out, {"status": "error", "error": last_err or "EPSS unavailable"}
        if last_err:
            return out, {"status": "degraded", "error": last_err}
        return out, {"status": "ok", "error": ""}

    def _fetch_radar_cves(
        self, headers: dict[str, str], sess: requests.Session
    ) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
        if not self.cfg.radar_token:
            return {}, {"status": "disabled", "error": ""}
        cf_headers = dict(headers)
        cf_headers["Authorization"] = f"Bearer {self.cfg.radar_token}"
        out: dict[str, dict[str, Any]] = {}
        ok_calls = 0
        last_err = ""
        queries = (
            {"kev": "true", "limit": 100, "format": "json"},
            {"kev": "true", "severity": "CRITICAL", "limit": 100, "format": "json"},
        )
        for params in queries:
            try:
                resp = sess.get(RADAR_CVES_URL, params=params, headers=cf_headers, timeout=12)
                if resp.status_code >= 400:
                    raise ValueError(f"HTTP {resp.status_code}")
                payload = resp.json()
                result = payload.get("result") if isinstance(payload, dict) else None
                rows = result.get("cves") if isinstance(result, dict) else None
                if not isinstance(rows, list):
                    raise ValueError("Invalid Radar CVE response shape")
                ok_calls += 1
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    cid = str(row.get("id") or "").strip().upper()
                    if not CVE_ID_RE.fullmatch(cid):
                        continue
                    score = _finite_float(row.get("score"))
                    if score is not None:
                        score = round(max(0.0, min(10.0, score)), 1)
                    sev = str(row.get("severity") or "").strip().upper()
                    fix = row.get("fixAvailable")
                    out[cid] = {
                        "cvss_score": score,
                        "severity": sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE") else "",
                        "fix_available": fix if isinstance(fix, bool) else None,
                    }
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                log.debug("Cloudflare Radar CVE query skipped: %s", last_err)
        if ok_calls == 0:
            return out, {"status": "error", "error": last_err or "Radar CVE unavailable"}
        if last_err:
            return out, {"status": "degraded", "error": last_err}
        return out, {"status": "ok", "error": ""}
