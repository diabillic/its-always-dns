from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from its_always_dns.config import Config
from its_always_dns.cves import CveFeed


def _resp(status: int = 200, payload: dict | list | None = None):
    r = MagicMock()
    r.status_code = status
    body = json.dumps(payload if payload is not None else {})
    r.text = body
    r.content = body.encode("utf-8")
    r.json.return_value = payload if payload is not None else {}
    return r


def _sample_kev(count: int = 3, base_date: str = "2026-12-11"):
    base = datetime.strptime(base_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    vulns = []
    for i in range(count):
        added = (base - timedelta(days=i)).strftime("%Y-%m-%d")
        due = (base - timedelta(days=i) + timedelta(days=21)).strftime("%Y-%m-%d")
        vulns.append({
            "cveID": f"CVE-2026-{10000 + i}",
            "vendorProject": f"Vendor{i}",
            "product": f"Product{i}",
            "vulnerabilityName": f"Remote Code Execution {i}",
            "dateAdded": added,
            "shortDescription": f"Critical flaw #{i}",
            "requiredAction": "Apply mitigations per vendor instructions.",
            "dueDate": due,
            "knownRansomwareCampaignUse": "Known" if i % 2 == 0 else "Unknown",
            "cwes": ["CWE-78"],
        })
    return {"catalogVersion": base_date, "count": len(vulns), "vulnerabilities": vulns}


def test_cve_feed_merges_kev_epss_and_radar_with_strict_id_validation():
    now = datetime(2026, 12, 11, 18, 0, tzinfo=timezone.utc).timestamp()
    kev = _sample_kev(3, "2026-12-11")
    # Inject a malformed CVE ID that must be skipped cleanly
    kev["vulnerabilities"].append({
        "cveID": "CVE-2026-10000/../../evil",
        "vendorProject": "Bad",
        "product": "Bad",
        "vulnerabilityName": "Injected",
        "dateAdded": "2026-12-11",
    })

    session = MagicMock()
    def fake_get(url, params=None, headers=None, timeout=15):
        if "cisa.gov" in url:
            return _resp(200, kev)
        if "api.first.org" in url:
            return _resp(200, {"data": [
                {"cve": "CVE-2026-10000", "epss": "0.8421", "percentile": "0.9912"},
                {"cve": "CVE-2026-10001", "epss": "NaN", "percentile": "Infinity"},
                {"cve": "CVE-2026-10002", "epss": "0.125", "percentile": "0.75"},
            ]})
        if "radar/cves" in url:
            if (params or {}).get("severity") == "CRITICAL":
                return _resp(200, {"success": True, "result": {"cves": [
                    {"id": "CVE-2026-10000", "score": 9.8, "severity": "CRITICAL", "fixAvailable": True},
                ]}})
            return _resp(200, {"success": True, "result": {"cves": [
                {"id": "CVE-2026-10001", "score": 7.5, "severity": "HIGH", "fixAvailable": False},
            ]}})
        return _resp(404, {})

    session.get.side_effect = fake_get
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    feed = CveFeed(cfg, session=session)
    data = feed.get(now=now)

    assert data["stale"] is False
    assert data["sources"]["cisa_kev"]["status"] == "ok"
    assert data["sources"]["first_epss"]["status"] == "ok"
    assert data["sources"]["cloudflare_radar"]["status"] == "ok"
    assert data["kpis"]["total_kev"] == 3
    assert data["kpis"]["added_30d"] == 3
    assert data["kpis"]["ransomware_count"] == 2
    assert data["kpis"]["high_epss_count"] == 1
    assert data["kpis"]["critical_count"] == 1
    assert len(data["cves"]) == 3

    top = data["cves"][0]
    assert top["id"] == "CVE-2026-10000"
    assert top["ransomware"] is True
    assert top["epss"] == 0.8421 and top["epss_percentile"] == 0.9912
    assert top["cvss_score"] == 9.8 and top["severity"] == "CRITICAL" and top["fix_available"] is True
    assert top["links"]["crowdsec"] == "https://app.crowdsec.net/cti/cve-explorer/CVE-2026-10000"
    assert top["links"]["radar"] == "https://radar.cloudflare.com/zero-wire/CVE-2026-10000"
    assert top["links"]["nvd"] == "https://nvd.nist.gov/vuln/detail/CVE-2026-10000"
    # Non-finite EPSS skipped cleanly
    second = data["cves"][1]
    assert second["id"] == "CVE-2026-10001" and second["epss"] is None and second["severity"] == "HIGH"


def test_cve_feed_chunks_epss_at_100_caps_display_at_200_and_isolates_enrichment_failures():
    now = datetime(2026, 12, 11, 18, 0, tzinfo=timezone.utc).timestamp()
    kev = _sample_kev(215, "2026-12-11")
    epss_batches: list[int] = []

    session = MagicMock()
    def fake_get(url, params=None, headers=None, timeout=15):
        if "cisa.gov" in url:
            return _resp(200, kev)
        if "api.first.org" in url:
            ids = (params or {}).get("cve", "").split(",")
            epss_batches.append(len(ids))
            return _resp(500, {"error": "upstream"})
        if "radar/cves" in url:
            return _resp(403, {"success": False})
        return _resp(404, {})

    session.get.side_effect = fake_get
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-no-cve-scope"})
    data = CveFeed(cfg, session=session).get(now=now)

    assert data["kpis"]["total_kev"] == 215
    assert data["kpis"]["displayed_count"] == 200
    assert len(data["cves"]) == 200
    assert epss_batches == [100, 100]
    assert data["sources"]["cisa_kev"]["status"] == "ok"
    assert data["sources"]["first_epss"]["status"] == "error"
    assert data["sources"]["cloudflare_radar"]["status"] == "error"


def test_cve_feed_caches_1h_enforces_5m_force_cooldown_and_serves_stale_on_error():
    now = datetime(2026, 12, 11, 18, 0, tzinfo=timezone.utc).timestamp()
    kev = _sample_kev(2, "2026-12-11")
    cisa_calls = [0]
    fail_cisa = [False]

    session = MagicMock()
    def fake_get(url, params=None, headers=None, timeout=15):
        if "cisa.gov" in url:
            cisa_calls[0] += 1
            if fail_cisa[0]:
                return _resp(503, {})
            return _resp(200, kev)
        if "api.first.org" in url:
            return _resp(200, {"data": []})
        return _resp(200, {})

    session.get.side_effect = fake_get
    feed = CveFeed(Config.from_env({}), session=session)

    d1 = feed.get(now=now)
    assert cisa_calls[0] == 1 and d1["stale"] is False
    assert d1["sources"]["cloudflare_radar"]["status"] == "disabled"

    # Within 1h normal TTL -> cached
    feed.get(now=now + 1800)
    assert cisa_calls[0] == 1

    # force=True within 5-min cooldown -> still cached
    feed.get(now=now + 120, force=True)
    assert cisa_calls[0] == 1

    # force=True after 5-min cooldown -> refreshes
    feed.get(now=now + 305, force=True)
    assert cisa_calls[0] == 2

    # After 1h TTL with CISA failing -> serves stale cached data, backs off retries for 5 min
    fail_cisa[0] = True
    d_stale = feed.get(now=now + 4000)
    assert cisa_calls[0] == 3
    assert d_stale["stale"] is True and len(d_stale["cves"]) == 2
    assert d_stale["sources"]["cisa_kev"]["status"] == "error"

    feed.get(now=now + 4060)  # within 300s error retry backoff
    assert cisa_calls[0] == 3


def test_cve_feed_single_flight_and_thread_local_sessions():
    now = datetime(2026, 12, 11, 18, 0, tzinfo=timezone.utc).timestamp()
    kev = _sample_kev(1, "2026-12-11")
    cisa_calls = [0]
    gate = threading.Event()

    session = MagicMock()
    def slow_get(url, params=None, headers=None, timeout=15):
        if "cisa.gov" in url:
            cisa_calls[0] += 1
            gate.wait(timeout=0.15)
            return _resp(200, kev)
        return _resp(200, {"data": []})

    session.get.side_effect = slow_get
    feed = CveFeed(Config.from_env({}), session=session)

    results = []
    def run():
        results.append(feed.get(now=now))

    t1 = threading.Thread(target=run)
    t2 = threading.Thread(target=run)
    t1.start(); t2.start()
    time.sleep(0.03)
    gate.set()
    t1.join(); t2.join()
    assert len(results) == 2 and cisa_calls[0] == 1

    # Thread-local sessions when session is not injected
    feed_tl = CveFeed(Config.from_env({}))
    sids: list[int] = []
    def get_sid():
        sids.append(id(feed_tl._get_session()))
    ta = threading.Thread(target=get_sid)
    tb = threading.Thread(target=get_sid)
    ta.start(); tb.start()
    ta.join(); tb.join()
    assert len(sids) == 2 and sids[0] != sids[1]


def test_cve_feed_cold_start_error_backoff_empty_kev_guard_and_partial_degraded():
    now = datetime(2026, 12, 11, 18, 0, tzinfo=timezone.utc).timestamp()
    cisa_calls = [0]
    mode = ["fail"]
    epss_batch = [0]

    session = MagicMock()
    def fake_get(url, params=None, headers=None, timeout=15):
        if "cisa.gov" in url:
            cisa_calls[0] += 1
            if mode[0] == "fail":
                return _resp(503, {})
            if mode[0] == "empty":
                return _resp(200, {"vulnerabilities": []})
            kev = _sample_kev(105, "2026-12-11")
            # Unicode digits must be rejected by strict ASCII regex
            kev["vulnerabilities"].append({
                "cveID": "CVE-\u0662\u0660\u0662\u0666-\u0661\u0662\u0663\u0664",
                "vendorProject": "Uni",
                "product": "Digits",
                "vulnerabilityName": "Bad",
                "dateAdded": "2026-12-11",
            })
            return _resp(200, kev)
        if "api.first.org" in url:
            epss_batch[0] += 1
            if epss_batch[0] == 1:
                return _resp(200, {"data": [{"cve": "CVE-2026-10000", "epss": "0.75", "percentile": "0.95"}]})
            return _resp(500, {})
        return _resp(200, {})

    session.get.side_effect = fake_get
    feed = CveFeed(Config.from_env({}), session=session)

    # Cold-start error caches stale empty snapshot and backs off non-forced retries for 5 min
    d_err1 = feed.get(now=now)
    assert d_err1["stale"] is True and d_err1["cves"] == [] and cisa_calls[0] == 1
    d_err2 = feed.get(now=now + 30)
    assert d_err2["stale"] is True and cisa_calls[0] == 1

    # force=True retries immediately when stale
    mode[0] = "ok"
    d_ok = feed.get(now=now + 35, force=True)
    assert cisa_calls[0] == 2 and d_ok["stale"] is False
    assert d_ok["kpis"]["total_kev"] == 105  # Unicode-digit CVE skipped
    assert d_ok["sources"]["first_epss"]["status"] == "degraded"  # 1 ok batch + 1 failed batch

    # Empty vulnerabilities: [] from CISA must NOT wipe out healthy cache
    mode[0] = "empty"
    d_empty = feed.get(now=now + 4000)
    assert cisa_calls[0] == 3 and d_empty["stale"] is True and len(d_empty["cves"]) == 105
