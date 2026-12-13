from __future__ import annotations

import json
from unittest.mock import MagicMock

from its_always_dns.config import Config
from its_always_dns.ioda import IodaCollector
from its_always_dns.radar import RadarCollector


def _resp(status: int = 200, payload: dict | list | None = None):
    r = MagicMock()
    r.status_code = status
    body = json.dumps(payload if payload is not None else {})
    r.text = body
    r.content = body.encode("utf-8")
    r.json.return_value = payload if payload is not None else {}
    return r


def test_radar_disabled_cleanly_without_token():
    cfg = Config.from_env({})
    session = MagicMock()
    res = RadarCollector(cfg, session=session).poll(now=1000.0)
    assert res.ok is True
    assert res.disabled is True
    assert res.signals == []
    session.get.assert_not_called()


def test_radar_unverified_is_early_verified_is_confirmed():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, {
            "success": True,
            "result": {
                "trafficAnomalies": [
                    {"uuid": "a1", "status": "UNVERIFIED", "type": "LOCATION", "locationDetails": {"code": "US", "name": "United States"}, "startDate": "2026-12-11T18:00:00Z", "endDate": None},
                    {"uuid": "a2", "status": "VERIFIED", "type": "AS", "asnDetails": {"asn": 7922, "name": "Comcast"}, "startDate": "2026-12-11T18:05:00Z", "endDate": None},
                ]
            },
        }),
        _resp(200, {"success": True, "result": {"annotations": []}}),
    ]
    res = RadarCollector(cfg, session=session).poll(now=1797015900.0)
    assert res.ok is True
    by_id = {s.external_id: s for s in res.signals}
    assert by_id["radar-anom:a1"].kind == "early" and by_id["radar-anom:a1"].severity == "warning" and by_id["radar-anom:a1"].target_key == "country:US"
    assert by_id["radar-anom:a2"].kind == "confirmed" and by_id["radar-anom:a2"].severity == "error" and by_id["radar-anom:a2"].target_key == "asn:7922"


def test_radar_ignores_retroactive_ended_annotations():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, {"success": True, "result": {"trafficAnomalies": []}}),
        _resp(200, {
            "success": True,
            "result": {
                "annotations": [
                    {
                        "id": "out-old",
                        "description": "Ended outage",
                        "startDate": "2026-12-11T01:00:00Z",
                        "endDate": "2026-12-11T03:00:00Z",
                        "asns": [13335],
                        "locations": ["US"],
                        "outage": {"outageType": "NETWORK", "outageCause": "TECHNICAL_PROBLEM"},
                    },
                    {
                        "id": "out-live",
                        "description": "Ongoing Cloudflare drop",
                        "startDate": "2026-12-11T18:00:00Z",
                        "endDate": None,
                        "asns": [13335],
                        "locations": ["US"],
                        "outage": {"outageType": "NETWORK", "outageCause": "TECHNICAL_PROBLEM"},
                    },
                ]
            },
        }),
    ]
    res = RadarCollector(cfg, session=session).poll(now=1797015900.0)
    assert [s.external_id for s in res.signals] == ["radar-out:out-live"]
    assert res.signals[0].target_key == "svc:cloudflare"
    assert res.signals[0].kind == "confirmed"


def test_radar_scope_mutually_exclusive_asn_vs_location():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, {
            "success": True,
            "result": {
                "trafficAnomalies": [
                    # Tiny unlisted US ASN -> must be ignored even though location is US
                    {"uuid": "tiny-us", "status": "VERIFIED", "type": "AS", "asnDetails": {"asn": 399999, "name": "TinyTown Fiber"}, "locationDetails": {"code": "US", "name": "United States"}, "endDate": None},
                    # Watched cloud ASN -> maps to svc:cloudflare
                    {"uuid": "cf", "status": "VERIFIED", "type": "AS", "asnDetails": {"asn": 13335, "name": "Cloudflare"}, "endDate": None},
                    # Non-US country anomaly abroad -> display-only (no Discord alert signal)
                    {"uuid": "de-nat", "status": "VERIFIED", "type": "LOCATION", "locationDetails": {"code": "DE", "name": "Germany"}, "endDate": None},
                    # US state anomaly -> alerts
                    {"uuid": "us-ny", "status": "VERIFIED", "type": "LOCATION", "locationDetails": {"code": "US-NY", "name": "New York"}, "endDate": None},
                ]
            },
        }),
        _resp(200, {
            "success": True,
            "result": {
                "annotations": [
                    # Unlisted US municipal ASN outage -> must NOT match location=US rule
                    {"id": "muni-us", "description": "Tiny muni ISP", "asns": [399998], "locations": ["US"], "endDate": None, "outage": {"outageType": "NETWORK"}},
                    # Non-US nationwide blackout -> display-only (no Discord alert signal)
                    {"id": "fr-nat", "description": "Nationwide outage in France", "asns": [], "locations": ["FR"], "endDate": None, "outage": {"outageType": "NATIONWIDE"}},
                    # US nationwide outage -> alerts
                    {"id": "us-nat", "description": "US nationwide outage", "asns": [], "locations": ["US"], "endDate": None, "outage": {"outageType": "NATIONWIDE"}},
                ]
            },
        }),
    ]
    res = RadarCollector(cfg, session=session).poll(now=1797015900.0)
    targets = {s.target_key for s in res.signals}
    assert targets == {"svc:cloudflare", "region:US-NY", "country:US"}
    # Non-US countries still appear on the map as display-only (in_scope=False)
    by_id = {e["id"]: e for e in res.display["events"]}
    assert by_id["radar-anom:de-nat"]["in_scope"] is False
    assert by_id["radar-out:fr-nat"]["in_scope"] is False


def test_radar_401_pauses_future_polls():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "bad-token"})
    session = MagicMock()
    session.get.return_value = _resp(401, {"success": False})
    col = RadarCollector(cfg, session=session)
    r1 = col.poll(now=1000.0)
    assert r1.ok is False and col.auth_failed is True
    assert "401" in r1.error
    calls_after_first = session.get.call_count
    r2 = col.poll(now=1300.0)
    assert r2.ok is False and session.get.call_count == calls_after_first


def test_radar_null_fields_do_not_crash():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, {"success": True, "result": {"trafficAnomalies": [{"uuid": None, "asnDetails": None, "locationDetails": None}, "garbage"]}}),
        _resp(200, {"success": True, "result": {"annotations": [{"id": "x", "asns": None, "locations": None, "outage": None}]}}),
    ]
    res = RadarCollector(cfg, session=session).poll(now=1000.0)
    assert res.ok is True and res.signals == []


def test_ioda_scope_country_region_asn_and_canonical_mapping():
    cfg = Config.from_env({})
    session = MagicMock()
    session.get.return_value = _resp(200, {
        "data": [
            # Non-US country critical -> display-only (no Discord alert signal)
            {"entity": {"type": "country", "code": "BR", "name": "Brazil"}, "level": "critical", "datasource": "bgp", "time": 1797015500, "value": 10, "historyValue": 100},
            # US country critical -> matches
            {"entity": {"type": "country", "code": "US", "name": "United States"}, "level": "critical", "datasource": "bgp", "time": 1797015500, "value": 10, "historyValue": 100},
            # Country normal/warning -> ignored
            {"entity": {"type": "country", "code": "ES", "name": "Spain"}, "level": "normal", "datasource": "bgp", "time": 1797015500},
            # US region critical -> matches
            {"entity": {"type": "region", "code": "US-CA", "name": "California"}, "level": "critical", "datasource": "ping-slash24", "time": 1797015500},
            # Non-US region critical -> ignored
            {"entity": {"type": "region", "code": "FR-IDF", "name": "Ile-de-France"}, "level": "critical", "datasource": "bgp", "time": 1797015500},
            # Watched cloud ASN -> canonical svc:aws
            {"entity": {"type": "asn", "code": "16509", "name": "Amazon.com, Inc."}, "level": "critical", "datasource": "bgp", "time": 1797015500},
            # Unlisted ASN -> ignored
            {"entity": {"type": "asn", "code": "399999", "name": "Small ISP"}, "level": "critical", "datasource": "bgp", "time": 1797015500},
        ]
    })
    res = IodaCollector(cfg, session=session).poll(now=1797015900.0)
    assert res.ok is True
    by_target = {s.target_key: s for s in res.signals}
    assert set(by_target) == {"country:US", "region:US-CA", "svc:aws"}
    assert all(s.kind == "confirmed" and s.source == "ioda" for s in res.signals)
    br_disp = [e for e in res.display["events"] if e["country"] == "BR"]
    assert len(br_disp) == 1 and br_disp[0]["in_scope"] is False


def test_ioda_numeric_us_region_and_normal_recovery_transition():
    cfg = Config.from_env({})
    session = MagicMock()
    session.get.return_value = _resp(200, {
        "data": [
            # Real IODA numeric US region code with US country metadata in attrs
            {"entity": {"type": "region", "code": "3222", "name": "Virginia", "attrs": {"fqid": "geo.netacuity.NA.US.3222"}}, "level": "critical", "datasource": "bgp", "time": 1797015500},
            # Earlier critical followed by newer normal recovery -> must NOT stay active
            {"entity": {"type": "asn", "code": "7922", "name": "Comcast"}, "level": "critical", "datasource": "bgp", "time": 1797014000},
            {"entity": {"type": "asn", "code": "7922", "name": "Comcast"}, "level": "normal", "datasource": "bgp", "time": 1797015600},
            # Non-integer timestamp must be handled safely without crashing poll
            {"entity": {"type": "country", "code": "XX", "name": "BadTime"}, "level": "critical", "datasource": "bgp", "time": "2026-12-11T19:00:00Z"},
        ]
    })
    res = IodaCollector(cfg, session=session).poll(now=1797015900.0)
    assert res.ok is True
    targets = {s.target_key for s in res.signals}
    assert "region:US-3222" in targets
    assert "asn:7922" not in targets


def test_radar_non_dict_result_and_non_list_fields_handled_safely():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, {"success": True, "result": "unexpected-string"}),
        _resp(200, {"success": True, "result": {"annotations": [
            {"id": "bad-types", "asns": 13335, "locations": "US", "endDate": None},
            {"id": "as-prefix", "asns": ["AS13335"], "locations": ["US"], "endDate": None, "description": "CF drop"},
        ]}}),
    ]
    res = RadarCollector(cfg, session=session).poll(now=1000.0)
    assert res.ok is True
    assert [s.target_key for s in res.signals] == ["svc:cloudflare"]


def test_radar_display_captures_global_and_ended_events_without_alerting():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, {"success": True, "result": {"trafficAnomalies": [
            # Unlisted tiny foreign ASN -> NOT in alert signals, MUST appear in display["events"]
            {"uuid": "tiny-jp", "status": "VERIFIED", "type": "AS", "asnDetails": {"asn": 399999, "name": "SmallJP"}, "locationDetails": {"code": "JP", "name": "Japan"}, "startDate": "2026-12-11T17:00:00Z", "endDate": None},
        ]}}),
        _resp(200, {"success": True, "result": {"annotations": [
            # Ended global annotation -> NOT in alert signals, MUST appear in display["events"]
            {"id": "ended-de", "description": "Ended outage in Germany", "startDate": "2026-12-10T10:00:00Z", "endDate": "2026-12-10T12:00:00Z", "asns": [], "locations": ["DE"], "outage": {"outageType": "NATIONWIDE", "outageCause": "POWER_OUTAGE"}},
        ]}}),
        # 24h + 7d HTTP timeseries
        _resp(200, {"success": True, "result": {"serie_0": {"timestamps": ["2026-12-11T17:00:00Z", "2026-12-11T18:00:00Z"], "values": ["0.91", "1.00"]}}}),
        _resp(200, {"success": True, "result": {"serie_0": {"timestamps": ["2026-12-10T00:00:00Z", "2026-12-11T00:00:00Z"], "values": ["0.85", "0.95"]}}}),
    ]
    res = RadarCollector(cfg, session=session).poll(now=1797015900.0)
    assert res.ok is True
    assert res.signals == []  # zero Discord alert signals!
    events = {e["id"]: e for e in res.display["events"]}
    assert "radar-anom:tiny-jp" in events and events["radar-anom:tiny-jp"]["in_scope"] is False
    assert events["radar-anom:tiny-jp"]["outage_type"] == "Traffic anomaly"
    assert "radar-out:ended-de" in events and events["radar-out:ended-de"]["ongoing"] is False
    assert events["radar-out:ended-de"]["outage_type"] == "Nationwide"
    assert events["radar-out:ended-de"]["cause"] == "Power outage"
    assert len(res.display["traffic"]["24h"]) == 2
    assert len(res.display["traffic"]["7d"]) == 2


def test_radar_timeseries_failure_is_isolated_from_poll_ok():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, {"success": True, "result": {"trafficAnomalies": []}}),
        _resp(200, {"success": True, "result": {"annotations": []}}),
        _resp(500, {"success": False}),
        _resp(500, {"success": False}),
    ]
    res = RadarCollector(cfg, session=session).poll(now=1797015900.0)
    assert res.ok is True
    assert res.display["traffic"] == {"24h": [], "7d": []}


def test_radar_timeseries_skips_non_finite_values():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, {"success": True, "result": {"trafficAnomalies": []}}),
        _resp(200, {"success": True, "result": {"annotations": []}}),
        _resp(200, {"success": True, "result": {"serie_0": {"timestamps": ["2026-12-11T17:00:00Z", "2026-12-11T18:00:00Z", "2026-12-11T19:00:00Z"], "values": ["NaN", "Infinity", "0.95"]}}}),
        _resp(200, {"success": True, "result": {"serie_0": {"timestamps": [], "values": []}}}),
    ]
    res = RadarCollector(cfg, session=session).poll(now=1797015900.0)
    assert res.ok is True
    assert len(res.display["traffic"]["24h"]) == 1
    assert res.display["traffic"]["24h"][0]["v"] == 0.95


def test_ioda_display_captures_global_non_us_alerts_without_alerting():
    cfg = Config.from_env({})
    session = MagicMock()
    session.get.return_value = _resp(200, {
        "data": [
            # Non-US region critical -> NOT in alert signals, MUST appear in display["events"]
            {"entity": {"type": "region", "code": "FR-IDF", "name": "Ile-de-France", "attrs": {"country_code": "FR"}}, "level": "critical", "datasource": "bgp", "time": 1797015500},
            # Unlisted ASN warning -> NOT in alert signals, MUST appear in display["events"]
            {"entity": {"type": "asn", "code": "399999", "name": "LocalISP"}, "level": "warning", "datasource": "ping-slash24", "time": 1797015500},
        ]
    })
    res = IodaCollector(cfg, session=session).poll(now=1797015900.0)
    assert res.ok is True
    assert res.signals == []  # zero Discord alerts!
    assert len(res.display["events"]) == 2
    assert all(e["in_scope"] is False for e in res.display["events"])
    assert any(e["country"] == "FR" and e["outage_type"] == "Region" and e["cause"] == "BGP routing drop" for e in res.display["events"])
    assert any(e["outage_type"] == "ASN" and e["cause"] == "Active probing drop" for e in res.display["events"])


def test_radar_top_locations_parsed_and_failure_isolated():
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, {"success": True, "result": {"trafficAnomalies": []}}),
        _resp(200, {"success": True, "result": {"annotations": []}}),
        _resp(200, {"success": True, "result": {"serie_0": {"timestamps": ["2026-12-11T18:00:00Z"], "values": ["1.0"]}}}),
        _resp(200, {"success": True, "result": {"serie_0": {"timestamps": ["2026-12-11T18:00:00Z"], "values": ["0.9"]}}}),
        _resp(200, {"success": True, "result": {"top_0": [
            {"clientCountryAlpha2": "US", "clientCountryName": "United States", "value": "43.4712"},
            {"clientCountryAlpha2": "BAD", "clientCountryName": "Invalid", "value": "5.0"},
            {"clientCountryAlpha2": "DE", "clientCountryName": "Germany", "value": "5.12"},
            {"clientCountryAlpha2": "FR", "clientCountryName": "France", "value": "NaN"},
        ]}}),
    ]
    res = RadarCollector(cfg, session=session).poll(now=1797015900.0)
    assert res.ok is True
    top = res.display["top_locations"]
    assert top["US"] == {"name": "United States", "share": 43.471, "rank": 1}
    assert top["DE"] == {"name": "Germany", "share": 5.12, "rank": 2}
    assert "BAD" not in top and "FR" not in top

    # Failure in top/locations is isolated from poll ok
    session2 = MagicMock()
    session2.get.side_effect = [
        _resp(200, {"success": True, "result": {"trafficAnomalies": []}}),
        _resp(200, {"success": True, "result": {"annotations": []}}),
        _resp(200, {"success": True, "result": {"serie_0": {"timestamps": [], "values": []}}}),
        _resp(200, {"success": True, "result": {"serie_0": {"timestamps": [], "values": []}}}),
        _resp(500, {"success": False}),
    ]
    res2 = RadarCollector(cfg, session=session2).poll(now=1797015900.0)
    assert res2.ok is True
    assert res2.display["top_locations"] == {}


def test_radar_fetch_country_traffic_validation_cache_and_lru():
    # Disabled without token
    session_disabled = MagicMock()
    col_disabled = RadarCollector(Config.from_env({}), session=session_disabled)
    d = col_disabled.fetch_country_traffic("US", hours=24, now=1000.0)
    assert d["ok"] is False and d["reason"] == "disabled"
    session_disabled.get.assert_not_called()

    # Invalid codes rejected with zero HTTP calls
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    session = MagicMock()
    col = RadarCollector(cfg, session=session)
    for bad in ("", "U", "USA", "us", "12", "US&x=1", "../", "U$"):
        r = col.fetch_country_traffic(bad, hours=24, now=1000.0)
        assert r["ok"] is False and r["reason"] == "invalid_code"
    session.get.assert_not_called()

    # Valid fetch + 10-min cache hit + expiry + 7d separate key
    session.get.return_value = _resp(200, {"success": True, "result": {"serie_0": {
        "timestamps": ["2026-12-11T17:00:00Z", "2026-12-11T18:00:00Z"],
        "values": ["NaN", "0.94"],
    }}})
    r1 = col.fetch_country_traffic("US", hours=24, now=1000.0)
    assert r1["ok"] is True and r1["range"] == "24h" and len(r1["traffic"]) == 1 and r1["traffic"][0]["v"] == 0.94
    assert session.get.call_count == 1
    assert session.get.call_args.kwargs["params"]["location"] == "US"
    assert session.get.call_args.kwargs["params"]["dateRange"] == "1d"

    r2 = col.fetch_country_traffic("US", hours=24, now=1500.0)  # within 600s TTL
    assert r2["ok"] is True and session.get.call_count == 1

    r3 = col.fetch_country_traffic("US", hours=24, now=1601.0)  # expired TTL
    assert r3["ok"] is True and session.get.call_count == 2

    r4 = col.fetch_country_traffic("US", hours=168, now=1601.0)  # separate 7d key
    assert r4["ok"] is True and r4["range"] == "7d" and session.get.call_count == 3
    assert session.get.call_args.kwargs["params"]["dateRange"] == "7d"

    # Bounded LRU cap <= 64 entries
    for i in range(70):
        cc = chr(65 + (i // 26)) + chr(65 + (i % 26))
        col.fetch_country_traffic(cc, hours=24, now=2000.0 + i)
    assert len(col._country_cache) == 64

    # Transient HTTP error is not cached and does not poison auth_failed
    session.get.return_value = _resp(500, {"success": False})
    r_err = col.fetch_country_traffic("ZZ", hours=24, now=3000.0)
    assert r_err["ok"] is False and r_err["reason"] == "error"
    assert col.auth_failed is False
    assert ("ZZ", "24h") not in col._country_cache


def test_radar_uses_thread_local_sessions_when_no_session_injected():
    import threading

    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "tok-test"})
    col = RadarCollector(cfg)
    seen: list[int] = []

    def worker():
        seen.append(id(col._get_session()))

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start(); t2.start()
    t1.join(); t2.join()
    assert len(seen) == 2 and seen[0] != seen[1]
