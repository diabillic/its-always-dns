from __future__ import annotations

import json
from unittest.mock import MagicMock

from its_always_dns.config import Config
from its_always_dns.status_pages import (
    DEFAULT_FEEDS,
    StatusPagesCollector,
    parse_aws_events,
    parse_azure_rss,
    parse_gcp,
    parse_slack,
    parse_statuspage,
)


def _resp(status: int = 200, body: bytes | str = b"", headers: dict | None = None):
    r = MagicMock()
    r.status_code = status
    raw = body.encode("utf-8") if isinstance(body, str) else body
    r.content = raw
    r.text = raw.decode("utf-8", errors="replace")
    r.headers = headers or {}
    r.json.side_effect = lambda: json.loads(r.text)
    return r


def test_statuspage_filters_by_min_impact():
    payload = {
        "incidents": [
            {"id": "inc-minor", "name": "Small lag", "impact": "minor", "status": "investigating", "shortlink": "https://stspg.io/1"},
            {"id": "inc-major", "name": "Global 5xx errors", "impact": "major", "status": "identified", "shortlink": "https://stspg.io/2"},
            {"id": "inc-crit", "name": "Total API outage", "impact": "critical", "status": "investigating", "shortlink": "https://stspg.io/3"},
        ]
    }
    sigs = parse_statuspage("cloudflare", "Cloudflare", payload, min_impact="major", now=1000.0)
    assert [s.external_id for s in sigs] == ["inc-major", "inc-crit"]
    assert all(s.target_key == "svc:cloudflare" and s.kind == "confirmed" and s.severity == "error" for s in sigs)
    assert "Global 5xx errors" in sigs[0].summary
    assert sigs[0].url == "https://stspg.io/2"

    all_sigs = parse_statuspage("cloudflare", "Cloudflare", payload, min_impact="minor", now=1000.0)
    assert len(all_sigs) == 3


def test_statuspage_summary_without_incidents_key_is_valid():
    ok_summary = {"page": {"id": "p1"}, "status": {"indicator": "none", "description": "All Systems Operational"}, "components": []}
    assert parse_statuspage("openai", "OpenAI", ok_summary, min_impact="major", now=1000.0) == []

    bad_summary = {"page": {"id": "p1", "url": "https://status.openai.com"}, "status": {"indicator": "major", "description": "Major Service Outage"}, "components": []}
    sigs = parse_statuspage("openai", "OpenAI", bad_summary, min_impact="major", now=1000.0)
    assert len(sigs) == 1 and sigs[0].target_key == "svc:openai" and "Major Service Outage" in sigs[0].summary


def test_gcp_active_high_severity_only():
    payload = [
        {"id": "g1", "external_desc": "Old outage", "severity": "high", "status_impact": "SERVICE_OUTAGE", "end": "2026-12-10T00:00:00Z", "uri": "incidents/g1"},
        {"id": "g2", "external_desc": "Minor blip", "severity": "low", "status_impact": "SERVICE_INFORMATION", "end": None, "uri": "incidents/g2"},
        {"id": "g3", "external_desc": "Cloud Networking outage", "severity": "high", "status_impact": "SERVICE_OUTAGE", "end": None, "uri": "incidents/g3"},
    ]
    sigs = parse_gcp(payload, now=1000.0)
    assert len(sigs) == 1
    assert sigs[0].target_key == "svc:gcp"
    assert sigs[0].external_id == "g3"
    assert sigs[0].url == "https://status.cloud.google.com/incidents/g3"


def test_azure_rss_parses_active_items():
    xml_active = """<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0"><channel><title>Azure Status</title>
      <item>
        <title>Storage outage in East US</title>
        <link>https://azure.status.microsoft/en-us/status</link>
        <guid>az-2026-01</guid>
        <pubDate>Fri, 11 Dec 2026 19:00:00 GMT</pubDate>
      </item>
    </channel></rss>"""
    sigs = parse_azure_rss(xml_active, now=1797015900.0)
    assert len(sigs) == 1
    assert sigs[0].target_key == "svc:azure"
    assert sigs[0].external_id == "az-2026-01"

    xml_empty = """<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Azure Status</title></channel></rss>"""
    assert parse_azure_rss(xml_empty, now=1797015900.0) == []


def test_azure_rss_skips_resolved_and_mitigated_items():
    xml = """<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0"><channel><title>Azure Status</title>
      <item><title>Resolved: Storage outage in East US</title><guid>az-1</guid><pubDate>Fri, 11 Dec 2026 19:00:00 GMT</pubDate></item>
      <item><title>Mitigated - Networking issue</title><guid>az-2</guid><pubDate>Fri, 11 Dec 2026 19:00:00 GMT</pubDate></item>
      <item><title>Active DNS outage</title><description>Resolved at 19:05 UTC</description><guid>az-3</guid><pubDate>Fri, 11 Dec 2026 19:00:00 GMT</pubDate></item>
    </channel></rss>"""
    assert parse_azure_rss(xml, now=1797015900.0) == []


def test_aws_skips_integer_zero_missing_status_and_handles_utf8_bom():
    events = [
        {"service_name": "EC2", "summary": "Normal", "status": 0},
        {"service_name": "S3", "summary": "Resolved", "status": 1},
        {"service_name": "RDS", "summary": "No status"},
        {"service_name": "Lambda", "summary": "Active disruption", "status": 2},
    ]
    raw_bom = b"\xef\xbb\xbf" + json.dumps(events).encode("utf-8")
    sigs = parse_aws_events(raw_bom, now=1000.0)
    assert len(sigs) == 1 and "Lambda" in sigs[0].summary


def test_statuspage_skips_resolved_incidents_in_summary():
    payload = {
        "incidents": [
            {"id": "inc-res", "name": "Old outage", "impact": "major", "status": "resolved", "resolved_at": "2026-12-11T10:00:00Z"},
            {"id": "inc-pm", "name": "Postmortem", "impact": "critical", "status": "postmortem"},
        ]
    }
    assert parse_statuspage("openai", "OpenAI", payload, min_impact="major", now=1000.0) == []


def test_aws_utf16_bom_json_and_empty():
    events = [{"service_name": "Amazon EC2", "region_name": "US East", "summary": "Increased API error rates", "status": "2", "date": "1797015000", "event_log": []}]
    raw_utf16 = json.dumps(events).encode("utf-16")
    sigs = parse_aws_events(raw_utf16, now=1797015900.0)
    assert len(sigs) == 1
    assert sigs[0].target_key == "svc:aws"
    assert "Amazon EC2 (US East)" in sigs[0].summary

    assert parse_aws_events("[]".encode("utf-16"), now=1797015900.0) == []


def test_slack_active_incidents_outage_only():
    payload = {
        "status": "active",
        "active_incidents": [
            {"id": 101, "title": "Messaging outage", "type": "outage", "url": "https://slack-status.com/2026-12/101"},
            {"id": 102, "title": "Minor notice", "type": "notice", "url": "https://slack-status.com/2026-12/102"},
        ],
    }
    sigs = parse_slack(payload, now=1000.0)
    assert len(sigs) == 1
    assert sigs[0].target_key == "svc:slack"
    assert sigs[0].external_id == "101"
    assert parse_slack({"status": "ok", "active_incidents": []}, now=1000.0) == []


def test_malformed_html_200_isolated_to_single_feed():
    cfg = Config.from_env({"STATUS_DISABLE": ",".join(f["slug"] for f in DEFAULT_FEEDS if f["slug"] not in ("cloudflare", "github"))})
    session = MagicMock()
    def fake_get(url, headers=None, timeout=15):
        if "cloudflare" in url:
            return _resp(200, "<html>502 Bad Gateway</html>")
        return _resp(200, json.dumps({"incidents": [{"id": "gh-1", "name": "Actions outage", "impact": "major", "shortlink": "https://gh.st/1"}]}))
    session.get.side_effect = fake_get

    res = StatusPagesCollector(cfg, session=session).poll(now=1000.0)
    assert "cloudflare" in res.feed_errors
    assert "github" in res.feed_ok
    assert len(res.signals) == 1 and res.signals[0].target_key == "svc:github"


def test_etag_304_reuses_previous_signals():
    cfg = Config.from_env({"STATUS_DISABLE": ",".join(f["slug"] for f in DEFAULT_FEEDS if f["slug"] != "github")})
    session = MagicMock()
    session.get.side_effect = [
        _resp(200, json.dumps({"incidents": [{"id": "gh-1", "name": "Git outage", "impact": "major"}]}), headers={"ETag": '"v1"'}),
        _resp(304, b""),
    ]
    col = StatusPagesCollector(cfg, session=session)
    r1 = col.poll(now=1000.0)
    r2 = col.poll(now=1300.0)
    assert len(r1.signals) == 1 and len(r2.signals) == 1
    assert r2.feed_ok == ["github"]
    assert session.get.call_args_list[1].kwargs["headers"].get("If-None-Match") == '"v1"'


def test_extra_urls_and_disable_config():
    cfg = Config.from_env({
        "STATUS_DISABLE": ",".join(f["slug"] for f in DEFAULT_FEEDS if f["slug"] != "github"),
        "STATUS_EXTRA_URLS": "acme=https://status.acme.invalid/api/v2/incidents/unresolved.json",
    })
    col = StatusPagesCollector(cfg, session=MagicMock())
    slugs = [f["slug"] for f in col.watchlist()]
    assert slugs == ["github", "acme"]


def test_status_pages_populates_display_feeds_with_latency_and_status():
    cfg = Config.from_env({"STATUS_DISABLE": ",".join(f["slug"] for f in DEFAULT_FEEDS if f["slug"] not in ("cloudflare", "github"))})
    session = MagicMock()
    def fake_get(url, headers=None, timeout=15):
        if "cloudflare" in url:
            return _resp(200, json.dumps({"incidents": []}))
        return _resp(200, json.dumps({"incidents": [{"id": "gh-1", "name": "Actions outage", "impact": "major", "shortlink": "https://gh.st/1"}]}))
    session.get.side_effect = fake_get

    res = StatusPagesCollector(cfg, session=session).poll(now=1000.0)
    feeds = {f["slug"]: f for f in res.display["feeds"]}
    assert feeds["cloudflare"]["status"] == "ok" and feeds["cloudflare"]["incidents"] == []
    assert feeds["github"]["status"] == "outage" and len(feeds["github"]["incidents"]) == 1
    assert isinstance(feeds["github"]["latency_ms"], int)
    assert feeds["github"]["status_url"].startswith("https://")
