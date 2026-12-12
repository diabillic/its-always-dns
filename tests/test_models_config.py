from __future__ import annotations

from its_always_dns.config import Config
from its_always_dns.models import (
    ASN_TO_SERVICE,
    DEFAULT_WATCH_ASNS,
    UPSTREAM_PILLARS,
    Signal,
    SourceResult,
    canonical_asn_target,
    infer_country,
)
from its_always_dns.state import State


def test_canonical_asn_maps_cloud_to_service_and_isp_to_asn():
    assert canonical_asn_target(13335) == ("svc:cloudflare", "Cloudflare")
    assert canonical_asn_target(16509) == ("svc:aws", "AWS")
    assert canonical_asn_target(8075) == ("svc:azure", "Azure")
    assert canonical_asn_target(15169) == ("svc:gcp", "Google Cloud")
    assert canonical_asn_target(7922) == ("asn:7922", "Comcast (AS7922)")
    assert canonical_asn_target(14593) == ("asn:14593", "Starlink (AS14593)")
    assert canonical_asn_target(99999, "ExampleNet") == ("asn:99999", "ExampleNet (AS99999)")
    assert canonical_asn_target(99998) == ("asn:99998", "AS99998")


def test_default_tables_cover_spec_pillars_and_asns():
    assert {"svc:cloudflare", "svc:aws", "svc:azure", "svc:gcp", "svc:fastly"} == UPSTREAM_PILLARS
    for asn in (7922, 20115, 7018, 701, 22394, 22773, 21928, 6128, 5650, 14593, 3356, 174, 6939, 16509, 8075, 15169, 13335, 54113, 20940, 32934):
        assert asn in DEFAULT_WATCH_ASNS
    assert ASN_TO_SERVICE[13335] == ("svc:cloudflare", "Cloudflare")


def test_config_defaults_and_watch_asn_override():
    cfg = Config.from_env({
        "NOTIFY_URLS": "https://example.invalid/hook",
        "WATCH_ASNS": "64512:CustomISP, 64513",
        "STATUS_DISABLE": "Reddit, twitch",
        "STATUS_EXTRA_URLS": "acme=https://status.acme.invalid/api/v2/incidents/unresolved.json",
    })
    assert cfg.poll_seconds == 300
    assert cfg.clear_minutes == 15
    assert cfg.cooldown_minutes == 30
    assert cfg.source_stale_minutes == 120
    assert cfg.feed_stale_hours == 24
    assert cfg.status_min_impact == "major"
    assert cfg.bluesky_window_minutes == 15
    assert cfg.bluesky_min_authors == 15
    assert cfg.bluesky_spike_ratio == 4.0
    assert cfg.bluesky_warmup_polls == 6
    assert cfg.radar_token == ""
    assert cfg.state_path == "/var/lib/its-always-dns/state.json"
    assert cfg.bus_port == 8765
    assert 14593 in cfg.watch_asns
    assert cfg.watch_asns[64512] == "CustomISP"
    assert 64513 in cfg.watch_asns
    assert cfg.status_disable == frozenset({"reddit", "twitch"})
    assert cfg.status_extra_urls == {"acme": "https://status.acme.invalid/api/v2/incidents/unresolved.json"}


def test_state_atomic_roundtrip_and_corrupt_recovery(tmp_path):
    p = tmp_path / "state.json"
    st = State(str(p))
    for sec in ("incidents", "history", "baselines", "sources", "problems", "pending", "meta"):
        assert st[sec] == {}
    st["incidents"]["svc:aws"] = {"state": "confirmed"}
    st.save()
    st2 = State(str(p))
    assert st2["incidents"]["svc:aws"] == {"state": "confirmed"}
    p.write_text("{broken json", encoding="utf-8")
    assert State(str(p))["incidents"] == {}


def test_signal_and_source_result_defaults():
    sig = Signal("statuspage", "svc:aws", "AWS", "inc-1", "confirmed", "error", "Major outage")
    assert sig.url == ""
    assert sig.observed_at == 0.0
    res = SourceResult("statuspage", True, [sig])
    assert res.feed_errors == {}
    assert res.feed_ok == []
    assert res.disabled is False
    assert res.display == {}


def test_config_dashboard_defaults_and_override():
    cfg_def = Config.from_env({})
    assert cfg_def.dashboard_port == 8080
    assert cfg_def.dashboard_password == ""
    cfg_set = Config.from_env({"DASHBOARD_PORT": "9090", "DASHBOARD_PASSWORD": "secret"})
    assert cfg_set.dashboard_port == 9090
    assert cfg_set.dashboard_password == "secret"
    assert Config.from_env({"DASHBOARD_PORT": "0"}).dashboard_port == 0


def test_infer_country_extracts_us_isp_from_asn_target_key():
    assert infer_country("Comcast", target_key="asn:7922") == "US"
    assert infer_country("AT&T", target_key="asn:7018") == "US"
    assert infer_country("Cloudflare", target_key="asn:13335") == "US"
    assert infer_country("Unknown ISP", target_key="asn:399999") == ""
    assert infer_country("me-south-1 Bahrain", target_key="svc:aws") == "BH"
