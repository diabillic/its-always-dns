from __future__ import annotations

from its_always_dns.config import Config
from its_always_dns.correlator import Correlator
from its_always_dns.models import Signal
from its_always_dns.state import State


def _sig(
    source: str,
    target_key: str,
    label: str,
    ext_id: str,
    kind: str = "confirmed",
    severity: str = "error",
    summary: str = "Outage",
    url: str = "https://status.example/1",
    now: float = 1000.0,
) -> Signal:
    return Signal(source, target_key, label, ext_id, kind, severity, summary, url, now)


def test_cold_start_baselining_does_not_alert(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)
    msg = cor.process([_sig("statuspage", "svc:aws", "AWS", "aws-old", now=1000.0)], now=1000.0, baseline_only=True)
    assert msg is None
    assert len(cor.active_outages()) == 1
    assert cor.active_outages()[0]["baselined"] is True
    # Still active on next poll -> no alert
    assert cor.process([_sig("statuspage", "svc:aws", "AWS", "aws-old", now=1300.0)], now=1300.0) is None


def test_early_to_confirmed_upgrade_single_incident(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)

    m1 = cor.process([_sig("bluesky", "svc:discord", "Discord", "bsky:1", kind="early", severity="warning", summary="48 unique Bluesky reports")], now=1000.0)
    assert m1 is not None and m1.level == "warning"
    assert any("Early signals" in s.heading for s in m1.sections)

    m2 = cor.process([_sig("statuspage", "svc:discord", "Discord", "sp:1", kind="confirmed", severity="error", summary="API Elevated Error Rates (major)")], now=1300.0)
    assert m2 is not None and m2.level == "error"
    assert len(cor.active_outages()) == 1
    body = m2.markdown()
    assert "Confirmed" in body and "Discord" in body and "bluesky" in body and "statuspage" in body


def test_two_early_sources_upgrade_to_confirmed(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)

    m1 = cor.process([_sig("bluesky", "svc:cloudflare", "Cloudflare", "bsky:1", kind="early", severity="warning")], now=1000.0)
    assert m1 is not None and m1.level == "warning"

    m2 = cor.process([
        _sig("bluesky", "svc:cloudflare", "Cloudflare", "bsky:2", kind="early", severity="warning"),
        _sig("radar", "svc:cloudflare", "Cloudflare", "radar:1", kind="early", severity="warning", summary="Unverified anomaly"),
    ], now=1300.0)
    assert m2 is not None and m2.level == "error"
    assert cor.active_outages()[0]["state"] == "confirmed"


def test_second_confirmed_source_attaches_silently(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)

    m1 = cor.process([_sig("radar", "asn:7922", "Comcast (AS7922)", "rad:1", now=1000.0)], now=1000.0)
    assert m1 is not None
    # IODA joins on next poll -> silent attachment (no duplicate ping)
    m2 = cor.process([
        _sig("radar", "asn:7922", "Comcast (AS7922)", "rad:1", now=1300.0),
        _sig("ioda", "asn:7922", "Comcast (AS7922)", "ioda:1", now=1300.0),
    ], now=1300.0)
    assert m2 is None
    assert set(cor.active_outages()[0]["sources"]) == {"radar", "ioda"}


def test_clear_window_and_cooldown(tmp_path):
    cfg = Config.from_env({"CLEAR_MINUTES": "15", "COOLDOWN_MINUTES": "30"})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)

    assert cor.process([_sig("bluesky", "svc:github", "GitHub", "b1", kind="early", severity="warning", now=1000.0)], now=1000.0) is not None
    # Disappears at 1300 -> still within 15-min clear window (900s from last_seen 1000 -> clears at >= 1900)
    assert cor.process([], now=1600.0) is None
    assert len(cor.active_outages()) == 1
    # At 1900 -> resolves
    m_res = cor.process([], now=1900.0)
    assert m_res is not None and m_res.level == "ok"
    assert cor.active_outages() == []
    assert len(cor.history(hours=24, now=1900.0)) == 1

    # Bluesky early signal inside 30-min cooldown (1900 + 600 = 2500 < 3700) is suppressed
    assert cor.process([_sig("bluesky", "svc:github", "GitHub", "b2", kind="early", severity="warning", now=2500.0)], now=2500.0) is None
    # Confirmed status-page signal with new external_id alerts immediately even inside cooldown
    m_conf = cor.process([_sig("statuspage", "svc:github", "GitHub", "sp-new", kind="confirmed", severity="error", now=2600.0)], now=2600.0)
    assert m_conf is not None and m_conf.level == "error"


def test_broad_internet_suppressed_during_confirmed_outage(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)

    assert cor.process([_sig("statuspage", "svc:cloudflare", "Cloudflare", "cf-1", now=1000.0)], now=1000.0) is not None
    m2 = cor.process([
        _sig("statuspage", "svc:cloudflare", "Cloudflare", "cf-1", now=1300.0),
        _sig("bluesky", "broad:internet", "Widespread Internet", "bsky:broad", kind="early", severity="warning", now=1300.0),
    ], now=1300.0)
    assert m2 is None
    assert all(o["target_key"] != "broad:internet" for o in cor.active_outages())


def test_upstream_cascade_damping_and_partial_resolution(tmp_path):
    cfg = Config.from_env({"CLEAR_MINUTES": "15"})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)

    cf = _sig("statuspage", "svc:cloudflare", "Cloudflare", "cf-1", now=1000.0)
    assert cor.process([cf], now=1000.0) is not None

    # First 2 downstream status pages alert normally
    d1 = _sig("statuspage", "svc:discord", "Discord", "d-1", now=1300.0)
    d2 = _sig("statuspage", "svc:github", "GitHub", "g-1", now=1300.0)
    m_two = cor.process([cf, d1, d2], now=1300.0)
    assert m_two is not None and "Discord" in m_two.markdown() and "GitHub" in m_two.markdown()

    # 3rd, 4th, 5th downstream status pages fold into cascade without per-cycle embeds
    d3 = _sig("statuspage", "svc:openai", "OpenAI", "o-1", now=1600.0)
    d4 = _sig("statuspage", "svc:reddit", "Reddit", "r-1", now=1600.0)
    d5 = _sig("statuspage", "svc:vercel", "Vercel", "v-1", now=1600.0)
    m_fold = cor.process([cf, d1, d2, d3, d4, d5], now=1600.0)
    assert m_fold is None

    # 30 minutes later (3400) cascade rollup reports folded count once
    m_rollup = cor.process([cf, d1, d2, d3, d4, d5], now=3400.0)
    assert m_rollup is not None and "Also affected" in m_rollup.markdown() and "OpenAI" in m_rollup.markdown()

    # OpenAI (d3) clears while Cloudflare is still down (silent while folded)
    assert cor.process([cf, d1, d2, d4, d5], now=4400.0) is None  # d3 last_seen=3400, clears at 4400 (>900s)

    # Now Cloudflare, Discord, GitHub, Reddit drop off, while Vercel (d5) stays active
    # Last seen for cf/d1/d2/d4 was 4400; at 5400 (>900s later) Cloudflare resolves!
    m_cf_clear = cor.process([_sig("statuspage", "svc:vercel", "Vercel", "v-1", now=5400.0)], now=5400.0)
    assert m_cf_clear is not None
    body = m_cf_clear.markdown()
    assert "Cloudflare" in body
    assert "OpenAI" in body and "Vercel" in body

    # Vercel is now un-muted; when Vercel resolves 20 min later (6600), it MUST emit its own Resolved notice!
    m_v_clear = cor.process([], now=6600.0)
    assert m_v_clear is not None and "Vercel" in m_v_clear.markdown() and m_v_clear.level == "ok"


def test_single_cycle_batches_mixed_events_into_one_message(tmp_path):
    cfg = Config.from_env({"CLEAR_MINUTES": "15"})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)

    # Open one incident to resolve later
    assert cor.process([_sig("statuspage", "svc:npm", "npm", "npm-1", now=1000.0)], now=1000.0) is not None
    # At 2000: npm resolves (>900s), cloudflare confirmed opens, discord early opens — all in ONE message
    m = cor.process([
        _sig("statuspage", "svc:cloudflare", "Cloudflare", "cf-1", now=2000.0),
        _sig("bluesky", "svc:discord", "Discord", "bsky-1", kind="early", severity="warning", now=2000.0),
    ], now=2000.0)
    assert m is not None
    headings = [s.heading for s in m.sections]
    assert headings == ["❌ Confirmed outages", "⚠️ Early signals", "✅ Resolved"]


def test_history_pruned_at_30_days(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    now = 5_000_000.0
    st["history"]["items"] = [
        {"target_key": "svc:old", "label": "Old", "resolved_at": now - 31 * 86400},
        {"target_key": "svc:recent", "label": "Recent", "resolved_at": now - 2 * 86400},
    ]
    cor = Correlator(cfg, st)
    cor.process([], now=now)
    assert [h["target_key"] for h in st["history"]["items"]] == ["svc:recent"]


def test_history_anchors_to_current_time_and_handles_none_hours(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    now = 5_000_000.0
    st["history"]["items"] = [
        {"target_key": "svc:ten-days-ago", "label": "Old", "resolved_at": now - 10 * 86400},
    ]
    cor = Correlator(cfg, st)
    assert cor.history(hours=24, now=now) == []
    assert cor.history(hours=None, now=now) == []


def test_unavailable_source_or_feed_does_not_falsely_resolve_open_outage(tmp_path):
    cfg = Config.from_env({"CLEAR_MINUTES": "15"})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)
    assert cor.process([
        _sig("ioda", "asn:7922", "Comcast (AS7922)", "i1", now=1000.0),
        _sig("statuspage", "svc:github", "GitHub", "g1", now=1000.0),
    ], now=1000.0) is not None

    # 30 minutes later both ioda and the github feed are failing -> neither may falsely resolve!
    m = cor.process([], now=3000.0, unavailable_sources={"ioda"}, unavailable_targets={"svc:github"})
    assert m is None
    assert {o["target_key"] for o in cor.active_outages()} == {"asn:7922", "svc:github"}


def test_baselined_upstream_does_not_cascade_fold_new_downstreams(tmp_path):
    cfg = Config.from_env({"CLEAR_MINUTES": "15"})
    st = State(str(tmp_path / "state.json"))
    cor = Correlator(cfg, st)
    aws = _sig("statuspage", "svc:aws", "AWS", "aws-old", now=1000.0)
    assert cor.process([aws], now=1000.0, baseline_only=True) is None

    # 3 brand-new downstream outages open while baselined AWS is still sitting there -> none should be muted
    sigs = [
        aws,
        _sig("statuspage", "svc:discord", "Discord", "d1", now=1300.0),
        _sig("statuspage", "svc:github", "GitHub", "g1", now=1300.0),
        _sig("statuspage", "svc:openai", "OpenAI", "o1", now=1300.0),
    ]
    m = cor.process(sigs, now=1300.0)
    assert m is not None and "Discord" in m.markdown() and "GitHub" in m.markdown() and "OpenAI" in m.markdown()
