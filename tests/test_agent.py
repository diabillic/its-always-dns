from __future__ import annotations

from unittest.mock import MagicMock

from its_always_dns.agent import AUTHOR, Agent
from its_always_dns.config import Config
from its_always_dns.models import Signal, SourceResult
from its_always_dns.state import State


class FakeCollector:
    def __init__(self, name: str, results: list[SourceResult | Exception], auth_failed: bool = False):
        self.name = name
        self._results = list(results)
        self.auth_failed = auth_failed

    def poll(self, now: float | None = None) -> SourceResult:
        item = self._results.pop(0) if len(self._results) > 1 else self._results[0]
        if isinstance(item, Exception):
            raise item
        return item

    def watchlist(self) -> list[dict[str, str]]:
        return [{"slug": "cloudflare", "label": "Cloudflare", "kind": "statuspage", "url": "https://cf.invalid"}]


def _outbox(ok: bool = True):
    ob = MagicMock()
    ob.send.return_value = ok
    return ob


def test_first_cycle_baselines_and_records_meta_initialized(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    ob = _outbox(True)
    sig_old = Signal("statuspage", "svc:aws", "AWS", "old-1", "confirmed", "error", "Old outage", "", 1000.0)
    sig_new = Signal("statuspage", "svc:github", "GitHub", "new-1", "confirmed", "error", "New outage", "", 1300.0)
    col = FakeCollector("statuspage", [
        SourceResult("statuspage", True, [sig_old], feed_ok=["aws", "github"]),
        SourceResult("statuspage", True, [sig_old, sig_new], feed_ok=["aws", "github"]),
    ])
    agent = Agent(cfg, st, ob, [col])
    agent.cycle(now=1000.0)
    assert st["meta"]["initialized"] is True
    ob.send.assert_not_called()

    agent.cycle(now=1300.0)
    assert ob.send.call_count == 1
    sent = ob.send.call_args[0][0]
    assert sent.author == AUTHOR
    assert "GitHub" in sent.markdown() and "AWS" not in sent.markdown()


def test_durable_discord_queue_survives_restart(tmp_path):
    state_file = str(tmp_path / "state.json")
    cfg = Config.from_env({"STATE_PATH": state_file})

    # Pre-initialize state so cycle 1 alerts immediately
    st1 = State(state_file)
    st1["meta"]["initialized"] = True
    st1.save()

    sig = Signal("statuspage", "svc:discord", "Discord", "d-1", "confirmed", "error", "Discord outage", "", 2000.0)
    ob_down = _outbox(False)
    agent1 = Agent(cfg, State(state_file), ob_down, [FakeCollector("statuspage", [SourceResult("statuspage", True, [sig], feed_ok=["discord"])])])
    agent1.cycle(now=2000.0)
    assert ob_down.send.call_count == 1
    assert len(State(state_file)["pending"]["messages"]) == 1

    # Simulate container restart with Discord back up
    ob_up = _outbox(True)
    agent2 = Agent(cfg, State(state_file), ob_up, [FakeCollector("statuspage", [SourceResult("statuspage", True, [sig], feed_ok=["discord"])])])
    agent2.cycle(now=2300.0)
    assert ob_up.send.call_count == 1
    assert "Discord" in ob_up.send.call_args[0][0].markdown()
    assert State(state_file)["pending"]["messages"] == []


def test_source_stale_problem_and_recovery(tmp_path):
    cfg = Config.from_env({"SOURCE_STALE_MINUTES": "120"})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    ob = _outbox(True)
    col = FakeCollector("ioda", [
        SourceResult("ioda", False, error="Timeout"),
        SourceResult("ioda", False, error="Timeout"),
        SourceResult("ioda", True, signals=[]),
    ])
    agent = Agent(cfg, st, ob, [col])
    agent.cycle(now=1000.0)
    ob.send.assert_not_called()  # first failure < 120 min
    agent.cycle(now=1000.0 + 125 * 60)
    assert ob.send.call_count == 1
    assert "ioda" in ob.send.call_args[0][0].title.lower()
    agent.cycle(now=1000.0 + 130 * 60)
    assert ob.send.call_count == 2
    assert "Resolved" in ob.send.call_args[0][0].title


def test_statuspage_bulk_vs_single_feed_stale_alerts(tmp_path):
    cfg = Config.from_env({"SOURCE_STALE_MINUTES": "120", "FEED_STALE_HOURS": "24"})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    ob = _outbox(True)
    col = FakeCollector("statuspage", [
        SourceResult("statuspage", True, feed_ok=["github", "cloudflare"], feed_errors={"azure": "HTTP 404"}),
        SourceResult("statuspage", True, feed_ok=["github", "cloudflare"], feed_errors={"azure": "HTTP 404"}),
        SourceResult("statuspage", True, feed_ok=["github", "cloudflare"], feed_errors={"azure": "HTTP 404"}),
        SourceResult("statuspage", True, feed_ok=["github", "cloudflare", "azure"], feed_errors={}),
    ])
    agent = Agent(cfg, st, ob, [col])
    agent.cycle(now=1000.0)
    # 3 hours later: still silent (single feed waits 24 h), but statuspage reports degraded
    agent.cycle(now=1000.0 + 3 * 3600)
    ob.send.assert_not_called()
    sources = agent.get_sources()["sources"]
    assert sources["statuspage"]["status"] == "degraded"
    assert "azure" in sources["statuspage"]["failing_feeds"]

    # 25 hours later: single broken feed alerts once
    agent.cycle(now=1000.0 + 25 * 3600)
    assert ob.send.call_count == 1
    assert "azure" in ob.send.call_args[0][0].title.lower()

    # Recovers -> clears
    agent.cycle(now=1000.0 + 26 * 3600)
    assert ob.send.call_count == 2
    assert "Resolved" in ob.send.call_args[0][0].title


def test_radar_auth_failure_alerts_once(tmp_path):
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "bad"})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    ob = _outbox(True)
    col = FakeCollector("radar", [SourceResult("radar", False, error="Cloudflare Radar token rejected (HTTP 401)")], auth_failed=True)
    agent = Agent(cfg, st, ob, [col])
    agent.cycle(now=1000.0)
    agent.cycle(now=1300.0)
    assert ob.send.call_count == 1
    assert "Radar" in ob.send.call_args[0][0].title


def test_mcp_bus_tools_are_read_only_and_return_expected_shapes(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    col = FakeCollector("statuspage", [SourceResult("statuspage", True, feed_ok=["cloudflare"])])
    agent = Agent(cfg, st, _outbox(True), [col])
    agent.cycle(now=1000.0)

    tools = agent.tools()
    assert all(t.read_only is True for t in tools)
    by_name = {t.name: t for t in tools}
    for expected in ("agent_status", "agent_run_check", "outage_active", "outage_history", "outage_sources", "outage_watchlist"):
        assert expected in by_name
    assert by_name["outage_active"].fn()["active"] == []
    assert by_name["outage_history"].fn(hours=24)["history"] == []
    assert "statuspage" in by_name["outage_sources"].fn()["sources"]
    assert "watch_asns" in by_name["outage_watchlist"].fn()


def test_collector_exception_isolated(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    ob = _outbox(True)
    bad = FakeCollector("ioda", [RuntimeError("boom")])
    good = FakeCollector("statuspage", [SourceResult("statuspage", True, [Signal("statuspage", "svc:github", "GitHub", "g1", "confirmed", "error", "Git outage", "", 1000.0)], feed_ok=["github"])])
    agent = Agent(cfg, st, ob, [bad, good])
    agent.cycle(now=1000.0)
    assert ob.send.call_count == 1
    assert "GitHub" in ob.send.call_args[0][0].markdown()


def test_bulk_failed_statuspage_still_keeps_healthy_feed_signals(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    ob = _outbox(True)
    sig = Signal("statuspage", "svc:aws", "AWS", "a1", "confirmed", "error", "AWS outage", "", 1000.0)
    col = FakeCollector("statuspage", [
        SourceResult("statuspage", False, signals=[sig], error="10/19 failed", feed_ok=["aws"], feed_errors={"github": "502"}),
    ])
    agent = Agent(cfg, st, ob, [col])
    agent.cycle(now=1000.0)
    assert ob.send.call_count == 1
    assert "AWS" in ob.send.call_args[0][0].markdown()


def test_radar_auth_problem_clears_when_fixed_or_disabled(tmp_path):
    cfg = Config.from_env({"CLOUDFLARE_RADAR_TOKEN": "bad"})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    ob = _outbox(True)
    col_bad = FakeCollector("radar", [SourceResult("radar", False, error="HTTP 401")], auth_failed=True)
    agent = Agent(cfg, st, ob, [col_bad])
    agent.cycle(now=1000.0)
    assert "auth:radar" in st["problems"]

    # Token removed -> radar disabled -> auth:radar clears
    col_disabled = FakeCollector("radar", [SourceResult("radar", True, disabled=True)])
    agent2 = Agent(Config.from_env({}), st, ob, [col_disabled])
    agent2.cycle(now=1300.0)
    assert "auth:radar" not in st["problems"]
    assert "Resolved" in ob.send.call_args[0][0].title


def test_flush_releases_lock_during_http_and_backs_off_retries(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    lock_free_during_send = []
    sig = Signal("statuspage", "svc:github", "GitHub", "g1", "confirmed", "error", "Outage", "", 1000.0)
    col = FakeCollector("statuspage", [SourceResult("statuspage", True, [sig], feed_ok=["github"])])

    ob = MagicMock()
    agent = Agent(cfg, st, ob, [col])

    def probe_send(msg):
        import threading
        result = []
        def check():
            got = agent.lock.acquire(blocking=False)
            if got:
                agent.lock.release()
            result.append(got)
        t = threading.Thread(target=check)
        t.start()
        t.join()
        lock_free_during_send.append(result[0])
        return False

    ob.send.side_effect = probe_send
    agent.cycle(now=1000.0)
    assert lock_free_during_send == [True]
    assert ob.send.call_count == 1
    # 5 seconds later tick() must NOT hammer the failed webhook (backoff 60s)
    agent.tick(now=1005.0)
    assert ob.send.call_count == 1
    # 65 seconds later tick() retries once
    agent.tick(now=1065.0)
    assert ob.send.call_count == 2


def test_display_events_deduplicate_and_cap_at_500_across_restarts(tmp_path):
    state_file = str(tmp_path / "state.json")
    cfg = Config.from_env({"STATE_PATH": state_file})
    st = State(state_file)
    st["meta"]["initialized"] = True
    st.save()

    now = 5_000_000.0
    # 520 unique events on cycle 1 + 1 duplicate updated on cycle 2
    batch1 = [
        {"id": f"ev-{i}", "source": "ioda", "label": f"Net {i}", "summary": "drop", "started_at": now - (600 - i), "ongoing": True, "in_scope": False}
        for i in range(520)
    ]
    batch2 = [
        {"id": "ev-519", "source": "ioda", "label": "Net 519", "summary": "updated drop", "started_at": now - 81, "ongoing": True, "in_scope": False},
    ]
    col = FakeCollector("ioda", [
        SourceResult("ioda", True, signals=[], display={"events": batch1}),
        SourceResult("ioda", True, signals=[], display={"events": batch2}),
    ])
    agent = Agent(cfg, State(state_file), _outbox(True), [col])
    agent.cycle(now=now)
    agent.cycle(now=now + 300)

    # Reload state from disk to verify persistence, dedupe, and 500 cap
    reloaded = State(state_file)["meta"]["display_events"]
    assert len(reloaded) == 500
    ev519 = [e for e in reloaded if e["id"] == "ev-519"]
    assert len(ev519) == 1 and ev519[0]["summary"] == "updated drop"


def test_dashboard_snapshot_merges_all_four_sources_without_network(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    now = 5_000_000.0
    cols = [
        FakeCollector("statuspage", [SourceResult("statuspage", True, feed_ok=["cloudflare"], display={"feeds": [{"slug": "cloudflare", "label": "Cloudflare", "status": "ok", "incidents": []}]})]),
        FakeCollector("radar", [SourceResult("radar", True, display={"events": [{"id": "r1", "source": "radar", "country": "DE", "label": "DE", "summary": "Drop", "started_at": now - 100, "ongoing": True, "in_scope": False}], "traffic": {"24h": [{"t": now - 900, "v": 1.0}], "7d": []}})]),
        FakeCollector("ioda", [SourceResult("ioda", True, display={"events": [{"id": "i1", "source": "ioda", "country": "BR", "label": "Brazil", "summary": "Drop", "started_at": now - 200, "ongoing": True, "in_scope": True}]})]),
        FakeCollector("bluesky", [SourceResult("bluesky", True, display={"connected": True, "posts_seen": 500, "posts_per_min": 42.0, "targets": [{"target_key": "svc:aws", "label": "AWS", "current_authors": 2, "baseline_median": 1.0, "threshold": 15.0, "ratio": 2.0, "spiking": False, "series": [[now, 2]]}]})]),
    ]
    agent = Agent(cfg, st, _outbox(True), cols)
    agent.cycle(now=now)

    snap = agent.dashboard_snapshot(hours=24, now=now)
    assert len(snap["status_feeds"]) == 1
    assert len(snap["radar_traffic"]["24h"]) == 1
    assert snap["bluesky"]["posts_per_min"] == 42.0
    assert {e["id"] for e in snap["display_events"]} == {"r1", "i1"}
    assert "7922" in snap["watch_asns"]


def test_empty_ioda_poll_clears_prior_ongoing_display_events(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    now = 5_000_000.0
    col = FakeCollector("ioda", [
        SourceResult("ioda", True, signals=[], display={"events": [
            {"id": "ioda:country:BR:bgp", "source": "ioda", "label": "Brazil", "summary": "drop", "started_at": now - 100, "ongoing": True, "in_scope": False},
        ]}),
        SourceResult("ioda", True, signals=[], display={"events": []}),
    ])
    agent = Agent(cfg, st, _outbox(True), [col])
    agent.cycle(now=now)
    assert st["meta"]["display_events"][0]["ongoing"] is True
    agent.cycle(now=now + 300)
    assert st["meta"]["display_events"][0]["ongoing"] is False
    assert st["meta"]["display_events"][0]["ended_at"] == now + 300


def test_agent_country_detail_combines_sources_and_runs_radar_http_outside_lock(tmp_path):
    import threading

    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    now = 5_000_000.0
    lock_free: list[bool] = []

    class RadarWithCountry(FakeCollector):
        def __init__(self, agent_ref):
            super().__init__("radar", [SourceResult("radar", True, display={
                "events": [{"id": "r-us", "source": "radar", "country": "US", "label": "US", "summary": "US drop", "severity": "error", "started_at": now - 120, "ongoing": True, "in_scope": True, "url": "https://radar.cloudflare.com/us"}],
                "traffic": {"24h": [{"t": now - 900, "v": 1.0}], "7d": []},
                "top_locations": {
                    "US": {"name": "United States", "share": 42.1, "rank": 1},
                    "BH": {"name": "Bahrain", "share": 0.12, "rank": 88},
                },
            })])
            self._agent_ref = agent_ref

        def fetch_country_traffic(self, code: str, hours: int = 24, now: float | None = None):
            got = []
            def probe():
                ok = self._agent_ref[0].lock.acquire(blocking=False)
                if ok:
                    self._agent_ref[0].lock.release()
                got.append(ok)
            t = threading.Thread(target=probe)
            t.start()
            t.join()
            lock_free.append(got[0])
            return {"ok": True, "reason": "", "range": "24h" if hours <= 24 else "7d", "traffic": [{"t": 4_999_100.0, "v": 0.96}]}

    agent_ref: list[Agent] = []
    cols = [
        FakeCollector("statuspage", [SourceResult("statuspage", True, feed_ok=["aws"], display={
            "feeds": [{"slug": "aws", "label": "AWS", "status": "outage", "status_url": "https://health.aws.amazon.com/health/status", "checked_at": now, "incidents": [
                {"id": "aws-bh", "summary": "me-south-1 Bahrain connectivity", "url": "https://health.aws.amazon.com/health/status"},
            ]}],
        })]),
        RadarWithCountry(agent_ref),
        FakeCollector("ioda", [SourceResult("ioda", True, display={
            "events": [{"id": "i-us", "source": "ioda", "country": "US", "label": "United States", "summary": "IODA US alert", "severity": "error", "started_at": now - 60, "ongoing": True, "in_scope": True, "url": "https://ioda.inetintel.cc.gatech.edu/country/US"}],
        })]),
    ]
    agent = Agent(cfg, st, _outbox(True), cols)
    agent_ref.append(agent)
    agent.cycle(now=now)

    us = agent.country_detail("US", hours=24, now=now)
    assert lock_free == [True]
    assert us["code"] == "US"
    assert us["name"] == "United States"
    assert us["traffic_share"] == 42.1 and us["traffic_rank"] == 1
    assert us["traffic_ok"] is True and len(us["traffic"]) == 1
    assert {e["id"] for e in us["events"]} == {"r-us", "i-us"}
    assert us["links"]["radar"] == "https://radar.cloudflare.com/us"
    assert us["links"]["ioda"] == "https://ioda.inetintel.cc.gatech.edu/country/US"

    bh = agent.country_detail("BH", hours=24, now=now)
    assert bh["code"] == "BH" and bh["traffic_rank"] == 88
    assert any(e["source"] == "statuspage" and "Bahrain" in e["summary"] for e in bh["events"])


def test_country_detail_includes_us_isp_asn_bluesky_spikes_and_active_outages(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    now = 5_000_000.0
    sig = Signal("bluesky", "asn:7922", "Comcast", "bsky:asn:7922", "early", "warning", "Comcast spike", "", now)
    cols = [
        FakeCollector("bluesky", [SourceResult("bluesky", True, signals=[sig], display={
            "connected": True, "posts_seen": 500, "posts_per_min": 50.0,
            "targets": [{"target_key": "asn:7922", "label": "Comcast", "current_authors": 25, "baseline_median": 2.0, "threshold": 15.0, "ratio": 12.5, "spiking": True, "series": [[now, 25]]}],
        })]),
    ]
    agent = Agent(cfg, st, _outbox(True), cols)
    agent.cycle(now=now)
    us = agent.country_detail("US", hours=24, now=now)
    assert any(e["id"] == "bsky:asn:7922" for e in us["events"])
    assert any(a["target_key"] == "asn:7922" for a in us["active_outages"])


def test_agent_silently_prunes_out_of_scope_non_us_incidents_on_startup(tmp_path):
    state_file = str(tmp_path / "state.json")
    st = State(state_file)
    st["meta"]["initialized"] = True
    st["incidents"].update({
        "country:UA": {"target_key": "country:UA", "label": "Ukraine", "state": "confirmed", "opened_at": 1000.0},
        "region:FR-IDF": {"target_key": "region:FR-IDF", "label": "Paris", "state": "confirmed", "opened_at": 1000.0},
        "country:US": {"target_key": "country:US", "label": "United States", "state": "confirmed", "opened_at": 1000.0},
        "svc:aws": {"target_key": "svc:aws", "label": "AWS", "state": "confirmed", "opened_at": 1000.0},
    })
    st.save()

    ob = _outbox(True)
    agent = Agent(Config.from_env({"STATE_PATH": state_file}), State(state_file), ob, [])
    active_keys = {a["target_key"] for a in agent.correlator.active_outages()}
    assert active_keys == {"country:US", "svc:aws"}
    assert set(State(state_file)["incidents"]) == {"country:US", "svc:aws"}
    ob.send.assert_not_called()
