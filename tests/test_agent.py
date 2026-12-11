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
