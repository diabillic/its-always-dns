from __future__ import annotations

import json

from its_always_dns.bluesky import BlueskyCollector, DEFAULT_RULES, extract_safe_terms
from its_always_dns.config import Config
from its_always_dns.state import State


def _jetstream_msg(did: str, ts: float, text: str) -> str:
    return json.dumps({
        "did": did,
        "time_us": int(ts * 1_000_000),
        "kind": "commit",
        "commit": {
            "operation": "create",
            "collection": "app.bsky.feed.post",
            "record": {"text": text},
        },
    })


def test_jetstream_matches_targets_and_ignores_unrelated_posts(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    col = BlueskyCollector(cfg, st, start_stream=False)
    now = 10000.0
    assert col.ingest_message(_jetstream_msg("did:plc:1", now - 10, "Having great coffee today!"), now=now) == 0
    assert col.ingest_message(_jetstream_msg("did:plc:2", now - 10, "Is Cloudflare down? Getting 502 error"), now=now) == 1
    assert len(DEFAULT_RULES) >= 10


def test_bluesky_warmup_suppresses_early_spikes(tmp_path):
    cfg = Config.from_env({"BLUESKY_WARMUP_POLLS": "6", "BLUESKY_MIN_AUTHORS": "15"})
    st = State(str(tmp_path / "state.json"))
    col = BlueskyCollector(cfg, st, start_stream=False)
    col._connected_once = True
    now = 100000.0

    for i in range(5):
        t = now + i * 300
        for u in range(40):
            col.ingest_message(_jetstream_msg(f"did:plc:u{u}", t - 30, "cloudflare outage 5xx error"), now=t)
        res = col.poll(now=t)
        assert res.ok is True and res.signals == []

    # Reset cloudflare baseline to normal low median (2) so 6th poll triggers cleanly
    t6 = now + 5 * 300
    st["baselines"]["svc:cloudflare"] = [[t6 - 1800, 2], [t6 - 1500, 2], [t6 - 1200, 2], [t6 - 900, 2], [t6 - 600, 2]]
    for u in range(20):
        col.ingest_message(_jetstream_msg(f"did:plc:hit{u}", t6 - 30, "cloudflare down 502 outage"), now=t6)
    res6 = col.poll(now=t6)
    assert len(res6.signals) == 1
    assert res6.signals[0].target_key == "svc:cloudflare"
    assert res6.signals[0].kind == "early"


def test_bluesky_spike_threshold_math(tmp_path):
    cfg = Config.from_env({"BLUESKY_WARMUP_POLLS": "2", "BLUESKY_MIN_AUTHORS": "15", "BLUESKY_SPIKE_RATIO": "4.0"})
    st = State(str(tmp_path / "state.json"))
    now = 200000.0
    st["baselines"]["__polls__"] = 10
    st["baselines"]["svc:discord"] = [[now - 900, 3], [now - 600, 3], [now - 300, 3]]

    def run_with_count(n: int, ts: float):
        col = BlueskyCollector(cfg, st, start_stream=False)
        col._connected_once = True
        for i in range(n):
            col.ingest_message(_jetstream_msg(f"did:plc:d{i}", ts - 30, "discord login voice outage down"), now=ts)
        return col.poll(now=ts)

    assert run_with_count(14, now).signals == []
    r_hit = run_with_count(15, now + 300)
    assert len(r_hit.signals) == 1 and r_hit.signals[0].target_key == "svc:discord"

    st["baselines"]["svc:discord"] = [[now - 900, 6], [now - 600, 6], [now - 300, 6]]
    assert run_with_count(20, now + 600).signals == []
    r_hit2 = run_with_count(24, now + 900)
    assert len(r_hit2.signals) == 1


def test_bluesky_bot_flood_counts_distinct_authors_only(tmp_path):
    cfg = Config.from_env({"BLUESKY_WARMUP_POLLS": "1", "BLUESKY_MIN_AUTHORS": "15"})
    st = State(str(tmp_path / "state.json"))
    now = 300000.0
    st["baselines"]["__polls__"] = 10
    st["baselines"]["svc:aws"] = [[now - 600, 1], [now - 300, 1]]

    col = BlueskyCollector(cfg, st, start_stream=False)
    col._connected_once = True
    for i in range(50):
        col.ingest_message(_jetstream_msg("did:plc:bot1", now - i, "aws outage down error"), now=now)
    res = col.poll(now=now)
    assert res.signals == []


def test_bluesky_strips_handles_urls_and_verbatim_text():
    terms = extract_safe_terms([
        "Hey @alice.bsky.social check https://evil.example/pwned login error outage did:plc:abc123",
        "Voice and login broken! @bob.bsky.social https://foo.bar/baz outage timeout",
    ])
    joined = " ".join(terms)
    assert "@" not in joined
    assert "http" not in joined
    assert "did:" not in joined
    assert "alice" not in joined
    assert "outage" in terms and "login" in terms


def test_bluesky_prunes_baselines_older_than_7_days(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    now = 1_000_000.0
    st["baselines"]["svc:github"] = [[now - 8 * 86400, 5], [now - 1000, 2]]
    col = BlueskyCollector(cfg, st, start_stream=False)
    col._connected_once = True
    col.poll(now=now)
    timestamps = [entry[0] for entry in st["baselines"]["svc:github"]]
    assert all(ts >= now - 7 * 86400 for ts in timestamps)


def test_bluesky_reports_disconnected_stream_error(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    col = BlueskyCollector(cfg, st, start_stream=False)
    col._last_error = "Connection refused"
    res = col.poll(now=10000.0)
    assert res.ok is False
    assert "Connection refused" in res.error


def test_bluesky_display_includes_posts_per_min_and_sparklines(tmp_path):
    cfg = Config.from_env({"BLUESKY_WARMUP_POLLS": "2", "BLUESKY_MIN_AUTHORS": "15"})
    st = State(str(tmp_path / "state.json"))
    now = 500000.0
    st["baselines"]["__polls__"] = 5
    st["baselines"]["svc:aws"] = [[now - 600, 2], [now - 300, 3]]
    col = BlueskyCollector(cfg, st, start_stream=False)
    col._connected_once = True
    for i in range(10):
        col.ingest_message(_jetstream_msg(f"did:plc:u{i}", now - 30, "hello world" if i < 6 else "aws outage down"), now=now)
    res = col.poll(now=now)
    disp = res.display
    assert disp["connected"] is True
    assert disp["posts_seen"] == 10
    assert disp["posts_per_min"] > 0
    by_key = {t["target_key"]: t for t in disp["targets"]}
    assert by_key["svc:aws"]["current_authors"] == 4
    assert by_key["svc:aws"]["baseline_median"] == 2.5
    assert len(by_key["svc:aws"]["series"]) >= 3
