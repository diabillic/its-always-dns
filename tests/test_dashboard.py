from __future__ import annotations

import base64
import io
import json
from unittest.mock import MagicMock

from its_always_dns.agent import Agent
from its_always_dns.config import Config
from its_always_dns.dashboard import CSP, make_handler
from its_always_dns.models import Signal, SourceResult
from its_always_dns.state import State


def _make_agent(tmp_path):
    cfg = Config.from_env({})
    st = State(str(tmp_path / "state.json"))
    st["meta"]["initialized"] = True
    now = 5_000_000.0
    sig_aws = Signal("statuspage", "svc:aws", "AWS", "aws-1", "confirmed", "error", "EC2 disruption", "https://health.aws.amazon.com/health/status", now)

    class StaticCol:
        def __init__(self, name, res):
            self.name = name
            self._res = res
        def poll(self, now=None):
            return self._res

    cols = [
        StaticCol("statuspage", SourceResult(
            "statuspage", True, signals=[sig_aws], feed_ok=["aws", "cloudflare"],
            display={"feeds": [
                {"slug": "aws", "label": "AWS", "kind": "aws", "status": "outage", "status_url": "https://health.aws.amazon.com/health/status", "latency_ms": 120, "checked_at": now, "error": "", "incidents": [{"id": "aws-1", "summary": "EC2 disruption", "url": "https://health.aws.amazon.com/health/status"}]},
                {"slug": "cloudflare", "label": "Cloudflare", "kind": "statuspage", "status": "ok", "status_url": "https://www.cloudflarestatus.com/", "latency_ms": 45, "checked_at": now, "error": "", "incidents": []},
            ]},
        )),
        StaticCol("radar", SourceResult(
            "radar", True, signals=[],
            display={
                "events": [{"id": "r1", "source": "radar", "event_type": "outage", "status": "ongoing", "severity": "error", "ongoing": True, "in_scope": False, "label": "DE", "summary": "Germany drop", "country": "DE", "asn": None, "started_at": now - 600, "ended_at": None, "url": "https://radar.cloudflare.com/outage-center"}],
                "traffic": {"24h": [{"t": now - 1800, "v": 0.92}, {"t": now - 900, "v": 1.0}], "7d": [{"t": now - 86400, "v": 0.88}]},
            },
        )),
        StaticCol("ioda", SourceResult(
            "ioda", True, signals=[],
            display={"events": [{"id": "i1", "source": "ioda", "event_type": "country", "level": "critical", "severity": "error", "ongoing": True, "in_scope": True, "entity_type": "country", "code": "BR", "country": "BR", "asn": None, "label": "Brazil", "summary": "IODA critical country drop (bgp)", "datasource": "bgp", "started_at": now - 300, "ended_at": None, "url": "https://ioda.inetintel.cc.gatech.edu/country/BR"}]},
        )),
        StaticCol("bluesky", SourceResult(
            "bluesky", True, signals=[],
            display={"connected": True, "posts_seen": 1200, "posts_per_min": 88.5, "warmup_polls": 6, "warmup_required": 6, "window_minutes": 15, "targets": [
                {"target_key": "svc:cloudflare", "label": "Cloudflare", "current_authors": 3, "baseline_median": 2.0, "threshold": 15.0, "ratio": 1.5, "spiking": False, "series": [[now - 300, 2], [now, 3]]},
            ]},
        )),
    ]
    ob = MagicMock()
    ob.send.return_value = True
    agent = Agent(cfg, st, ob, cols)
    agent.cycle(now=now)
    return agent


def _request(agent: Agent, path: str, password: str = "", auth: str | None = None, web_dir: str | None = None):
    handler_cls = make_handler(agent, password=password, web_dir=web_dir)
    req_lines = [f"GET {path} HTTP/1.1", "Host: test"]
    if auth:
        req_lines.append(f"Authorization: {auth}")
    raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")

    class FakeSocket:
        def __init__(self, data: bytes):
            self._r = io.BytesIO(data)
            self._w = io.BytesIO()
        def makefile(self, mode: str, *args, **kwargs):
            return self._r if "r" in mode else self._w
        def sendall(self, data: bytes) -> None:
            self._w.write(data)
        def settimeout(self, t) -> None:
            pass
        def close(self) -> None:
            pass

    sock = FakeSocket(raw_req)
    handler_cls(sock, ("127.0.0.1", 12345), MagicMock())
    raw_resp = sock._w.getvalue()
    head, _, body = raw_resp.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    hdrs: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip()] = v.strip()
    return status, hdrs, body


def test_dashboard_health_open_and_basic_auth_guards_routes(tmp_path):
    agent = _make_agent(tmp_path)
    st, _, body = _request(agent, "/health", password="secret-pass")
    assert st == 200 and json.loads(body)["ok"] is True

    for path in ("/api/overview", "/api/map", "/api/timeline"):
        st, hdrs, _ = _request(agent, path, password="secret-pass")
        assert st == 401
        assert "Basic" in hdrs.get("WWW-Authenticate", "")

    good_auth = "Basic " + base64.b64encode(b"bill:secret-pass").decode("ascii")
    st, _, _ = _request(agent, "/api/overview", password="secret-pass", auth=good_auth)
    assert st == 200


def test_dashboard_sets_strict_csp_and_security_headers(tmp_path):
    agent = _make_agent(tmp_path)
    st, hdrs, _ = _request(agent, "/api/overview")
    assert st == 200
    assert hdrs.get("Content-Security-Policy") == CSP
    assert hdrs.get("X-Content-Type-Options") == "nosniff"
    assert hdrs.get("Referrer-Policy") == "no-referrer"


def test_dashboard_overview_map_and_timeline_api_shapes(tmp_path):
    agent = _make_agent(tmp_path)
    st, _, body = _request(agent, "/api/overview?hours=24")
    assert st == 200
    ov = json.loads(body)
    assert ov["kpis"]["active_confirmed"] == 1
    assert len(ov["status_feeds"]) == 2
    assert ov["bluesky"]["posts_per_min"] == 88.5
    assert "7922" in ov["watch_asns"]

    st, _, body = _request(agent, "/api/map?hours=24")
    assert st == 200
    mp = json.loads(body)
    sources = {p["source"] for p in mp["points"]}
    assert {"radar", "ioda", "statuspage"}.issubset(sources)
    assert mp["counts"]["radar"] >= 1 and mp["counts"]["ioda"] >= 1
    assert len(mp["feed"]) >= 3

    st, _, body = _request(agent, "/api/timeline?hours=168")
    assert st == 200
    tl = json.loads(body)
    assert len(tl["traffic"]) == 1  # 7d series chosen for hours=168
    assert len(tl["bars"]) >= 3
    assert len(tl["events"]) >= 2


def test_dashboard_404_and_invalid_hours_clamped(tmp_path):
    agent = _make_agent(tmp_path)
    st, _, _ = _request(agent, "/does-not-exist")
    assert st == 404
    st, _, body = _request(agent, "/api/overview?hours=99999")
    assert st == 200 and json.loads(body)["hours"] == 720
    st, _, body = _request(agent, "/api/overview?hours=abc")
    assert st == 200 and json.loads(body)["hours"] == 24


def test_dashboard_serves_all_static_assets_and_js_has_no_innerhtml(tmp_path):
    agent = _make_agent(tmp_path)
    expected = {
        "/": "text/html",
        "/app.css": "text/css",
        "/app.js": "text/javascript",
        "/world.json": "application/json",
        "/flags.woff2": "font/woff2",
        "/favicon.svg": "image/svg+xml",
    }
    js_text = ""
    for path, prefix in expected.items():
        st, hdrs, body = _request(agent, path)
        assert st == 200, f"{path} returned {st}"
        assert hdrs.get("Content-Type", "").startswith(prefix)
        assert len(body) > 20
        if path == "/app.js":
            js_text = body.decode("utf-8")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert forbidden not in js_text
    assert "(d.points || d.feed || []).filter" in js_text
