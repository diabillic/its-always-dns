"""Entry point: python -m its_always_dns [check]

Monitors official status pages, Cloudflare Radar, Georgia Tech IODA v2, and Bluesky crowd spikes
for emerging major outages and sends correlated Discord alerts.
`check` polls every enabled source once and prints a summary without saving state or sending alerts.
"""

from __future__ import annotations

import logging
import os
import sys

from . import health
from .agent import AVATAR, Agent
from .bluesky import BlueskyCollector
from .bus import Approvals, Runtime, serve_mcp
from .config import Config
from .dashboard import serve_dashboard
from .ioda import IodaCollector
from .notice import Outbox
from .radar import RadarCollector
from .state import State
from .status_pages import StatusPagesCollector

log = logging.getLogger("its_always_dns")


def _revision() -> str:
    try:
        with open(os.path.join(os.path.dirname(__file__), "..", "REVISION"), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return "dev"


def _build_collectors(cfg: Config, state: State, start_streams: bool = True) -> list:
    return [
        StatusPagesCollector(cfg),
        RadarCollector(cfg),
        IodaCollector(cfg),
        BlueskyCollector(cfg, state, start_stream=start_streams),
    ]


def show(cfg: Config) -> None:
    """Dry-run probe: poll each collector once and print what responded without saving or sending."""
    state = State(os.devnull)
    collectors = _build_collectors(cfg, state, start_streams=False)
    for col in collectors:
        res = col.probe() if hasattr(col, "probe") else col.poll()
        status = "disabled" if res.disabled else ("ok" if res.ok else f"ERROR: {res.error}")
        extra = ""
        if res.feed_ok or res.feed_errors:
            extra = f" ({len(res.feed_ok)} feeds ok, {len(res.feed_errors)} failed)"
        print(f"[{res.source:10}] {status}{extra} — {len(res.signals)} signal(s), {res.items_checked} checked")
        for slug, err in sorted(res.feed_errors.items()):
            print(f"    ! feed {slug}: {err}")
        for sig in res.signals:
            print(f"    * [{sig.kind}] {sig.label} ({sig.target_key}): {sig.summary}")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    cfg = Config.from_env()
    if sys.argv[1:] == ["check"]:
        show(cfg)
        return

    health.reset()
    state = State(cfg.state_path)
    runtime = Runtime("its-always-dns", revision=_revision())
    collectors = _build_collectors(cfg, state)
    agent = Agent(cfg, state, Outbox(cfg.notify_urls, avatar=AVATAR), collectors, runtime=runtime)

    if cfg.bus_token and cfg.bus_port:
        approvals = Approvals("its-always-dns", [], mode="code")
        serve_mcp("0.0.0.0", cfg.bus_port, cfg.bus_token, agent.tools(), "its-always-dns", approvals)
        health.endpoint("agent bus", f"http://127.0.0.1:{cfg.bus_port}/health")

    if cfg.dashboard_port:
        serve_dashboard("0.0.0.0", cfg.dashboard_port, agent, password=cfg.dashboard_password)
        health.endpoint("dashboard", f"http://127.0.0.1:{cfg.dashboard_port}/health")

    log.info(
        "Starting It's always DNS: poll=%ds, radar=%s, bus=%s, dashboard=%s, asns=%d",
        cfg.poll_seconds,
        "enabled" if cfg.radar_token else "disabled",
        bool(cfg.bus_token and cfg.bus_port),
        cfg.dashboard_port or "disabled",
        len(cfg.watch_asns),
    )
    agent.run()


if __name__ == "__main__":
    main()
