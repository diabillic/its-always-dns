"""Official status page collector: Statuspage v2, Google Cloud JSON, Azure RSS, and AWS public events."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse

import requests

from .config import Config
from .models import Signal, SourceResult

log = logging.getLogger("its_always_dns.status_pages")

USER_AGENT = "its-always-dns/1.0 (+https://github.com/diabillic/its-always-dns)"
IMPACT_RANK = {"none": 0, "maintenance": 0, "minor": 1, "major": 2, "critical": 3}

DEFAULT_FEEDS: list[dict[str, str]] = [
    {"slug": "cloudflare", "label": "Cloudflare", "kind": "statuspage", "url": "https://www.cloudflarestatus.com/api/v2/incidents/unresolved.json"},
    {"slug": "github", "label": "GitHub", "kind": "statuspage", "url": "https://www.githubstatus.com/api/v2/incidents/unresolved.json"},
    {"slug": "discord", "label": "Discord", "kind": "statuspage", "url": "https://discordstatus.com/api/v2/incidents/unresolved.json"},
    {"slug": "openai", "label": "OpenAI", "kind": "statuspage", "url": "https://status.openai.com/api/v2/summary.json"},
    {"slug": "anthropic", "label": "Anthropic", "kind": "statuspage", "url": "https://status.anthropic.com/api/v2/incidents/unresolved.json"},
    {"slug": "digitalocean", "label": "DigitalOcean", "kind": "statuspage", "url": "https://status.digitalocean.com/api/v2/incidents/unresolved.json"},
    {"slug": "akamai", "label": "Akamai/Linode", "kind": "statuspage", "url": "https://status.linode.com/api/v2/incidents/unresolved.json"},
    {"slug": "twilio", "label": "Twilio", "kind": "statuspage", "url": "https://status.twilio.com/api/v2/incidents/unresolved.json"},
    {"slug": "reddit", "label": "Reddit", "kind": "statuspage", "url": "https://www.redditstatus.com/api/v2/incidents/unresolved.json"},
    {"slug": "twitch", "label": "Twitch", "kind": "statuspage", "url": "https://status.twitch.tv/api/v2/incidents/unresolved.json"},
    {"slug": "zoom", "label": "Zoom", "kind": "statuspage", "url": "https://www.zoomstatus.com/api/v2/incidents/unresolved.json"},
    {"slug": "atlassian", "label": "Atlassian", "kind": "statuspage", "url": "https://status.atlassian.com/api/v2/incidents/unresolved.json"},
    {"slug": "npm", "label": "npm", "kind": "statuspage", "url": "https://status.npmjs.org/api/v2/incidents/unresolved.json"},
    {"slug": "pypi", "label": "PyPI", "kind": "statuspage", "url": "https://status.python.org/api/v2/incidents/unresolved.json"},
    {"slug": "vercel", "label": "Vercel", "kind": "statuspage", "url": "https://www.vercel-status.com/api/v2/incidents/unresolved.json"},
    {"slug": "slack", "label": "Slack", "kind": "slack", "url": "https://status.slack.com/api/v2.0.0/current"},
    {"slug": "gcp", "label": "Google Cloud", "kind": "gcp", "url": "https://status.cloud.google.com/incidents.json"},
    {"slug": "azure", "label": "Azure", "kind": "azure_rss", "url": "https://azurestatuscdn.azureedge.net/status/feed/"},
    {"slug": "aws", "label": "AWS", "kind": "aws", "url": "https://health.aws.amazon.com/public/currentevents"},
]


def _short_id(prefix: str, text: str) -> str:
    return f"{prefix}:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:12]}"


def parse_statuspage(slug: str, label: str, payload: Any, min_impact: str, now: float) -> list[Signal]:
    if not isinstance(payload, dict):
        raise ValueError("Invalid Statuspage v2 payload")
    incidents = payload.get("incidents")
    status_obj = payload.get("status")
    if incidents is None and not isinstance(status_obj, dict):
        raise ValueError("Invalid Statuspage v2 payload")
    if incidents is not None and not isinstance(incidents, list):
        raise ValueError("Invalid Statuspage v2 payload")
    floor = IMPACT_RANK.get(min_impact, 2)
    out: list[Signal] = []
    for inc in (incidents or []):
        if not isinstance(inc, dict):
            continue
        inc_status = str(inc.get("status") or "").lower()
        if inc.get("resolved_at") or inc_status in ("resolved", "postmortem", "completed"):
            continue
        impact = str(inc.get("impact") or "none").lower()
        if IMPACT_RANK.get(impact, 0) < floor:
            continue
        name = str(inc.get("name") or "Service outage").strip()
        inc_id = str(inc.get("id") or _short_id(slug, name))
        url = str(inc.get("shortlink") or "").strip()
        out.append(Signal(
            source="statuspage",
            target_key=f"svc:{slug}",
            label=label,
            external_id=inc_id,
            kind="confirmed",
            severity="error",
            summary=f"{name} ({impact})",
            url=url,
            observed_at=now,
        ))
    # Some Statuspage v2 summary endpoints (e.g. incident.io) omit `incidents` and report overall `status.indicator`
    if not out and incidents is None and isinstance(status_obj, dict):
        ind = str(status_obj.get("indicator") or "none").lower()
        if IMPACT_RANK.get(ind, 0) >= floor:
            desc = str(status_obj.get("description") or f"{label} outage").strip()
            page = payload.get("page") if isinstance(payload.get("page"), dict) else {}
            url = str(page.get("url") or "").strip()
            out.append(Signal(
                source="statuspage",
                target_key=f"svc:{slug}",
                label=label,
                external_id=_short_id(slug, f"{ind}:{desc}"),
                kind="confirmed",
                severity="error",
                summary=f"{desc} ({ind})",
                url=url,
                observed_at=now,
            ))
    return out


def parse_gcp(payload: Any, now: float) -> list[Signal]:
    if not isinstance(payload, list):
        raise ValueError("Invalid GCP incidents payload")
    out: list[Signal] = []
    for inc in payload:
        if not isinstance(inc, dict) or inc.get("end"):
            continue
        sev = str(inc.get("severity") or "").lower()
        impact = str(inc.get("status_impact") or "").upper()
        if sev != "high" and impact != "SERVICE_OUTAGE":
            continue
        desc = str(inc.get("external_desc") or "Google Cloud outage").strip()
        inc_id = str(inc.get("id") or _short_id("gcp", desc))
        uri = str(inc.get("uri") or "").strip().lstrip("/")
        url = f"https://status.cloud.google.com/{uri}" if uri else "https://status.cloud.google.com/"
        out.append(Signal(
            source="statuspage",
            target_key="svc:gcp",
            label="Google Cloud",
            external_id=inc_id,
            kind="confirmed",
            severity="error",
            summary=desc,
            url=url,
            observed_at=now,
        ))
    return out


_AZURE_INACTIVE_RE = re.compile(r"\b(resolved|mitigated|recovered|post-?mortem|informational)\b", re.IGNORECASE)


def parse_azure_rss(xml_text: str, now: float) -> list[Signal]:
    root = ET.fromstring(xml_text)
    channel = root.find("channel")
    if channel is None:
        raise ValueError("Invalid RSS payload (missing channel)")
    out: list[Signal] = []
    for item in channel.findall("item"):
        title = (item.findtext("title") or "").strip()
        if not title or _AZURE_INACTIVE_RE.search(title):
            continue
        desc = (item.findtext("description") or "").strip()
        if desc and re.match(r"^(?:<[^>]+>\s*)*(resolved|mitigated|recovered)\b", desc, re.IGNORECASE):
            continue
        pub_raw = (item.findtext("pubDate") or "").strip()
        if pub_raw:
            try:
                pub_ts = parsedate_to_datetime(pub_raw).timestamp()
                if now - pub_ts > 48 * 3600:
                    continue
            except (TypeError, ValueError):
                pass
        guid = (item.findtext("guid") or "").strip() or _short_id("azure", title)
        link = (item.findtext("link") or "").strip() or "https://azure.status.microsoft/en-us/status"
        out.append(Signal(
            source="statuspage",
            target_key="svc:azure",
            label="Azure",
            external_id=guid,
            kind="confirmed",
            severity="error",
            summary=title,
            url=link,
            observed_at=now,
        ))
    return out


def parse_aws_events(raw_bytes: bytes, now: float) -> list[Signal]:
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw_bytes.decode("utf-16")
    else:
        text = raw_bytes.decode("utf-8-sig")
    text = text.strip()
    if not text:
        return []
    payload = json.loads(text)
    if not isinstance(payload, list):
        raise ValueError("Invalid AWS currentevents payload")
    out: list[Signal] = []
    for ev in payload:
        if not isinstance(ev, dict):
            continue
        raw_status = ev.get("status")
        if raw_status is None:
            continue
        status = str(raw_status).strip()
        # AWS status 0/1 = informational/resolved in currentevents; 2/3 = active disruption/outage
        if status not in ("2", "3"):
            continue
        service = str(ev.get("service_name") or ev.get("service") or "AWS").strip()
        region = str(ev.get("region_name") or "").strip()
        summary = str(ev.get("summary") or "Service disruption").strip()
        head = f"{service} ({region})" if region else service
        ev_id = str(ev.get("arn") or ev.get("id") or _short_id("aws", f"{head}:{summary}:{ev.get('date', '')}"))
        out.append(Signal(
            source="statuspage",
            target_key="svc:aws",
            label="AWS",
            external_id=ev_id,
            kind="confirmed",
            severity="error",
            summary=f"{head}: {summary}",
            url="https://health.aws.amazon.com/health/status",
            observed_at=now,
        ))
    return out


def parse_slack(payload: Any, now: float) -> list[Signal]:
    if not isinstance(payload, dict):
        raise ValueError("Invalid Slack status payload")
    incidents = payload.get("active_incidents")
    if not isinstance(incidents, list):
        return []
    out: list[Signal] = []
    for inc in incidents:
        if not isinstance(inc, dict):
            continue
        inc_type = str(inc.get("type") or "").lower()
        if inc_type not in ("outage", "incident"):
            continue
        title = str(inc.get("title") or "Slack outage").strip()
        inc_id = str(inc.get("id") or _short_id("slack", title))
        url = str(inc.get("url") or "https://status.slack.com/").strip()
        out.append(Signal(
            source="statuspage",
            target_key="svc:slack",
            label="Slack",
            external_id=inc_id,
            kind="confirmed",
            severity="error",
            summary=f"{title} ({inc_type})",
            url=url,
            observed_at=now,
        ))
    return out


def _human_status_url(feed_kind: str, feed_url: str) -> str:
    if feed_kind == "aws":
        return "https://health.aws.amazon.com/health/status"
    if feed_kind == "azure_rss":
        return "https://azure.status.microsoft/en-us/status"
    if feed_kind == "gcp":
        return "https://status.cloud.google.com/"
    if feed_kind == "slack":
        return "https://status.slack.com/"
    parsed = urlparse(feed_url)
    return f"{parsed.scheme}://{parsed.netloc}/" if parsed.scheme and parsed.netloc else feed_url


class StatusPagesCollector:
    name = "statuspage"

    def __init__(self, cfg: Config, session: requests.Session | None = None):
        self.cfg = cfg
        self.session = session or requests.Session()
        self._etag: dict[str, str] = {}
        self._last_modified: dict[str, str] = {}
        self._cached_signals: dict[str, list[Signal]] = {}

    def watchlist(self) -> list[dict[str, str]]:
        feeds = [dict(f) for f in DEFAULT_FEEDS if f["slug"] not in self.cfg.status_disable]
        existing = {f["slug"] for f in feeds}
        for slug, url in sorted(self.cfg.status_extra_urls.items()):
            if slug in self.cfg.status_disable or slug in existing:
                continue
            feeds.append({"slug": slug, "label": slug.title(), "kind": "statuspage", "url": url})
        return feeds

    def poll(self, now: float | None = None) -> SourceResult:
        now = time.time() if now is None else now
        feeds = self.watchlist()
        signals: list[Signal] = []
        feed_errors: dict[str, str] = {}
        feed_ok: list[str] = []
        display_feeds: list[dict[str, Any]] = []

        for feed in feeds:
            slug, label, kind, url = feed["slug"], feed["label"], feed["kind"], feed["url"]
            status_url = _human_status_url(kind, url)
            headers = {"User-Agent": USER_AGENT, "Accept": "application/json, application/xml, text/xml;q=0.9"}
            if url in self._etag:
                headers["If-None-Match"] = self._etag[url]
            if url in self._last_modified:
                headers["If-Modified-Since"] = self._last_modified[url]
            t0 = time.monotonic()
            try:
                resp = self.session.get(url, headers=headers, timeout=15)
                latency_ms = round((time.monotonic() - t0) * 1000)
                if resp.status_code == 304:
                    cached = self._cached_signals.get(slug, [])
                    for s in cached:
                        s.observed_at = now
                    signals.extend(cached)
                    feed_ok.append(slug)
                    display_feeds.append({
                        "slug": slug,
                        "label": label,
                        "kind": kind,
                        "status": "outage" if cached else "ok",
                        "status_url": status_url,
                        "latency_ms": latency_ms,
                        "checked_at": now,
                        "error": "",
                        "incidents": [{"id": s.external_id, "summary": s.summary, "url": s.url or status_url} for s in cached],
                    })
                    continue
                if resp.status_code >= 400:
                    raise ValueError(f"HTTP {resp.status_code}")
                parsed = self._parse_feed(slug, label, kind, resp, now)
                if resp.headers.get("ETag"):
                    self._etag[url] = resp.headers["ETag"]
                if resp.headers.get("Last-Modified"):
                    self._last_modified[url] = resp.headers["Last-Modified"]
                self._cached_signals[slug] = parsed
                signals.extend(parsed)
                feed_ok.append(slug)
                display_feeds.append({
                    "slug": slug,
                    "label": label,
                    "kind": kind,
                    "status": "outage" if parsed else "ok",
                    "status_url": status_url,
                    "latency_ms": latency_ms,
                    "checked_at": now,
                    "error": "",
                    "incidents": [{"id": s.external_id, "summary": s.summary, "url": s.url or status_url} for s in parsed],
                })
            except Exception as exc:
                latency_ms = round((time.monotonic() - t0) * 1000)
                msg = f"{type(exc).__name__}: {exc}"
                log.warning("Status feed %s failed: %s", slug, msg)
                feed_errors[slug] = msg
                display_feeds.append({
                    "slug": slug,
                    "label": label,
                    "kind": kind,
                    "status": "error",
                    "status_url": status_url,
                    "latency_ms": latency_ms,
                    "checked_at": now,
                    "error": msg,
                    "incidents": [],
                })

        total = len(feeds)
        bulk_failed = total > 0 and len(feed_errors) * 2 >= total
        error = f"{len(feed_errors)}/{total} status feeds failed" if bulk_failed else ""
        return SourceResult(
            source=self.name,
            ok=not bulk_failed,
            signals=signals,
            error=error,
            feed_errors=feed_errors,
            feed_ok=feed_ok,
            items_checked=total,
            display={"feeds": display_feeds},
        )

    def _parse_feed(self, slug: str, label: str, kind: str, resp: requests.Response, now: float) -> list[Signal]:
        if kind == "statuspage":
            return parse_statuspage(slug, label, resp.json(), self.cfg.status_min_impact, now)
        if kind == "gcp":
            return parse_gcp(resp.json(), now)
        if kind == "azure_rss":
            return parse_azure_rss(resp.text, now)
        if kind == "aws":
            return parse_aws_events(resp.content, now)
        if kind == "slack":
            return parse_slack(resp.json(), now)
        raise ValueError(f"Unknown feed kind: {kind}")
