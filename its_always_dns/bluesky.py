"""Bluesky Jetstream crowd-spike detector: keyless real-time firehose -> distinct-author rolling baseline."""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import socket
import ssl
import statistics
import struct
import threading
import time
from collections import Counter, deque
from typing import Any
from urllib.parse import quote, urlparse

from .config import Config
from .models import Signal, SourceResult
from .state import State

log = logging.getLogger("its_always_dns.bluesky")

JETSTREAM_URL = "wss://jetstream2.us-east.bsky.network/subscribe?wantedCollections=app.bsky.feed.post"
BASELINE_RETENTION_SECONDS = 7 * 86400

# Ultra-fast pre-filter on raw lowercase Jetstream JSON text before calling json.loads()
_PREFILTER = ("down", "outage", "502", "503", "504", "5xx", "offline", "unreachable")
_OUTAGE_WORD_RE = re.compile(r"\b(down|outage|502|503|504|5xx|offline|unreachable|broken|crashed)\b", re.IGNORECASE)

DEFAULT_RULES: list[dict[str, Any]] = [
    {"target_key": "svc:aws", "label": "AWS", "pattern": re.compile(r"\b(aws|amazon web services)\b", re.I)},
    {"target_key": "svc:azure", "label": "Azure", "pattern": re.compile(r"\b(azure|microsoft azure)\b", re.I)},
    {"target_key": "svc:cloudflare", "label": "Cloudflare", "pattern": re.compile(r"\bcloudflare\b", re.I)},
    {"target_key": "svc:github", "label": "GitHub", "pattern": re.compile(r"\bgithub\b", re.I)},
    {"target_key": "svc:discord", "label": "Discord", "pattern": re.compile(r"\bdiscord\b", re.I)},
    {"target_key": "svc:openai", "label": "OpenAI", "pattern": re.compile(r"\b(openai|chatgpt)\b", re.I)},
    {"target_key": "svc:anthropic", "label": "Anthropic", "pattern": re.compile(r"\b(anthropic|claude\.ai)\b", re.I)},
    {"target_key": "svc:m365", "label": "Microsoft 365", "pattern": re.compile(r"\b(microsoft 365|office 365|m365|outlook|ms teams)\b", re.I)},
    {"target_key": "svc:slack", "label": "Slack", "pattern": re.compile(r"\bslack\b", re.I)},
    {"target_key": "asn:7922", "label": "Comcast (AS7922)", "pattern": re.compile(r"\b(xfinity|comcast)\b", re.I)},
    {"target_key": "asn:7018", "label": "AT&T (AS7018)", "pattern": re.compile(r"\b(at&t|att fiber|att internet)\b", re.I)},
    {"target_key": "asn:701", "label": "Verizon (AS701)", "pattern": re.compile(r"\b(verizon|fios)\b", re.I)},
    {"target_key": "asn:20115", "label": "Charter/Spectrum (AS20115)", "pattern": re.compile(r"\bspectrum\b", re.I)},
    {"target_key": "broad:internet", "label": "Widespread Internet", "pattern": re.compile(r"\b(major outage|internet outage|internet is down|half the internet)\b", re.I)},
]

# Explicit allowlist of technical/outage words: prevents raw handles, URLs, PII, or profanity leaking to Discord.
SAFE_TERMS: frozenset[str] = frozenset({
    "outage", "down", "error", "errors", "5xx", "500", "502", "503", "504",
    "timeout", "timeouts", "login", "signin", "auth", "voice", "api", "dns",
    "offline", "unreachable", "loading", "slow", "broken", "network", "internet",
    "service", "server", "servers", "connection", "ssl", "tls", "bgp", "routing",
    "latency", "crashed", "failing", "disruption", "blackout", "gateway", "dropped",
    "degraded", "chat", "app", "website", "portal", "email", "cloud", "fiber",
    "cellular", "wifi", "mobile", "billing", "payments", "streaming", "upload",
})

_STRIP_URL_HANDLE = re.compile(r"https?://\S+|@\S+|did:[a-z0-9:._-]+", re.IGNORECASE)
_WORD_RE = re.compile(r"[a-z0-9]{2,20}")


def extract_safe_terms(texts: list[str], limit: int = 4) -> list[str]:
    """Extract top safe technical/outage terms without ever surfacing handles, URLs, or verbatim text."""
    counts: Counter[str] = Counter()
    for text in texts:
        cleaned = _STRIP_URL_HANDLE.sub(" ", text or "").lower()
        for word in set(_WORD_RE.findall(cleaned)):
            if word in SAFE_TERMS:
                counts[word] += 1
    return [term for term, _ in counts.most_common(limit)]


def _recv_exact(sock: ssl.SSLSocket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("WebSocket closed")
        buf.extend(chunk)
    return bytes(buf)


def _send_pong(sock: ssl.SSLSocket, payload: bytes) -> None:
    mask = os.urandom(4)
    header = bytearray([0x8A])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _ws_connect(url: str, timeout: float = 15.0) -> ssl.SSLSocket:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "wss" else 80)
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    raw_sock = socket.create_connection((host, port), timeout=timeout)
    sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host)
    sock.settimeout(timeout)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(req.encode("ascii"))
    header_buf = bytearray()
    while b"\r\n\r\n" not in header_buf:
        chunk = sock.recv(1)
        if not chunk:
            sock.close()
            raise ConnectionError("WebSocket handshake closed early")
        header_buf.extend(chunk)
        if len(header_buf) > 8192:
            sock.close()
            raise ConnectionError("WebSocket handshake header too large")
    status_line = header_buf.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    if " 101 " not in status_line:
        sock.close()
        raise ConnectionError(f"WebSocket handshake rejected: {status_line}")
    return sock


def _ws_read_text(sock: ssl.SSLSocket) -> str | None:
    """Read one WebSocket frame; handles ping/pong and fragmented text frames."""
    fragments: list[bytes] = []
    while True:
        hdr = _recv_exact(sock, 2)
        fin = (hdr[0] & 0x80) != 0
        opcode = hdr[0] & 0x0F
        masked = (hdr[1] & 0x80) != 0
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", _recv_exact(sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", _recv_exact(sock, 8))[0]
        mask = _recv_exact(sock, 4) if masked else b""
        payload = _recv_exact(sock, length) if length else b""
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))

        if opcode == 0x8:  # close
            raise EOFError("WebSocket closed by peer")
        if opcode == 0x9:  # ping
            _send_pong(sock, payload)
            continue
        if opcode == 0xA:  # pong
            continue
        if opcode in (0x1, 0x0):  # text or continuation
            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8", errors="replace")
        elif fin:
            return None


class BlueskyCollector:
    name = "bluesky"

    def __init__(self, cfg: Config, state: State, start_stream: bool = True, jetstream_url: str = JETSTREAM_URL):
        self.cfg = cfg
        self.state = state
        self.jetstream_url = jetstream_url
        self._lock = threading.Lock()
        # Per-target deque of (timestamp, author_did, text) within sliding window
        self._events: dict[str, deque[tuple[float, str, str]]] = {r["target_key"]: deque() for r in DEFAULT_RULES}
        # Rolling 1-minute frame buckets for live posts/min telemetry
        self._minute_counts: dict[int, int] = {}
        self._posts_seen = 0
        self._connected_once = False
        self._last_frame_at = 0.0
        self._last_error = ""
        self._stop = threading.Event()
        if start_stream:
            t = threading.Thread(target=self._stream_loop, name="bluesky-jetstream", daemon=True)
            t.start()

    def watchlist(self) -> list[dict[str, str]]:
        return [{"target_key": r["target_key"], "label": r["label"]} for r in DEFAULT_RULES]

    def stop(self) -> None:
        self._stop.set()

    def ingest_message(self, raw: str, now: float | None = None) -> int:
        """Parse one Jetstream text frame; returns count of target rules matched."""
        now = time.time() if now is None else now
        self._posts_seen += 1
        self._last_frame_at = now
        minute = int(now // 60)
        with self._lock:
            self._minute_counts[minute] = self._minute_counts.get(minute, 0) + 1
            if len(self._minute_counts) > 15:
                cutoff_m = minute - 10
                for old_m in [m for m in self._minute_counts if m < cutoff_m]:
                    del self._minute_counts[old_m]
        low = raw.lower()
        if not any(tok in low for tok in _PREFILTER):
            return 0
        try:
            data = json.loads(raw)
        except ValueError:
            return 0
        if not isinstance(data, dict) or data.get("kind") != "commit":
            return 0
        commit = data.get("commit")
        if not isinstance(commit, dict) or commit.get("operation") != "create":
            return 0
        record = commit.get("record")
        if not isinstance(record, dict):
            return 0
        text = str(record.get("text") or "")
        did = str(data.get("did") or "").strip()
        if not did or not text or not _OUTAGE_WORD_RE.search(text):
            return 0

        time_us = data.get("time_us")
        ts = (time_us / 1_000_000.0) if isinstance(time_us, (int, float)) else now
        window_sec = self.cfg.bluesky_window_minutes * 60
        if now - ts > window_sec or ts > now + 300:
            return 0

        matched = 0
        with self._lock:
            for rule in DEFAULT_RULES:
                if rule["pattern"].search(text):
                    self._events[rule["target_key"]].append((ts, did, text))
                    matched += 1
        return matched

    def _stream_loop(self) -> None:
        backoff = 2.0
        while not self._stop.is_set():
            sock: ssl.SSLSocket | None = None
            try:
                sock = _ws_connect(self.jetstream_url, timeout=20.0)
                self._connected_once = True
                self._last_error = ""
                backoff = 2.0
                log.info("Connected to Bluesky Jetstream")
                while not self._stop.is_set():
                    frame = _ws_read_text(sock)
                    if frame:
                        self.ingest_message(frame)
            except Exception as exc:
                self._last_error = f"{type(exc).__name__}: {exc}"
                log.warning("Bluesky Jetstream disconnected: %s (retrying in %.0fs)", self._last_error, backoff)
                self._stop.wait(backoff)
                backoff = min(backoff * 2.0, 60.0)
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    def probe(self, seconds: float = 3.0) -> SourceResult:
        """One-shot live probe for `python -m its_always_dns check`."""
        sock: ssl.SSLSocket | None = None
        count = 0
        try:
            sock = _ws_connect(self.jetstream_url, timeout=10.0)
            sock.settimeout(2.0)
            deadline = time.time() + seconds
            while time.time() < deadline:
                try:
                    frame = _ws_read_text(sock)
                except TimeoutError:
                    break
                if frame:
                    count += 1
                    self.ingest_message(frame)
            return SourceResult(source=self.name, ok=True, signals=[], items_checked=count)
        except Exception as exc:
            return SourceResult(source=self.name, ok=False, error=f"{type(exc).__name__}: {exc}", items_checked=count)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def live_stats(self, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        minute = int(now // 60)
        with self._lock:
            recent = [c for m, c in self._minute_counts.items() if minute - 5 <= m <= minute]
            # Average over active buckets (up to 5 minutes)
            ppm = round(sum(recent) / max(1, len(recent)), 1) if recent else 0.0
        return {
            "connected": self._connected_once and not self._last_error,
            "posts_seen": self._posts_seen,
            "posts_per_min": ppm,
        }

    def poll(self, now: float | None = None) -> SourceResult:
        now = time.time() if now is None else now
        if not self._connected_once:
            err = self._last_error or "Bluesky Jetstream not connected yet"
            return SourceResult(source=self.name, ok=False, error=err, items_checked=self._posts_seen, display=self.live_stats(now))
        if self._last_error and (now - self._last_frame_at) > max(120, self.cfg.poll_seconds):
            return SourceResult(source=self.name, ok=False, error=self._last_error, items_checked=self._posts_seen, display=self.live_stats(now))

        baselines = self.state["baselines"]
        prior_polls = int(baselines.get("__polls__", 0))
        window_sec = self.cfg.bluesky_window_minutes * 60
        window_cutoff = now - window_sec
        prune_cutoff = now - BASELINE_RETENTION_SECONDS

        signals: list[Signal] = []
        display_targets: list[dict[str, Any]] = []
        with self._lock:
            for rule in DEFAULT_RULES:
                key = rule["target_key"]
                dq = self._events[key]
                while dq and dq[0][0] < window_cutoff:
                    dq.popleft()
                authors: dict[str, str] = {}
                for _, did, text in dq:
                    if did not in authors:
                        authors[did] = text
                count = len(authors)

                history = [
                    entry for entry in (baselines.get(key) or [])
                    if isinstance(entry, list) and len(entry) == 2 and entry[0] >= prune_cutoff
                ]
                prior_counts = [entry[1] for entry in history]
                history.append([now, count])
                baselines[key] = history

                median = statistics.median(prior_counts) if prior_counts else 0.0
                threshold = max(self.cfg.bluesky_min_authors, self.cfg.bluesky_spike_ratio * max(median, 2.0))
                warmed = (prior_polls + 1) >= self.cfg.bluesky_warmup_polls
                spiking = warmed and count >= threshold

                # Downsample to <= 96 recent points for crisp sparklines
                tail = history[-96:]
                display_targets.append({
                    "target_key": key,
                    "label": rule["label"],
                    "current_authors": count,
                    "baseline_median": round(float(median), 1),
                    "threshold": round(float(threshold), 1),
                    "ratio": round(count / max(float(median), 1.0), 2),
                    "spiking": spiking,
                    "series": tail,
                })

                if not warmed:
                    continue

                if count >= threshold:
                    terms = extract_safe_terms(list(authors.values()))
                    term_note = f"; terms: {', '.join(terms)}" if terms else ""
                    summary = (
                        f"{count} unique Bluesky reports in {self.cfg.bluesky_window_minutes} min "
                        f"(baseline ~{round(median)}{term_note})"
                    )
                    search_url = f"https://bsky.app/search?q={quote(rule['label'] + ' outage')}"
                    signals.append(Signal(
                        source=self.name,
                        target_key=key,
                        label=rule["label"],
                        external_id=f"bsky:{key}:{int(now // window_sec)}",
                        kind="early",
                        severity="warning",
                        summary=summary,
                        url=search_url,
                        observed_at=now,
                    ))

        baselines["__polls__"] = prior_polls + 1
        stats = self.live_stats(now)
        stats.update({
            "warmup_polls": prior_polls + 1,
            "warmup_required": self.cfg.bluesky_warmup_polls,
            "window_minutes": self.cfg.bluesky_window_minutes,
            "targets": display_targets,
        })
        return SourceResult(source=self.name, ok=True, signals=signals, items_checked=self._posts_seen, display=stats)
