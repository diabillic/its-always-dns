"""Normalized outage signals, collector results, and canonical ASN/service mappings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Major US consumer/transit ISPs plus global cloud and CDN ASNs watched by Radar and IODA.
DEFAULT_WATCH_ASNS: dict[int, str] = {
    # Major US consumer & wireless ISPs
    7922: "Comcast",
    20115: "Charter/Spectrum",
    7018: "AT&T",
    701: "Verizon",
    22394: "Verizon Wireless",
    22773: "Cox",
    21928: "T-Mobile",
    6128: "Altice/Optimum",
    5650: "Frontier",
    14593: "Starlink",
    # Tier-1 / major transit backbones
    3356: "Lumen/Level3",
    174: "Cogent",
    6939: "Hurricane Electric",
    # Global cloud, CDN & major edge networks
    16509: "AWS",
    8075: "Azure",
    15169: "Google Cloud",
    13335: "Cloudflare",
    54113: "Fastly",
    20940: "Akamai",
    32934: "Meta",
}

# Cloud/CDN ASNs merge with their canonical service target so status-page and network hits share one incident.
ASN_TO_SERVICE: dict[int, tuple[str, str]] = {
    13335: ("svc:cloudflare", "Cloudflare"),
    16509: ("svc:aws", "AWS"),
    8075: ("svc:azure", "Azure"),
    15169: ("svc:gcp", "Google Cloud"),
    54113: ("svc:fastly", "Fastly"),
    20940: ("svc:akamai", "Akamai"),
}

# Upstream cloud/CDN pillars that can trigger cascades across downstream SaaS status pages.
UPSTREAM_PILLARS: frozenset[str] = frozenset({
    "svc:cloudflare",
    "svc:aws",
    "svc:azure",
    "svc:gcp",
    "svc:fastly",
})


def canonical_asn_target(asn: int, fallback_name: str = "") -> tuple[str, str]:
    """Return canonical (target_key, label) for an ASN."""
    if asn in ASN_TO_SERVICE:
        return ASN_TO_SERVICE[asn]
    name = (DEFAULT_WATCH_ASNS.get(asn) or fallback_name or "").strip()
    label = f"{name} (AS{asn})" if name else f"AS{asn}"
    return f"asn:{asn}", label


@dataclass
class Signal:
    source: str       # "statuspage" | "radar" | "ioda" | "bluesky"
    target_key: str   # "svc:cloudflare" | "asn:7922" | "country:US" | "broad:internet"
    label: str
    external_id: str
    kind: str         # "early" | "confirmed"
    severity: str     # "warning" | "error"
    summary: str
    url: str = ""
    observed_at: float = 0.0
    upstream_only: bool = False


@dataclass
class SourceResult:
    source: str
    ok: bool
    signals: list[Signal] = field(default_factory=list)
    error: str = ""
    feed_errors: dict[str, str] = field(default_factory=dict)
    feed_ok: list[str] = field(default_factory=list)
    disabled: bool = False
    items_checked: int = 0
    display: dict[str, Any] = field(default_factory=dict)
