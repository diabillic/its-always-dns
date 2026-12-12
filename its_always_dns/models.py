"""Normalized outage signals, collector results, and canonical ASN/service mappings."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

ISO2_RE = re.compile(r"^[A-Z]{2}$")

# Best-effort region/country hints for cloud status summaries without explicit ISO country codes.
SUMMARY_COUNTRY_HINTS: tuple[tuple[str, str], ...] = (
    ("uae", "AE"), ("me-central", "AE"), ("bahrain", "BH"), ("me-south", "BH"),
    ("tokyo", "JP"), ("ap-northeast-1", "JP"), ("seoul", "KR"), ("singapore", "SG"),
    ("sydney", "AU"), ("mumbai", "IN"), ("frankfurt", "DE"), ("ireland", "IE"),
    ("london", "GB"), ("paris", "FR"), ("stockholm", "SE"), ("sao paulo", "BR"),
    ("canada", "CA"), ("us-east", "US"), ("us-west", "US"), ("east us", "US"), ("west us", "US"),
)

# Watched US ISP ASNs default to US on the map when Radar/IODA omits a country code.
US_ASNS: frozenset[int] = frozenset({7922, 20115, 7018, 701, 22394, 22773, 21928, 6128, 5650, 14593, 3356, 174, 6939})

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


def infer_country(text: str, asn: int | None = None, target_key: str = "") -> str:
    """Best-effort ISO-2 country attribution for map plotting and country drill-down."""
    if target_key.startswith("country:") and len(target_key) == 10:
        cc = target_key.split(":", 1)[1].upper()
        if ISO2_RE.fullmatch(cc):
            return cc
    if target_key.startswith("region:"):
        part = target_key.split(":", 1)[1].split("-", 1)[0].upper()
        if ISO2_RE.fullmatch(part):
            return part
    if asn is None and target_key.startswith("asn:"):
        clean = target_key.split(":", 1)[1].strip()
        if clean.isdigit():
            asn = int(clean)
    low = (text or "").lower()
    for needle, cc in SUMMARY_COUNTRY_HINTS:
        if needle in low:
            return cc
    if asn in US_ASNS or asn in ASN_TO_SERVICE:
        return "US"
    if target_key.startswith("svc:") or target_key == "broad:internet":
        return "US"
    return ""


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
