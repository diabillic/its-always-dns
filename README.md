# It's always DNS

A lightweight, read-only Docker agent that detects emerging major internet, cloud, ISP, and SaaS outages by correlating four open data sources into a single Discord alert stream (with an optional read-only MCP server).

## Data Sources

1. **Official status page feeds** — Polls curated major cloud, CDN, identity, developer, and AI status feeds (Atlassian Statuspage v2 JSON, Google Cloud incidents JSON, Azure RSS, and AWS public events), filtering to `major` and `critical` incidents by default.
2. **Cloudflare Radar API** *(optional)* — Queries active traffic anomalies (`UNVERIFIED` -> early warning, `VERIFIED` -> confirmed) and ongoing outage annotations using a free `Account -> Radar -> Read` token. Disabled cleanly when `CLOUDFLARE_RADAR_TOKEN` is unset.
3. **Georgia Tech IODA v2 API** — Keyless macro-internet outage alerts across US nationwide/regional drops and watched US ISP / global cloud & CDN ASNs (non-US events remain display-only on the dashboard map).
4. **Bluesky Jetstream firehose** — Keyless real-time stream filtering public posts for outage spikes across distinct authors over a rolling 7-day baseline, using a strict technical-term allowlist (no raw usernames, URLs, or verbatim posts).

## Correlation & Noise Control

- **Early -> Confirmed upgrades:** Bluesky spikes and unverified Radar anomalies open an `early` warning that upgrades in place when a status page, verified Radar event, IODA alert, or a second independent source agrees.
- **Canonical ASN mapping:** Cloud and CDN ASNs (Cloudflare, AWS, Azure, Google Cloud, Fastly, Akamai) merge with their matching service incidents.
- **Upstream cascade damping:** While a major cloud/CDN pillar is down, general `"internet outage"` chatter pauses and staggered downstream status-page openings beyond the first two fold into periodic rollups until recovery.
- **Cold-start baselining & durable delivery:** Pre-existing outages are baselined silently on first start, and outgoing Discord alerts are persisted to state before delivery so alerts survive even a Discord outage.

## Running Locally

```bash
python -m its_always_dns check   # dry-run probe of all enabled collectors
python -m its_always_dns         # start polling loop, web dashboard (:8080), and optional MCP bus (:8765)
```

## Web Dashboard

Serves a read-only outage dashboard on `DASHBOARD_PORT` (default `8080`, set `0` to disable) with:
- Interactive global outage map across Cloudflare Radar, IODA v2, official status pages, and Bluesky spikes
- Cloudflare Radar global HTTP traffic curve paired with multi-source outage timeline bars
- Live Bluesky Jetstream crowd-pulse sparklines (15-min distinct authors vs. 7-day rolling baseline)
- 19 official status page status tiles, 20 watched ASNs, global telemetry table, and 30-day incident history

## Configuration

See [`.env.example`](.env.example) for all environment variables.
