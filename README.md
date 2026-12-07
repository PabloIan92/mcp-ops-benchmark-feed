# MCP & Automation Security Benchmark Feed

**Auto-updating, zero-credentials open telemetry dataset for AI engineers, DevOps teams, and security researchers.** Track Official MCP Registry transport adoption (`streamable-http` vs `stdio` vs legacy `sse`), remote authentication header posture, 30-day registry velocity, and GitHub DevSecOps growth in seconds without scraping anything yourself.

- **Live Portal:** [https://pabloian92.github.io/mcp-ops-benchmark-feed/](https://pabloian92.github.io/mcp-ops-benchmark-feed/)
- **JSON Feed:** [mcp-ecosystem-latest.json](https://pabloian92.github.io/mcp-ops-benchmark-feed/feed/mcp-ecosystem-latest.json)
- **CSV Dataset:** [mcp-ecosystem-latest.csv](https://pabloian92.github.io/mcp-ops-benchmark-feed/feed/mcp-ecosystem-latest.csv)
- **RSS 2.0 Feed:** [rss.xml](https://pabloian92.github.io/mcp-ops-benchmark-feed/feed/rss.xml)
- **Agent Discovery:** [llms.txt](https://pabloian92.github.io/mcp-ops-benchmark-feed/llms.txt)

---

## Quick Start (Copy-Paste)

Fetch the live JSON or CSV benchmark directly from GitHub Pages with zero API keys and zero rate-limit friction:

```bash
# Inspect transport split and security posture in 1 command
curl -sL https://pabloian92.github.io/mcp-ops-benchmark-feed/feed/mcp-ecosystem-latest.json \
  | jq '{updated: .generated_at, servers: .summary.total_servers_analyzed, transports: .transport_distribution}'

# Load tabular CSV directly into shell or pandas
curl -sL https://pabloian92.github.io/mcp-ops-benchmark-feed/feed/mcp-ecosystem-latest.csv | head -n 15
```

### Sample JSON Output

```json
{
  "schema_version": "1.0.0",
  "generated_at": "2026-12-07T21:58:31Z",
  "summary": {
    "total_servers_analyzed": 50000,
    "pages_fetched": 500
  },
  "transport_distribution": {
    "streamable_http": { "count": 37010, "percentage": 74.02 },
    "stdio": { "count": 14518, "percentage": 29.04 },
    "sse_legacy": { "count": 894, "percentage": 1.79 }
  },
  "auth_and_security_patterns": {
    "remote_with_explicit_auth_headers": { "count": 7839, "percentage_of_remotes": 20.98 },
    "open_source_repo_linked": { "count": 25558, "percentage": 51.12 },
    "https_remote_endpoints": 38768,
    "non_https_remote_endpoints": 0
  }
}
```

### Run Locally (Python 3 Stdlib Only, 0 Dependencies)

```bash
git clone https://github.com/PabloIan92/mcp-ops-benchmark-feed.git
cd mcp-ops-benchmark-feed
python3 -m unittest discover -s tests -v   # 9 unit tests pass in <0.1 seconds
python3 scripts/build_feed.py --docs-dir docs
```

---

## What This Feed Measures Daily

Refreshed every day at `09:00 UTC` via GitHub Actions at **$0 infrastructure cost** (MIT license):

1. **Transport Migration (`streamable-http` vs `stdio` vs `sse`)**: Tracks how fast the Official MCP Registry is shifting from local `stdio` packages to remote `streamable-http` endpoints.
2. **Auth & Security Posture**: Counts remote servers declaring explicit auth headers, packaged servers marking secret environment variables, public repository linkage rates, and non-HTTPS remote URLs.
3. **Functional Taxonomy & Package Registries**: Deterministic classification across 10 engineering domains (Security, Databases, DevOps, Scraping, AI Agents, Observability, Commerce) plus npm/PyPI/OCI package shares.
4. **Registry Growth & 90-Day History**: Tracks 7-day, 30-day, and 90-day publication velocity alongside 12-month bar history and daily GitHub repository counts for `topic:mcp-server`, `mcp security`, `topic:n8n`, `topic:supabase`, `supabase rls`, and `webhook dlq`.

---

## Audit Your Own Stack (Live MCP Auditors & Production Kit)

Need to check your own Supabase migrations, n8n workflows, webhooks, or MikroTik routers against these security benchmarks? Try our stateless, read-only auditors:

| Tool | Pricing | What It Audits | Direct Link |
| --- | --- | --- | --- |
| **MCP Supabase RLS & RPC Auditor** | **$0.02/event** (Apify Pay-Per-Event + free tier) | Disabled RLS, unsafe `SECURITY DEFINER` RPCs, orphaned functions, leaked keys | [Run on Apify](https://apify.com/pabloian92/mcp-supabase-rls-auditor) |
| **MCP n8n Reliability Auditor** | **$0.02/event** (Apify Pay-Per-Event + free tier) | Missing retry-on-fail, Dead Letter Queues, hardcoded secrets, cycles, error triggers | [Run on Apify](https://apify.com/pabloian92/mcp-n8n-reliability-auditor) |
| **MCP Webhook Endpoint Auditor** | **$0.02/event** (Apify Pay-Per-Event + free tier) | SSRF-protected live TLS/header probing and static retry/idempotency audits | [Run on Apify](https://apify.com/pabloian92/mcp-webhook-endpoint-auditor) |
| **MCP ISP & Network Ops Auditor** | **$0.03-$0.05/event** (Apify Pay-Per-Event + free tier) | MikroTik RouterOS hardening, IPv4/CIDR overlap checks, SaaS vs self-hosted ROI | [Run on Apify](https://apify.com/pabloian92/mcp-isp-network-auditor) |
| **Webhook DLQ Shield & Production Kit** | **$99 one-time** (MIT blueprints, zero SaaS lock-in) | Full FastAPI + SQLite/Postgres Dead Letter Queue engine + hardened n8n templates | [Get the Kit](https://pablian.gumroad.com/l/dtczmd) |

---

## Trust, Privacy & Security Model

- **Zero-credentials & read-only:** All feed metrics come exclusively from public endpoints (`registry.modelcontextprotocol.io` and public GitHub repository search counts). No private data is stored or transmitted.
- **Zero third-party dependencies:** `scripts/build_feed.py` runs strictly on Python 3 standard library (`http.client`, `urllib`, `csv`, `json`, `xml`), eliminating supply-chain bloat.
- **Open-source MIT license:** Fork, mirror, or embed the JSON/CSV endpoints directly in CI dashboards, research notebooks, or LLM agents via `llms.txt`.

---

## FAQ & Limitations

### How often is the dataset refreshed?
GitHub Actions runs `scripts/build_feed.py` daily at `09:00 UTC` and commits updated JSON, CSV, RSS, `llms.txt`, and HTML files directly to `main/docs`.

### Is the feed free for commercial research and AI agents?
Yes. The dataset and collector script are published under the MIT License ($0 cost, no API key required). GitHub Pages serves static files with no authentication wall.

### Why might GitHub topic counts show `cached_after_rate_limit` on local unauthenticated runs?
Unauthenticated GitHub Search API requests are limited to 10 requests/minute. In GitHub Actions, `GITHUB_TOKEN` is injected automatically (30 requests/minute). Locally, export `GITHUB_TOKEN` or run with `--skip-github` to refresh registry metrics only.

### Does the classifier inspect server source code?
No. Category classification uses deterministic keyword matching on Official MCP Registry metadata (`name`, `title`, `description`) so every daily run completes in under 60 seconds with full reproducibility.
