#!/usr/bin/env python3
"""Build auto-updating MCP & Automation Security Benchmark feeds (JSON, CSV, RSS, llms.txt, HTML).

Uses Python 3 standard library only. Fetches live public telemetry from:
  1. Official MCP Registry API (https://registry.modelcontextprotocol.io/v0.1/servers)
  2. Public GitHub Repository Search API (topic & security ecosystem counts)
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import email.utils
import html
import http.client
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

SCHEMA_VERSION = "1.0.0"
SITE_BASE_URL = "https://pabloian92.github.io/mcp-ops-benchmark-feed"
REPO_URL = "https://github.com/PabloIan92/mcp-ops-benchmark-feed"
REGISTRY_HOST = "registry.modelcontextprotocol.io"
REGISTRY_API_URL = f"https://{REGISTRY_HOST}/v0.1/servers"
USER_AGENT = "mcp-ops-benchmark-feed/1.0 (+https://github.com/PabloIan92/mcp-ops-benchmark-feed)"

GITHUB_QUERIES: tuple[tuple[str, str, str], ...] = (
    ("mcp_server_topic_repos", "topic:mcp-server", "Public GitHub repositories tagged topic:mcp-server"),
    ("mcp_security_repos", "mcp security in:name,description", "Public GitHub repositories mentioning MCP security"),
    ("n8n_topic_repos", "topic:n8n", "Public GitHub repositories tagged topic:n8n"),
    ("supabase_topic_repos", "topic:supabase", "Public GitHub repositories tagged topic:supabase"),
    ("supabase_rls_repos", "supabase rls in:name,description", "Public GitHub repositories focused on Supabase RLS"),
    ("webhook_dlq_repos", "webhook dlq in:name,description", "Public GitHub repositories focused on webhook DLQ/reliability"),
)

CATEGORY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Security & Auditing", ("security", "audit", "vuln", "rls", "auth", "secret", "scan", "compliance", "pentest", "firewall", "cve", "rbac", "oauth")),
    ("Databases & Storage", ("postgres", "supabase", "mysql", "sqlite", "mongo", "redis", "database", "sql", "bigquery", "snowflake", "s3", "storage", "vector")),
    ("DevOps & Infrastructure", ("kubernetes", "k8s", "docker", "terraform", "aws", "gcp", "azure", "cloudflare", "ci/cd", "devops", "deploy", "server", "network", "dns", "mikrotik", "ssh")),
    ("Web Search & Scraping", ("scrape", "scraper", "crawl", "browser", "search", "playwright", "puppeteer", "rss", "news", "web", "extract", "fetch")),
    ("AI & Agent Orchestration", ("agent", "llm", "rag", "embedding", "prompt", "memory", "model", "openai", "anthropic", "claude", "gemini", "workflow", "n8n")),
    ("Developer Tools & Code", ("github", "gitlab", "git", "code", "lint", "test", "debug", "docs", "documentation", "ide", "sdk", "api", "webhook", "cli")),
    ("Observability & Monitoring", ("monitor", "alert", "log", "trace", "metric", "sentry", "datadog", "prometheus", "grafana", "uptime", "incident")),
    ("Productivity & Collaboration", ("slack", "notion", "jira", "linear", "calendar", "email", "gmail", "drive", "confluence", "trello", "asana", "notes", "task")),
    ("Finance & Commerce", ("stripe", "payment", "invoice", "shopify", "woocommerce", "crypto", "stock", "trading", "finance", "billing", "ecommerce", "price")),
    ("Communication & CRM", ("crm", "hubspot", "salesforce", "whatsapp", "telegram", "discord", "twilio", "sms", "phone", "lead", "sales", "marketing")),
)

RECOMMENDED_TOOLS: tuple[dict[str, str], ...] = (
    {
        "name": "MCP Supabase RLS & RPC Security Auditor",
        "kind": "Apify Standby MCP Server (Pay-Per-Event)",
        "pricing": "$0.02/audit event (free Apify tier included)",
        "url": "https://apify.com/pabloian92/mcp-supabase-rls-auditor",
        "repo_url": "https://github.com/PabloIan92/mcp-supabase-rls-auditor",
        "summary": "Audits Supabase SQL migrations and client code for disabled RLS, unsafe SECURITY DEFINER RPCs, orphaned functions, and leaked keys.",
    },
    {
        "name": "MCP n8n Reliability Auditor",
        "kind": "Apify Standby MCP Server (Pay-Per-Event)",
        "pricing": "$0.02/audit event (free Apify tier included)",
        "url": "https://apify.com/pabloian92/mcp-n8n-reliability-auditor",
        "repo_url": "https://github.com/PabloIan92/mcp-n8n-reliability-auditor",
        "summary": "Static reliability linter for n8n workflow JSONs checking retry-on-fail, Dead Letter Queues, hardcoded secrets, cycles, and error triggers.",
    },
    {
        "name": "MCP Webhook Endpoint Auditor",
        "kind": "Apify Standby MCP Server (Pay-Per-Event)",
        "pricing": "$0.02/audit event (free Apify tier included)",
        "url": "https://apify.com/pabloian92/mcp-webhook-endpoint-auditor",
        "repo_url": "https://github.com/PabloIan92/mcp-webhook-endpoint-auditor",
        "summary": "SSRF-protected live probing and static reliability auditing for production webhook receivers, TLS posture, and retry safety.",
    },
    {
        "name": "MCP ISP & Network Ops Auditor",
        "kind": "Apify Standby MCP Server (Pay-Per-Event)",
        "pricing": "$0.03-$0.05/event (free Apify tier included)",
        "url": "https://apify.com/pabloian92/mcp-isp-network-auditor",
        "repo_url": "https://github.com/PabloIan92/mcp-isp-network-auditor",
        "summary": "MikroTik RouterOS security auditor, IPv4/CIDR overlap checker, and self-hosted vs SaaS infrastructure ROI calculator.",
    },
    {
        "name": "Webhook DLQ Shield & Automation Production Kit",
        "kind": "Self-Hosted Blueprint & Production Kit",
        "pricing": "$99 one-time license",
        "url": "https://pablian.gumroad.com/l/dtczmd",
        "repo_url": "https://github.com/PabloIan92/n8n-production-blueprints",
        "summary": "Zero-loss webhook Dead Letter Queue engine, FastAPI + SQLite/Postgres replay tooling, and production n8n hardening blueprints.",
    },
)


def parse_iso_utc(raw: str | None) -> dt.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def pct(part: int, whole: int) -> float:
    if whole <= 0:
        return 0.0
    return round((part / whole) * 100.0, 2)


def classify_category(name: str, title: str, description: str) -> str:
    blob = f"{name} {title} {description}".lower()
    best_cat = "Other / General"
    best_hits = 0
    for category, keywords in CATEGORY_RULES:
        hits = sum(1 for kw in keywords if re.search(r"\b" + re.escape(kw) + r"\b", blob))
        if hits > best_hits:
            best_hits = hits
            best_cat = category
    return best_cat


def fetch_registry_servers(
    max_pages: int = 500,
    max_seconds: int = 240,
    timeout: int = 20,
) -> tuple[list[dict[str, Any]], bool, int]:
    """Fetch latest active servers from Official MCP Registry API using HTTP keep-alive."""
    servers: list[dict[str, Any]] = []
    cursor: str | None = None
    pages = 0
    complete = False
    deadline = time.monotonic() + max_seconds
    conn = http.client.HTTPSConnection(REGISTRY_HOST, timeout=timeout)

    try:
        while pages < max_pages and time.monotonic() < deadline:
            path = "/v0.1/servers?limit=100&version=latest"
            if cursor:
                path += "&cursor=" + urllib.parse.quote(cursor, safe="")

            payload: dict[str, Any] | None = None
            for attempt in range(3):
                try:
                    conn.request(
                        "GET",
                        path,
                        headers={
                            "User-Agent": USER_AGENT,
                            "Accept": "application/json",
                            "Connection": "keep-alive",
                        },
                    )
                    resp = conn.getresponse()
                    raw = resp.read()
                    if resp.status == 200:
                        payload = json.loads(raw.decode("utf-8"))
                        break
                    if resp.status in (429, 500, 502, 503, 504):
                        time.sleep(1.5 * (attempt + 1))
                        conn.close()
                        conn = http.client.HTTPSConnection(REGISTRY_HOST, timeout=timeout)
                        continue
                    raise RuntimeError(f"MCP Registry HTTP {resp.status}")
                except (http.client.HTTPException, OSError, json.JSONDecodeError):
                    conn.close()
                    conn = http.client.HTTPSConnection(REGISTRY_HOST, timeout=timeout)
                    if attempt == 2:
                        raise
                    time.sleep(1.0 * (attempt + 1))

            if payload is None:
                break

            batch = payload.get("servers") or []
            pages += 1
            servers.extend(batch)
            cursor = (payload.get("metadata") or {}).get("nextCursor")
            if not cursor or not batch:
                complete = True
                break
    finally:
        conn.close()

    return servers, complete, pages


def fetch_github_signals(
    token: str | None = None,
    previous_signals: dict[str, Any] | None = None,
    timeout: int = 15,
) -> dict[str, Any]:
    """Fetch public repository counts for MCP, n8n, Supabase RLS, and Webhook DLQ topics."""
    results: dict[str, Any] = {}
    prev_map = (previous_signals or {}).get("metrics") or {}
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    for idx, (key, query, label) in enumerate(GITHUB_QUERIES):
        url = "https://api.github.com/search/repositories?per_page=1&q=" + urllib.parse.quote(query)
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            results[key] = {
                "query": query,
                "label": label,
                "repo_count": int(data.get("total_count", 0)),
                "status": "live",
            }
        except urllib.error.HTTPError as exc:
            prev_val = (prev_map.get(key) or {}).get("repo_count")
            results[key] = {
                "query": query,
                "label": label,
                "repo_count": prev_val,
                "status": "cached_after_rate_limit" if prev_val is not None else f"http_{exc.code}",
            }
        except Exception as exc:
            prev_val = (prev_map.get(key) or {}).get("repo_count")
            results[key] = {
                "query": query,
                "label": label,
                "repo_count": prev_val,
                "status": "cached_after_error" if prev_val is not None else f"error:{type(exc).__name__}",
            }
        if idx < len(GITHUB_QUERIES) - 1:
            time.sleep(0.35 if token else 1.2)

    return {
        "authenticated": bool(token),
        "metrics": results,
    }


def analyze_registry(
    raw_entries: list[dict[str, Any]],
    now: dt.datetime,
    complete_scan: bool,
    pages_fetched: int,
) -> dict[str, Any]:
    """Pure transformation: compute ecosystem metrics from raw MCP Registry entries."""
    # Deduplicate by server.name keeping latest/most recently updated entry
    deduped: dict[str, dict[str, Any]] = {}
    for entry in raw_entries:
        srv = entry.get("server") or {}
        name = str(srv.get("name") or "").strip()
        if not name:
            continue
        meta = (entry.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
        existing = deduped.get(name)
        if existing is None:
            deduped[name] = entry
        else:
            prev_meta = (existing.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
            if meta.get("isLatest") and not prev_meta.get("isLatest"):
                deduped[name] = entry
            else:
                cur_dt = parse_iso_utc(meta.get("updatedAt") or meta.get("publishedAt"))
                prev_dt = parse_iso_utc(prev_meta.get("updatedAt") or prev_meta.get("publishedAt"))
                if cur_dt and (prev_dt is None or cur_dt > prev_dt):
                    deduped[name] = entry

    total = len(deduped)
    streamable_http = 0
    stdio = 0
    sse_legacy = 0
    hybrid = 0
    remote_only = 0
    local_only = 0
    unspecified_transport = 0

    remote_servers = 0
    remote_with_headers = 0
    https_remotes = 0
    non_https_remotes = 0
    packaged_servers = 0
    secret_env_servers = 0
    repo_linked = 0
    website_linked = 0

    registry_types: Counter[str] = Counter()
    categories: Counter[str] = Counter()
    monthly_counts: Counter[str] = Counter()

    pub_7d = 0
    pub_30d = 0
    pub_90d = 0
    recent_candidates: list[tuple[dt.datetime, dict[str, Any]]] = []

    cutoff_7 = now - dt.timedelta(days=7)
    cutoff_30 = now - dt.timedelta(days=30)
    cutoff_90 = now - dt.timedelta(days=90)

    for name, entry in deduped.items():
        srv = entry.get("server") or {}
        meta = (entry.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
        title = str(srv.get("title") or name)
        desc = str(srv.get("description") or "")
        version = str(srv.get("version") or "unknown")

        remotes = srv.get("remotes") or []
        packages = srv.get("packages") or []

        has_streamable = False
        has_stdio = False
        has_sse = False
        has_remote = bool(remotes)
        has_local = False
        has_header_auth = False
        has_secret_env = False

        for rem in remotes:
            if not isinstance(rem, dict):
                continue
            rtype = str(rem.get("type") or "").lower().strip()
            if rtype == "streamable-http":
                has_streamable = True
            elif rtype == "sse":
                has_sse = True
            if rem.get("headers"):
                has_header_auth = True
            rurl = str(rem.get("url") or "").strip().lower()
            if rurl.startswith("https://"):
                https_remotes += 1
            elif rurl:
                non_https_remotes += 1

        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            reg_type = str(pkg.get("registryType") or pkg.get("registry_type") or "unknown").lower().strip()
            if reg_type:
                registry_types[reg_type] += 1
            transport = pkg.get("transport")
            ttype = ""
            if isinstance(transport, dict):
                ttype = str(transport.get("type") or "").lower().strip()
            elif isinstance(transport, str):
                ttype = transport.lower().strip()
            if ttype == "stdio":
                has_stdio = True
                has_local = True
            elif ttype == "streamable-http":
                has_streamable = True
                has_remote = True
            elif ttype == "sse":
                has_sse = True
                has_remote = True
            for env_var in pkg.get("environmentVariables") or []:
                if isinstance(env_var, dict) and env_var.get("isSecret"):
                    has_secret_env = True

        if has_streamable:
            streamable_http += 1
        if has_stdio:
            stdio += 1
        if has_sse:
            sse_legacy += 1

        if has_remote and has_local:
            hybrid += 1
        elif has_remote:
            remote_only += 1
        elif has_local:
            local_only += 1
        else:
            unspecified_transport += 1

        if remotes:
            remote_servers += 1
            if has_header_auth:
                remote_with_headers += 1
        if packages:
            packaged_servers += 1
            if has_secret_env:
                secret_env_servers += 1

        repo_url = ""
        repo_obj = srv.get("repository")
        if isinstance(repo_obj, dict):
            repo_url = str(repo_obj.get("url") or "").strip()
        if repo_url:
            repo_linked += 1
        if str(srv.get("websiteUrl") or "").strip():
            website_linked += 1

        categories[classify_category(name, title, desc)] += 1

        pub_dt = parse_iso_utc(meta.get("publishedAt") or meta.get("updatedAt"))
        upd_dt = parse_iso_utc(meta.get("updatedAt") or meta.get("publishedAt"))
        if pub_dt:
            monthly_counts[pub_dt.strftime("%Y-%m")] += 1
            if pub_dt >= cutoff_7:
                pub_7d += 1
            if pub_dt >= cutoff_30:
                pub_30d += 1
            if pub_dt >= cutoff_90:
                pub_90d += 1

        if upd_dt:
            transports_list = [
                t for t, present in (
                    ("streamable-http", has_streamable),
                    ("stdio", has_stdio),
                    ("sse", has_sse),
                )
                if present
            ] or ["unspecified"]
            recent_candidates.append(
                (
                    upd_dt,
                    {
                        "name": name,
                        "title": title[:90],
                        "version": version,
                        "transports": transports_list,
                        "updated_at": upd_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "repository_url": repo_url or None,
                    },
                )
            )

    recent_candidates.sort(key=lambda item: item[0], reverse=True)
    newest_servers = [item[1] for item in recent_candidates[:15]]

    sorted_months = sorted(monthly_counts.items())[-12:]
    top_categories = [
        {"category": cat, "count": count, "percentage": pct(count, total)}
        for cat, count in categories.most_common()
    ]
    top_registries = [
        {"registry_type": reg, "package_count": count}
        for reg, count in registry_types.most_common(10)
    ]

    return {
        "summary": {
            "total_servers_analyzed": total,
            "raw_entries_fetched": len(raw_entries),
            "pages_fetched": pages_fetched,
            "complete_registry_scan": complete_scan,
        },
        "transport_distribution": {
            "streamable_http": {"count": streamable_http, "percentage": pct(streamable_http, total)},
            "stdio": {"count": stdio, "percentage": pct(stdio, total)},
            "sse_legacy": {"count": sse_legacy, "percentage": pct(sse_legacy, total)},
            "remote_only": {"count": remote_only, "percentage": pct(remote_only, total)},
            "local_only": {"count": local_only, "percentage": pct(local_only, total)},
            "hybrid_remote_and_local": {"count": hybrid, "percentage": pct(hybrid, total)},
            "unspecified": {"count": unspecified_transport, "percentage": pct(unspecified_transport, total)},
        },
        "auth_and_security_patterns": {
            "remote_servers_total": remote_servers,
            "remote_with_explicit_auth_headers": {
                "count": remote_with_headers,
                "percentage_of_remotes": pct(remote_with_headers, remote_servers),
            },
            "packaged_servers_total": packaged_servers,
            "packaged_with_secret_env_vars": {
                "count": secret_env_servers,
                "percentage_of_packaged": pct(secret_env_servers, packaged_servers),
            },
            "open_source_repo_linked": {"count": repo_linked, "percentage": pct(repo_linked, total)},
            "website_url_present": {"count": website_linked, "percentage": pct(website_linked, total)},
            "https_remote_endpoints": https_remotes,
            "non_https_remote_endpoints": non_https_remotes,
        },
        "package_registries": top_registries,
        "top_categories": top_categories,
        "registry_growth_snapshot": {
            "published_last_7_days": pub_7d,
            "published_last_30_days": pub_30d,
            "published_last_90_days": pub_90d,
            "monthly_publications": dict(sorted_months),
        },
        "newest_servers": newest_servers,
    }


def update_history(
    previous_history: list[dict[str, Any]] | None,
    now: dt.datetime,
    analysis: dict[str, Any],
    github_signals: dict[str, Any],
) -> list[dict[str, Any]]:
    date_str = now.strftime("%Y-%m-%d")
    gh_metrics = github_signals.get("metrics") or {}
    snap = {
        "date": date_str,
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_servers_analyzed": analysis["summary"]["total_servers_analyzed"],
        "streamable_http_pct": analysis["transport_distribution"]["streamable_http"]["percentage"],
        "stdio_pct": analysis["transport_distribution"]["stdio"]["percentage"],
        "published_last_30_days": analysis["registry_growth_snapshot"]["published_last_30_days"],
        "mcp_server_topic_repos": (gh_metrics.get("mcp_server_topic_repos") or {}).get("repo_count"),
        "mcp_security_repos": (gh_metrics.get("mcp_security_repos") or {}).get("repo_count"),
        "supabase_rls_repos": (gh_metrics.get("supabase_rls_repos") or {}).get("repo_count"),
    }
    by_date: dict[str, dict[str, Any]] = {}
    for row in previous_history or []:
        if isinstance(row, dict) and row.get("date"):
            by_date[str(row["date"])] = row
    by_date[date_str] = snap
    ordered = [by_date[k] for k in sorted(by_date.keys())]
    return ordered[-90:]


def build_dataset(
    raw_entries: list[dict[str, Any]],
    github_signals: dict[str, Any],
    now: dt.datetime,
    complete_scan: bool,
    pages_fetched: int,
    previous_history: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    analysis = analyze_registry(raw_entries, now=now, complete_scan=complete_scan, pages_fetched=pages_fetched)
    history = update_history(previous_history, now=now, analysis=analysis, github_signals=github_signals)
    return {
        "schema_version": SCHEMA_VERSION,
        "dataset_name": "Public MCP & Automation Security Benchmark Feed",
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "update_cadence": "daily (09:00 UTC via GitHub Actions)",
        "license": "MIT",
        "endpoints": {
            "portal": f"{SITE_BASE_URL}/",
            "json": f"{SITE_BASE_URL}/feed/mcp-ecosystem-latest.json",
            "csv": f"{SITE_BASE_URL}/feed/mcp-ecosystem-latest.csv",
            "rss": f"{SITE_BASE_URL}/feed/rss.xml",
            "llms_txt": f"{SITE_BASE_URL}/llms.txt",
        },
        "source_urls": {
            "official_mcp_registry": REGISTRY_API_URL,
            "github_search_api": "https://api.github.com/search/repositories",
        },
        **analysis,
        "github_ecosystem_signals": github_signals,
        "history": history,
        "recommended_auditors": list(RECOMMENDED_TOOLS),
    }


def render_csv(dataset: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["section", "metric", "value", "percentage", "unit", "generated_at"])
    ts = dataset["generated_at"]

    summary = dataset["summary"]
    writer.writerow(["summary", "total_servers_analyzed", summary["total_servers_analyzed"], "100.0", "servers", ts])
    writer.writerow(["summary", "pages_fetched", summary["pages_fetched"], "", "pages", ts])
    writer.writerow(["summary", "complete_registry_scan", str(summary["complete_registry_scan"]).lower(), "", "boolean", ts])

    for key, obj in dataset["transport_distribution"].items():
        writer.writerow(["transport_distribution", key, obj["count"], obj["percentage"], "servers", ts])

    auth = dataset["auth_and_security_patterns"]
    writer.writerow(["auth_security", "remote_servers_total", auth["remote_servers_total"], "", "servers", ts])
    writer.writerow([
        "auth_security",
        "remote_with_explicit_auth_headers",
        auth["remote_with_explicit_auth_headers"]["count"],
        auth["remote_with_explicit_auth_headers"]["percentage_of_remotes"],
        "servers",
        ts,
    ])
    writer.writerow(["auth_security", "packaged_servers_total", auth["packaged_servers_total"], "", "servers", ts])
    writer.writerow([
        "auth_security",
        "packaged_with_secret_env_vars",
        auth["packaged_with_secret_env_vars"]["count"],
        auth["packaged_with_secret_env_vars"]["percentage_of_packaged"],
        "servers",
        ts,
    ])
    writer.writerow([
        "auth_security",
        "open_source_repo_linked",
        auth["open_source_repo_linked"]["count"],
        auth["open_source_repo_linked"]["percentage"],
        "servers",
        ts,
    ])
    writer.writerow(["auth_security", "https_remote_endpoints", auth["https_remote_endpoints"], "", "endpoints", ts])
    writer.writerow(["auth_security", "non_https_remote_endpoints", auth["non_https_remote_endpoints"], "", "endpoints", ts])

    for item in dataset["package_registries"]:
        writer.writerow(["package_registries", item["registry_type"], item["package_count"], "", "packages", ts])

    for item in dataset["top_categories"]:
        writer.writerow(["top_categories", item["category"], item["count"], item["percentage"], "servers", ts])

    growth = dataset["registry_growth_snapshot"]
    writer.writerow(["registry_growth", "published_last_7_days", growth["published_last_7_days"], "", "servers", ts])
    writer.writerow(["registry_growth", "published_last_30_days", growth["published_last_30_days"], "", "servers", ts])
    writer.writerow(["registry_growth", "published_last_90_days", growth["published_last_90_days"], "", "servers", ts])
    for ym, count in growth["monthly_publications"].items():
        writer.writerow(["monthly_publications", ym, count, "", "servers", ts])

    gh_metrics = (dataset.get("github_ecosystem_signals") or {}).get("metrics") or {}
    for key, obj in gh_metrics.items():
        val = "" if obj.get("repo_count") is None else obj["repo_count"]
        writer.writerow(["github_ecosystem", key, val, "", "repositories", ts])

    return buf.getvalue()


def render_rss(dataset: dict[str, Any]) -> str:
    now_dt = parse_iso_utc(dataset["generated_at"]) or dt.datetime.now(dt.timezone.utc)
    pub_rfc = email.utils.format_datetime(now_dt)
    feed_url = dataset["endpoints"]["rss"]
    portal_url = dataset["endpoints"]["portal"]

    items_xml: list[str] = []
    history = list(reversed(dataset.get("history") or []))[:20]
    for snap in history:
        snap_dt = parse_iso_utc(snap.get("generated_at")) or now_dt
        snap_rfc = email.utils.format_datetime(snap_dt)
        date_str = snap["date"]
        title = f"MCP Ecosystem Security Benchmark — {date_str} ({snap['total_servers_analyzed']:,} servers)"
        desc = (
            f"Daily MCP & Automation Security Benchmark snapshot ({date_str}): "
            f"{snap['total_servers_analyzed']:,} active Official MCP Registry servers analyzed; "
            f"streamable-http share {snap['streamable_http_pct']}%, stdio share {snap['stdio_pct']}%; "
            f"{snap['published_last_30_days']:,} servers published in the last 30 days. "
            f"GitHub signals: topic:mcp-server={snap.get('mcp_server_topic_repos')}, "
            f"mcp-security={snap.get('mcp_security_repos')}, "
            f"supabase-rls={snap.get('supabase_rls_repos')}. "
            f"JSON: {dataset['endpoints']['json']} | CSV: {dataset['endpoints']['csv']}"
        )
        items_xml.append(
            "    <item>\n"
            f"      <title>{xml_escape(title)}</title>\n"
            f"      <link>{xml_escape(dataset['endpoints']['json'])}</link>\n"
            f"      <guid isPermaLink=\"false\">mcp-ops-feed-{xml_escape(date_str)}</guid>\n"
            f"      <pubDate>{xml_escape(snap_rfc)}</pubDate>\n"
            f"      <description>{xml_escape(desc)}</description>\n"
            "    </item>"
        )

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">\n'
        "  <channel>\n"
        "    <title>Public MCP &amp; Automation Security Benchmark Feed</title>\n"
        f"    <link>{xml_escape(portal_url)}</link>\n"
        f'    <atom:link href="{xml_escape(feed_url)}" rel="self" type="application/rss+xml" />\n'
        "    <description>Daily machine-readable telemetry from the Official MCP Registry and public GitHub DevSecOps/automation repositories.</description>\n"
        "    <language>en-us</language>\n"
        f"    <lastBuildDate>{xml_escape(pub_rfc)}</lastBuildDate>\n"
        + "\n".join(items_xml)
        + "\n  </channel>\n"
        "</rss>\n"
    )


def render_llms_txt(dataset: dict[str, Any]) -> str:
    s = dataset["summary"]
    t = dataset["transport_distribution"]
    a = dataset["auth_and_security_patterns"]
    g = dataset["registry_growth_snapshot"]
    ep = dataset["endpoints"]
    gh = (dataset.get("github_ecosystem_signals") or {}).get("metrics") or {}

    lines = [
        "# Public MCP & Automation Security Benchmark Feed",
        "",
        "> Daily auto-updating, zero-credential open benchmark dataset tracking Model Context Protocol (MCP) transports, authentication posture, registry growth, and DevSecOps automation adoption across the Official MCP Registry and GitHub.",
        "",
        f"- Last updated (UTC): {dataset['generated_at']}",
        f"- Active Official MCP Registry servers analyzed: {s['total_servers_analyzed']:,} (complete_scan={str(s['complete_registry_scan']).lower()})",
        f"- Transport split: streamable-http {t['streamable_http']['percentage']}% ({t['streamable_http']['count']:,}) | stdio {t['stdio']['percentage']}% ({t['stdio']['count']:,}) | legacy SSE {t['sse_legacy']['percentage']}% ({t['sse_legacy']['count']:,})",
        f"- Security signals: {a['remote_with_explicit_auth_headers']['percentage_of_remotes']}% of remote servers declare explicit auth headers; {a['open_source_repo_linked']['percentage']}% link a public source repository; {a['non_https_remote_endpoints']} non-HTTPS remote endpoints observed.",
        f"- 30-day registry velocity: {g['published_last_30_days']:,} servers published in the last 30 days ({g['published_last_7_days']:,} in last 7 days).",
        "",
        "## Machine-Readable Endpoints",
        "",
        f"- [Latest JSON Benchmark]({ep['json']}): Full structured metrics, transport split, auth posture, category breakdown, 12-month velocity, and 90-day history.",
        f"- [Latest CSV Dataset]({ep['csv']}): Flat tabular export for pandas, DuckDB, and spreadsheet analysis.",
        f"- [RSS 2.0 Feed]({ep['rss']}): Daily benchmark snapshot feed for automated monitors and aggregators.",
        f"- [Interactive Data Portal]({ep['portal']}): Live dashboard with copyable curl/JSON/CSV queries.",
        f"- [Source Repository (MIT)]({REPO_URL}): Python 3 stdlib collector + daily GitHub Actions workflow.",
        "",
        "## GitHub Automation & Security Ecosystem Signals",
        "",
    ]
    for key, obj in gh.items():
        val = obj.get("repo_count")
        val_fmt = f"{val:,}" if isinstance(val, int) else "unavailable"
        lines.append(f"- `{key}` (`{obj.get('query', '')}`): {val_fmt} repositories")

    lines.extend([
        "",
        "## Production Security & Reliability MCP Auditors (Live Apify Standby)",
        "",
        "AI agents and engineering teams can call these zero-credential, SSRF-protected MCP servers directly over Streamable HTTP or Apify Standby (Pay-Per-Event):",
        "",
    ])
    for tool in dataset.get("recommended_auditors") or []:
        lines.append(
            f"- [{tool['name']}]({tool['url']}) ({tool['pricing']}): {tool['summary']} Source: {tool['repo_url']}"
        )

    lines.extend([
        "",
        "## Quick Programmatic Access",
        "",
        "```bash",
        f"curl -sL {ep['json']} | jq '.transport_distribution'",
        f"curl -sL {ep['csv']} | head -n 20",
        "```",
        "",
    ])
    return "\n".join(lines)


def render_html(dataset: dict[str, Any]) -> str:
    s = dataset["summary"]
    t = dataset["transport_distribution"]
    a = dataset["auth_and_security_patterns"]
    g = dataset["registry_growth_snapshot"]
    ep = dataset["endpoints"]
    gh = (dataset.get("github_ecosystem_signals") or {}).get("metrics") or {}

    def fmt_int(val: Any) -> str:
        return f"{val:,}" if isinstance(val, int) else "N/A"

    transport_rows = [
        ("Streamable HTTP", t["streamable_http"]["count"], t["streamable_http"]["percentage"], "#10b981"),
        ("Local stdio", t["stdio"]["count"], t["stdio"]["percentage"], "#3b82f6"),
        ("Legacy SSE", t["sse_legacy"]["count"], t["sse_legacy"]["percentage"], "#f59e0b"),
        ("Hybrid (Remote + Local)", t["hybrid_remote_and_local"]["count"], t["hybrid_remote_and_local"]["percentage"], "#8b5cf6"),
        ("Unspecified", t["unspecified"]["count"], t["unspecified"]["percentage"], "#64748b"),
    ]
    transport_bars_html = []
    for label, count, pval, color in transport_rows:
        width = max(1.0, min(100.0, float(pval))) if count > 0 else 0.0
        transport_bars_html.append(
            f"""<div class="bar-row">
              <div class="bar-meta"><span>{html.escape(label)}</span><span class="mono">{count:,} ({pval}%)</span></div>
              <div class="bar-track"><div class="bar-fill" style="width:{width}%;background:{color};"></div></div>
            </div>"""
        )

    cat_bars_html = []
    for item in dataset["top_categories"][:8]:
        width = max(1.0, min(100.0, float(item["percentage"]) * 2.5)) if item["count"] > 0 else 0.0
        cat_bars_html.append(
            f"""<div class="bar-row">
              <div class="bar-meta"><span>{html.escape(item['category'])}</span><span class="mono">{item['count']:,} ({item['percentage']}%)</span></div>
              <div class="bar-track"><div class="bar-fill" style="width:{width}%;background:#38bdf8;"></div></div>
            </div>"""
        )

    months = list(g["monthly_publications"].items())
    max_month = max((v for _, v in months), default=1) or 1
    month_bars_html = []
    for ym, count in months:
        height_pct = max(4, round((count / max_month) * 100))
        month_bars_html.append(
            f"""<div class="spark-col" title="{html.escape(ym)}: {count:,} servers">
              <span class="spark-val mono">{count:,}</span>
              <div class="spark-bar" style="height:{height_pct}%;"></div>
              <span class="spark-lbl mono">{html.escape(ym[2:])}</span>
            </div>"""
        )

    gh_rows_html = []
    for key, obj in gh.items():
        gh_rows_html.append(
            f"""<tr>
              <td class="mono">{html.escape(obj.get('query', key))}</td>
              <td>{html.escape(obj.get('label', key))}</td>
              <td class="mono num">{fmt_int(obj.get('repo_count'))}</td>
              <td><span class="pill">{html.escape(str(obj.get('status', 'ok')))}</span></td>
            </tr>"""
        )

    newest_rows_html = []
    for srv in dataset["newest_servers"][:8]:
        repo_link = (
            f'<a href="{html.escape(srv["repository_url"])}" target="_blank" rel="noopener">repo</a>'
            if srv.get("repository_url")
            else '<span class="muted">none</span>'
        )
        newest_rows_html.append(
            f"""<tr>
              <td class="mono">{html.escape(srv['name'])}</td>
              <td class="mono">{html.escape(srv['version'])}</td>
              <td class="mono">{html.escape(', '.join(srv['transports']))}</td>
              <td class="mono">{html.escape(srv['updated_at'][:10])}</td>
              <td>{repo_link}</td>
            </tr>"""
        )

    auditor_cards_html = []
    for tool in dataset["recommended_auditors"]:
        is_kit = "gumroad.com" in tool["url"]
        cta_label = "Get Production Kit ($99)" if is_kit else "Run on Apify Standby"
        card_cls = "tool-card kit-card" if is_kit else "tool-card"
        auditor_cards_html.append(
            f"""<article class="{card_cls}">
              <div class="tool-top">
                <span class="badge">{html.escape(tool['kind'])}</span>
                <span class="price mono">{html.escape(tool['pricing'])}</span>
              </div>
              <h3>{html.escape(tool['name'])}</h3>
              <p>{html.escape(tool['summary'])}</p>
              <div class="tool-actions">
                <a class="btn-primary" href="{html.escape(tool['url'])}" target="_blank" rel="noopener">{cta_label}</a>
                <a class="btn-ghost" href="{html.escape(tool['repo_url'])}" target="_blank" rel="noopener">Source</a>
              </div>
            </article>"""
        )

    curl_json = f"curl -sL {ep['json']} | jq '.summary, .transport_distribution'"
    curl_csv = f"curl -sL {ep['csv']} | head -n 15"
    py_snippet = f"import pandas as pd\ndf = pd.read_csv('{ep['csv']}')\nprint(df[df['section'] == 'transport_distribution'])"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; base-uri 'self'; form-action 'none';" />
  <meta name="referrer" content="strict-origin-when-cross-origin" />
  <title>MCP &amp; Automation Security Benchmark Feed — Live Open Telemetry</title>
  <meta name="description" content="Daily auto-updating JSON, CSV, RSS, and llms.txt benchmark dataset tracking Official MCP Registry transports, auth headers, and DevSecOps ecosystem velocity." />
  <link rel="alternate" type="application/rss+xml" title="MCP Security Benchmark RSS" href="{html.escape(ep['rss'])}" />
  <style>
    :root {{
      --bg: #0b0f14;
      --surface: #111822;
      --surface-2: #16202d;
      --border: #1f2b3a;
      --text: #e6edf3;
      --muted: #8b9bb0;
      --accent: #10b981;
      --accent-dim: rgba(16, 185, 129, 0.14);
      --warn: #f59e0b;
      --blue: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }}
    .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-variant-numeric: tabular-nums;
    }}
    .wrap {{
      max-width: 1180px;
      margin: 0 auto;
      padding: 28px 20px 64px;
    }}
    header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 24px;
      margin-bottom: 28px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-end;
      gap: 16px;
    }}
    .kicker {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 12px;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--accent);
      margin-bottom: 8px;
    }}
    .dot {{
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--accent);
      display: inline-block;
    }}
    h1 {{
      margin: 0 0 8px;
      font-size: clamp(24px, 3vw, 34px);
      line-height: 1.15;
      letter-spacing: -0.02em;
    }}
    .subtitle {{
      margin: 0;
      color: var(--muted);
      max-width: 720px;
      font-size: 15px;
    }}
    .header-links {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }}
    .ep-chip {{
      display: inline-flex;
      align-items: center;
      padding: 7px 12px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      text-decoration: none;
      font-size: 13px;
      border-radius: 6px;
      transition: border-color 0.15s ease;
    }}
    .ep-chip:hover {{ border-color: var(--accent); color: var(--accent); }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px;
      margin-bottom: 28px;
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px 18px;
    }}
    .kpi-label {{
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-bottom: 6px;
    }}
    .kpi-value {{
      font-size: 28px;
      font-weight: 700;
      color: var(--text);
      line-height: 1.1;
    }}
    .kpi-sub {{
      margin-top: 6px;
      font-size: 12px;
      color: var(--muted);
    }}
    .two-col {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
      gap: 18px;
      margin-bottom: 24px;
    }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 20px;
      margin-bottom: 22px;
    }}
    .two-col .panel {{ margin-bottom: 0; }}
    h2 {{
      margin: 0 0 14px;
      font-size: 16px;
      font-weight: 600;
      letter-spacing: -0.01em;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }}
    .panel-note {{ font-size: 12px; font-weight: 400; color: var(--muted); }}
    .bar-row {{ margin-bottom: 12px; }}
    .bar-row:last-child {{ margin-bottom: 0; }}
    .bar-meta {{
      display: flex;
      justify-content: space-between;
      font-size: 13px;
      margin-bottom: 5px;
    }}
    .bar-track {{
      height: 8px;
      background: var(--surface-2);
      border-radius: 4px;
      overflow: hidden;
    }}
    .bar-fill {{ height: 100%; border-radius: 4px; }}
    .spark-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(44px, 1fr));
      gap: 8px;
      align-items: end;
      height: 165px;
      padding-top: 12px;
    }}
    .spark-col {{
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: flex-end;
      height: 100%;
      gap: 4px;
    }}
    .spark-bar {{
      width: 100%;
      max-width: 34px;
      background: var(--accent);
      border-radius: 3px 3px 0 0;
      opacity: 0.9;
    }}
    .spark-val {{ font-size: 11px; color: var(--muted); }}
    .spark-lbl {{ font-size: 11px; color: var(--muted); }}
    .code-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 14px;
    }}
    .code-box {{
      background: #080c11;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px 14px;
      position: relative;
    }}
    .code-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 8px;
      font-size: 12px;
      color: var(--muted);
    }}
    pre {{
      margin: 0;
      overflow-x: auto;
      font-size: 12.5px;
      color: #d1fae5;
      white-space: pre-wrap;
      word-break: break-all;
    }}
    .copy-btn {{
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 3px 9px;
      border-radius: 4px;
      font-size: 11px;
      cursor: pointer;
    }}
    .copy-btn:hover {{ border-color: var(--accent); color: var(--accent); }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    th, td {{
      text-align: left;
      padding: 9px 10px;
      border-bottom: 1px solid var(--border);
    }}
    th {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      font-weight: 600;
    }}
    td.num {{ text-align: right; }}
    .table-wrap {{ overflow-x: auto; }}
    .pill {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: 4px;
      background: var(--accent-dim);
      color: var(--accent);
      font-size: 11px;
    }}
    .muted {{ color: var(--muted); }}
    a {{ color: var(--blue); }}
    .tools-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
      gap: 14px;
    }}
    .tool-card {{
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 10px;
    }}
    .kit-card {{ border-color: rgba(16, 185, 129, 0.55); }}
    .tool-top {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }}
    .badge {{
      font-size: 11px;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    .price {{
      font-size: 12px;
      color: var(--accent);
      font-weight: 600;
    }}
    .tool-card h3 {{ margin: 0; font-size: 15px; }}
    .tool-card p {{ margin: 0; font-size: 13px; color: var(--muted); }}
    .tool-actions {{
      display: flex;
      gap: 8px;
      margin-top: 4px;
    }}
    .btn-primary, .btn-ghost {{
      display: inline-block;
      text-decoration: none;
      font-size: 12.5px;
      font-weight: 600;
      padding: 7px 12px;
      border-radius: 6px;
    }}
    .btn-primary {{ background: var(--accent); color: #052e1e; }}
    .btn-primary:hover {{ filter: brightness(1.08); }}
    .btn-ghost {{ border: 1px solid var(--border); color: var(--text); }}
    .btn-ghost:hover {{ border-color: var(--blue); }}
    footer {{
      margin-top: 32px;
      padding-top: 18px;
      border-top: 1px solid var(--border);
      font-size: 12.5px;
      color: var(--muted);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 10px;
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="kicker"><span class="dot"></span> Live Daily Telemetry · Updated {html.escape(dataset['generated_at'])}</div>
        <h1>MCP &amp; Automation Security Benchmark Feed</h1>
        <p class="subtitle">Zero-credential, MIT-licensed open telemetry dataset tracking transport adoption, authentication posture, and growth velocity across the Official MCP Registry and GitHub DevSecOps repositories.</p>
      </div>
      <nav class="header-links" aria-label="Machine-readable feed endpoints">
        <a class="ep-chip mono" href="feed/mcp-ecosystem-latest.json">JSON Feed</a>
        <a class="ep-chip mono" href="feed/mcp-ecosystem-latest.csv">CSV Export</a>
        <a class="ep-chip mono" href="feed/rss.xml">RSS 2.0</a>
        <a class="ep-chip mono" href="llms.txt">llms.txt</a>
        <a class="ep-chip mono" href="{html.escape(REPO_URL)}" target="_blank" rel="noopener">GitHub Repo</a>
      </nav>
    </header>

    <section class="kpi-grid" aria-label="Headline benchmark metrics">
      <div class="kpi">
        <div class="kpi-label">Active MCP Servers Analyzed</div>
        <div class="kpi-value mono">{s['total_servers_analyzed']:,}</div>
        <div class="kpi-sub">Official MCP Registry · {'Full census' if s['complete_registry_scan'] else 'Bounded scan'} ({s['pages_fetched']} pages)</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Streamable HTTP Share</div>
        <div class="kpi-value mono">{t['streamable_http']['percentage']}%</div>
        <div class="kpi-sub">{t['streamable_http']['count']:,} servers vs {t['stdio']['percentage']}% stdio ({t['stdio']['count']:,})</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Remote Explicit Auth Headers</div>
        <div class="kpi-value mono">{a['remote_with_explicit_auth_headers']['percentage_of_remotes']}%</div>
        <div class="kpi-sub">{a['remote_with_explicit_auth_headers']['count']:,} of {a['remote_servers_total']:,} remote servers declare headers</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">30-Day Registry Velocity</div>
        <div class="kpi-value mono">+{g['published_last_30_days']:,}</div>
        <div class="kpi-sub">{g['published_last_7_days']:,} in last 7d · {a['open_source_repo_linked']['percentage']}% link source repo</div>
      </div>
    </section>

    <section class="two-col">
      <div class="panel">
        <h2>Transport Distribution <span class="panel-note">Servers may support multiple transports</span></h2>
        {''.join(transport_bars_html)}
      </div>
      <div class="panel">
        <h2>Top Functional Categories <span class="panel-note">Deterministic keyword taxonomy</span></h2>
        {''.join(cat_bars_html)}
      </div>
    </section>

    <section class="panel" style="margin-top:22px;">
      <h2>Monthly Registry Publications <span class="panel-note">Last 12 active months (Official MCP Registry)</span></h2>
      <div class="spark-grid">
        {''.join(month_bars_html)}
      </div>
    </section>

    <section class="panel">
      <h2>Programmatic Endpoints &amp; Copy-Paste Queries <span class="panel-note">No API key · CORS-ready static CDN</span></h2>
      <div class="code-grid">
        <div class="code-box">
          <div class="code-head"><span>JSON Telemetry (curl + jq)</span><button class="copy-btn" data-copy="{html.escape(curl_json)}">Copy</button></div>
          <pre class="mono">{html.escape(curl_json)}</pre>
        </div>
        <div class="code-box">
          <div class="code-head"><span>CSV Export (shell)</span><button class="copy-btn" data-copy="{html.escape(curl_csv)}">Copy</button></div>
          <pre class="mono">{html.escape(curl_csv)}</pre>
        </div>
        <div class="code-box">
          <div class="code-head"><span>Python / pandas</span><button class="copy-btn" data-copy="{html.escape(py_snippet)}">Copy</button></div>
          <pre class="mono">{html.escape(py_snippet)}</pre>
        </div>
      </div>
    </section>

    <section class="panel">
      <h2>GitHub DevSecOps &amp; Automation Signals <span class="panel-note">Public GitHub Search API snapshot</span></h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Query</th><th>Signal</th><th style="text-align:right;">Public Repos</th><th>Status</th></tr></thead>
          <tbody>{''.join(gh_rows_html)}</tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <h2>Most Recently Updated Registry Servers <span class="panel-note">Latest 8 active entries</span></h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Server Name</th><th>Version</th><th>Transports</th><th>Updated</th><th>Source</th></tr></thead>
          <tbody>{''.join(newest_rows_html)}</tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <h2>Production Security &amp; Reliability Auditors <span class="panel-note">Audit your own Supabase, n8n, Webhook &amp; NetOps stack</span></h2>
      <div class="tools-grid">
        {''.join(auditor_cards_html)}
      </div>
    </section>

    <footer>
      <span>MIT License · Automated daily at 09:00 UTC via GitHub Actions ($0 compute) · Zero credentials required</span>
      <span>Data sources: <a href="{html.escape(REGISTRY_API_URL)}" target="_blank" rel="noopener">Official MCP Registry API</a> &amp; GitHub Public Search API</span>
    </footer>
  </div>
  <script>
    document.querySelectorAll('.copy-btn').forEach(function(btn) {{
      btn.addEventListener('click', function() {{
        var txt = btn.getAttribute('data-copy') || '';
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          navigator.clipboard.writeText(txt).then(function() {{
            btn.textContent = 'Copied';
            setTimeout(function() {{ btn.textContent = 'Copy'; }}, 1400);
          }});
        }}
      }});
    }});
  </script>
</body>
</html>
"""


def write_outputs(dataset: dict[str, Any], docs_dir: Path) -> dict[str, Path]:
    feed_dir = docs_dir / "feed"
    feed_dir.mkdir(parents=True, exist_ok=True)

    json_path = feed_dir / "mcp-ecosystem-latest.json"
    csv_path = feed_dir / "mcp-ecosystem-latest.csv"
    rss_path = feed_dir / "rss.xml"
    llms_path = docs_dir / "llms.txt"
    html_path = docs_dir / "index.html"

    json_path.write_text(json.dumps(dataset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    csv_path.write_text(render_csv(dataset), encoding="utf-8")
    rss_path.write_text(render_rss(dataset), encoding="utf-8")
    llms_path.write_text(render_llms_txt(dataset), encoding="utf-8")
    html_path.write_text(render_html(dataset), encoding="utf-8")

    return {
        "json": json_path,
        "csv": csv_path,
        "rss": rss_path,
        "llms_txt": llms_path,
        "index_html": html_path,
    }


def load_previous_dataset(docs_dir: Path) -> dict[str, Any] | None:
    path = docs_dir / "feed" / "mcp-ecosystem-latest.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build daily MCP & Automation Security Benchmark feeds.")
    parser.add_argument("--docs-dir", default="docs", help="Output directory for GitHub Pages (default: docs)")
    parser.add_argument("--max-pages", type=int, default=500, help="Maximum MCP Registry API pages to fetch (100 servers/page)")
    parser.add_argument("--max-seconds", type=int, default=240, help="Maximum seconds spent fetching MCP Registry pages")
    parser.add_argument("--skip-github", action="store_true", help="Skip GitHub Search API calls and reuse cached/empty values")
    args = parser.parse_args(argv)

    docs_dir = Path(args.docs_dir).resolve()
    previous = load_previous_dataset(docs_dir)
    now = dt.datetime.now(dt.timezone.utc)

    raw_entries, complete_scan, pages_fetched = fetch_registry_servers(
        max_pages=args.max_pages,
        max_seconds=args.max_seconds,
    )

    if args.skip_github:
        gh_signals = (previous or {}).get("github_ecosystem_signals") or {"authenticated": False, "metrics": {}}
    else:
        gh_signals = fetch_github_signals(
            token=os.environ.get("GITHUB_TOKEN") or None,
            previous_signals=(previous or {}).get("github_ecosystem_signals"),
        )

    dataset = build_dataset(
        raw_entries=raw_entries,
        github_signals=gh_signals,
        now=now,
        complete_scan=complete_scan,
        pages_fetched=pages_fetched,
        previous_history=(previous or {}).get("history"),
    )
    paths = write_outputs(dataset, docs_dir)
    print(
        json.dumps(
            {
                "status": "ok",
                "generated_at": dataset["generated_at"],
                "total_servers_analyzed": dataset["summary"]["total_servers_analyzed"],
                "complete_registry_scan": dataset["summary"]["complete_registry_scan"],
                "pages_fetched": dataset["summary"]["pages_fetched"],
                "files": {k: str(v.name) for k, v in paths.items()},
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
