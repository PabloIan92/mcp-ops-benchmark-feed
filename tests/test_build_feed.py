"""Unit tests for scripts/build_feed.py."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_feed  # noqa: E402


def make_sample_entries() -> list[dict]:
    return [
        {
            "server": {
                "name": "io.example/supabase-rls-guard",
                "title": "Supabase RLS Security Auditor",
                "description": "Static SQL migration security audit for Supabase Row Level Security policies.",
                "version": "1.2.0",
                "websiteUrl": "https://example.com/supabase-rls",
                "repository": {"url": "https://github.com/example/supabase-rls-guard"},
                "remotes": [
                    {
                        "type": "streamable-http",
                        "url": "https://mcp.example.com/supabase",
                        "headers": [{"name": "Authorization", "isSecret": True}],
                    }
                ],
            },
            "_meta": {
                "io.modelcontextprotocol.registry/official": {
                    "status": "active",
                    "publishedAt": "2026-12-05T10:00:00Z",
                    "updatedAt": "2026-12-06T12:00:00Z",
                    "isLatest": True,
                }
            },
        },
        {
            "server": {
                "name": "io.example/n8n-local-runner",
                "title": "n8n Workflow Local MCP",
                "description": "Local stdio agent workflow helper for n8n pipelines.",
                "version": "0.9.1",
                "repository": {"url": "https://github.com/example/n8n-local"},
                "packages": [
                    {
                        "registryType": "npm",
                        "transport": {"type": "stdio"},
                        "environmentVariables": [{"name": "N8N_API_KEY", "isSecret": True}],
                    }
                ],
            },
            "_meta": {
                "io.modelcontextprotocol.registry/official": {
                    "status": "active",
                    "publishedAt": "2026-11-20T08:30:00Z",
                    "updatedAt": "2026-11-21T09:00:00Z",
                    "isLatest": True,
                }
            },
        },
        {
            "server": {
                "name": "io.example/hybrid-monitor",
                "title": "Hybrid Uptime & Webhook Monitor",
                "description": "Observability trace and uptime alert server with remote SSE and local stdio.",
                "version": "2.0.0",
                "remotes": [{"type": "sse", "url": "http://legacy.example.com/sse"}],
                "packages": [
                    {
                        "registryType": "pypi",
                        "transport": {"type": "stdio"},
                        "environmentVariables": [],
                    }
                ],
            },
            "_meta": {
                "io.modelcontextprotocol.registry/official": {
                    "status": "active",
                    "publishedAt": "2026-09-15T14:00:00Z",
                    "updatedAt": "2026-09-15T14:00:00Z",
                    "isLatest": True,
                }
            },
        },
        # Duplicate older version of supabase-rls-guard to verify deduplication
        {
            "server": {
                "name": "io.example/supabase-rls-guard",
                "title": "Supabase RLS Security Auditor",
                "description": "Older version",
                "version": "1.0.0",
                "remotes": [{"type": "streamable-http", "url": "https://mcp.example.com/supabase"}],
            },
            "_meta": {
                "io.modelcontextprotocol.registry/official": {
                    "status": "active",
                    "publishedAt": "2026-08-01T10:00:00Z",
                    "updatedAt": "2026-08-01T10:00:00Z",
                    "isLatest": False,
                }
            },
        },
    ]


def make_sample_github_signals() -> dict:
    return {
        "authenticated": True,
        "metrics": {
            "mcp_server_topic_repos": {
                "query": "topic:mcp-server",
                "label": "Public GitHub repositories tagged topic:mcp-server",
                "repo_count": 53500,
                "status": "live",
            },
            "mcp_security_repos": {
                "query": "mcp security in:name,description",
                "label": "Public GitHub repositories mentioning MCP security",
                "repo_count": 7800,
                "status": "live",
            },
            "supabase_rls_repos": {
                "query": "supabase rls in:name,description",
                "label": "Public GitHub repositories focused on Supabase RLS",
                "repo_count": 1240,
                "status": "live",
            },
        },
    }


class TestBuildFeed(unittest.TestCase):
    def setUp(self) -> None:
        self.now = dt.datetime(2026, 12, 7, 21, 0, 0, tzinfo=dt.timezone.utc)
        self.dataset = build_feed.build_dataset(
            raw_entries=make_sample_entries(),
            github_signals=make_sample_github_signals(),
            now=self.now,
            complete_scan=True,
            pages_fetched=1,
            previous_history=[
                {
                    "date": "2026-12-06",
                    "generated_at": "2026-12-06T09:00:00Z",
                    "total_servers_analyzed": 2,
                    "streamable_http_pct": 50.0,
                    "stdio_pct": 50.0,
                    "published_last_30_days": 1,
                    "mcp_server_topic_repos": 53000,
                    "mcp_security_repos": 7700,
                    "supabase_rls_repos": 1200,
                }
            ],
        )

    def test_deduplication_and_summary(self) -> None:
        summary = self.dataset["summary"]
        self.assertEqual(summary["total_servers_analyzed"], 3)
        self.assertEqual(summary["raw_entries_fetched"], 4)
        self.assertTrue(summary["complete_registry_scan"])

    def test_transport_distribution(self) -> None:
        td = self.dataset["transport_distribution"]
        self.assertEqual(td["streamable_http"]["count"], 1)
        self.assertEqual(td["stdio"]["count"], 2)
        self.assertEqual(td["sse_legacy"]["count"], 1)
        self.assertEqual(td["remote_only"]["count"], 1)
        self.assertEqual(td["local_only"]["count"], 1)
        self.assertEqual(td["hybrid_remote_and_local"]["count"], 1)
        self.assertEqual(td["unspecified"]["count"], 0)

    def test_auth_and_security_patterns(self) -> None:
        auth = self.dataset["auth_and_security_patterns"]
        self.assertEqual(auth["remote_servers_total"], 2)
        self.assertEqual(auth["remote_with_explicit_auth_headers"]["count"], 1)
        self.assertEqual(auth["remote_with_explicit_auth_headers"]["percentage_of_remotes"], 50.0)
        self.assertEqual(auth["packaged_servers_total"], 2)
        self.assertEqual(auth["packaged_with_secret_env_vars"]["count"], 1)
        self.assertEqual(auth["open_source_repo_linked"]["count"], 2)
        self.assertEqual(auth["https_remote_endpoints"], 1)
        self.assertEqual(auth["non_https_remote_endpoints"], 1)

    def test_growth_windows_and_history(self) -> None:
        growth = self.dataset["registry_growth_snapshot"]
        self.assertEqual(growth["published_last_7_days"], 1)
        self.assertEqual(growth["published_last_30_days"], 2)
        self.assertEqual(growth["published_last_90_days"], 3)
        self.assertEqual(len(self.dataset["history"]), 2)
        self.assertEqual(self.dataset["history"][-1]["date"], "2026-12-07")

    def test_csv_schema_and_rows(self) -> None:
        csv_text = build_feed.render_csv(self.dataset)
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertGreaterEqual(len(rows), 15)
        self.assertEqual(
            list(rows[0].keys()),
            ["section", "metric", "value", "percentage", "unit", "generated_at"],
        )
        sections = {r["section"] for r in rows}
        self.assertTrue({"summary", "transport_distribution", "auth_security", "top_categories", "github_ecosystem"}.issubset(sections))

    def test_rss_valid_xml(self) -> None:
        rss_xml = build_feed.render_rss(self.dataset)
        root = ET.fromstring(rss_xml)
        self.assertEqual(root.tag, "rss")
        channel = root.find("channel")
        self.assertIsNotNone(channel)
        items = channel.findall("item")
        self.assertEqual(len(items), 2)
        self.assertIn("2026-12-07", items[0].findtext("title", ""))
        self.assertTrue(items[0].findtext("guid", "").startswith("mcp-ops-feed-"))

    def test_llms_txt_contains_endpoints_and_auditors(self) -> None:
        llms = build_feed.render_llms_txt(self.dataset)
        self.assertIn("mcp-ecosystem-latest.json", llms)
        self.assertIn("mcp-ecosystem-latest.csv", llms)
        self.assertIn("https://apify.com/pabloian92/mcp-supabase-rls-auditor", llms)
        self.assertIn("https://apify.com/pabloian92/mcp-n8n-reliability-auditor", llms)
        self.assertIn("https://apify.com/pabloian92/mcp-webhook-endpoint-auditor", llms)
        self.assertIn("https://apify.com/pabloian92/mcp-isp-network-auditor", llms)
        self.assertIn("https://pablian.gumroad.com/l/dtczmd", llms)

    def test_html_portal_and_write_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs_dir = Path(tmp) / "docs"
            paths = build_feed.write_outputs(self.dataset, docs_dir)
            for p in paths.values():
                self.assertTrue(p.is_file(), f"Missing output file: {p}")
            parsed_json = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(parsed_json["schema_version"], build_feed.SCHEMA_VERSION)
            html_body = paths["index_html"].read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", html_body)
            self.assertIn("http-equiv=\"Content-Security-Policy\"", html_body)
            self.assertIn("name=\"referrer\" content=\"strict-origin-when-cross-origin\"", html_body)
            self.assertIn("MCP &amp; Automation Security Benchmark Feed", html_body)
            self.assertIn("https://pablian.gumroad.com/l/dtczmd", html_body)
            self.assertNotIn(Path.home().as_posix(), html_body)

    def test_category_classifier(self) -> None:
        self.assertEqual(
            build_feed.classify_category("sec/rls", "Supabase RLS Security Audit", "Audit auth vulnerabilities"),
            "Security & Auditing",
        )
        self.assertEqual(
            build_feed.classify_category("db/pg", "Postgres SQL Connector", "Query postgres database tables"),
            "Databases & Storage",
        )


if __name__ == "__main__":
    unittest.main()
