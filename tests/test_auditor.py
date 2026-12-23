"""Unit tests for 2027 SaaS Auth & API Deprecation Auditor."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from src.catalog import DEPRECATION_CATALOG, PLATFORM_LABELS
from src.github_fetcher import is_scannable_path, parse_github_repo_url
from src.main import main, run_audit
from src.scanner import audit_files, render_markdown_report, scan_text


class TestSaaSAuthDeprecationScanner(unittest.TestCase):
    REF_DATE = dt.date(2026, 12, 22)

    def test_catalog_entries_have_sources_and_valid_dates(self) -> None:
        self.assertGreaterEqual(len(DEPRECATION_CATALOG), 12)
        for entry in DEPRECATION_CATALOG:
            self.assertIn(entry.platform, PLATFORM_LABELS)
            self.assertTrue(entry.source_url.startswith("https://"), entry.id)
            dt.date.fromisoformat(entry.shutdown_date)
            dt.date.fromisoformat(entry.notice_date)
            self.assertTrue(entry.recommended_replacement.strip(), entry.id)
            self.assertTrue(entry.migration_note.strip(), entry.id)

    def test_shopify_non_expiring_offline_tokens(self) -> None:
        code = (
            'const authUrl = `https://${shop}/admin/oauth/access_token?expiring=0`;\n'
            'const token = process.env.SHOPIFY_OFFLINE_TOKEN;\n'
        )
        hits = scan_text("apps/shopify.ts", code, self.REF_DATE)
        ids = {h["canonicalId"] for h in hits}
        self.assertIn("shopify-offline-token-jan1-new-install", ids)
        self.assertIn("shopify-offline-token-apr1-403", ids)
        by_id = {h["canonicalId"]: h for h in hits}
        self.assertEqual(by_id["shopify-offline-token-jan1-new-install"]["shutdownDate"], "2027-01-01")
        self.assertEqual(by_id["shopify-offline-token-jan1-new-install"]["severity"], "CRITICAL")
        self.assertEqual(by_id["shopify-offline-token-apr1-403"]["shutdownDate"], "2027-04-01")

    def test_atlassian_connect_descriptor_and_sdk(self) -> None:
        hits = scan_text(
            "jira-app/atlassian-connect.json",
            '{"key": "my-app", "authentication": {"type": "jwt"}}\n',
            self.REF_DATE,
        )
        self.assertTrue(any(h["canonicalId"] == "atlassian-connect-descriptor" for h in hits))
        self.assertEqual(hits[0]["shutdownDate"], "2027-01-31")

        sdk_hits = scan_text("package.json", '{"dependencies": {"atlassian-connect-express": "^8.0.0"}}\n', self.REF_DATE)
        self.assertTrue(any(h["canonicalId"] == "atlassian-connect-sdk-usage" for h in sdk_hits))

    def test_slack_get_head_with_body(self) -> None:
        py_code = 'requests.get("https://slack.com/api/conversations.history", json={"channel": "C123"})\n'
        hits = scan_text("bot/slack.py", py_code, self.REF_DATE)
        self.assertTrue(any(h["canonicalId"] == "slack-get-head-with-body" for h in hits))
        self.assertEqual(hits[0]["shutdownDate"], "2027-02-17")

        js_code = (
            'const url = "https://slack.com/api/users.list";\n'
            'fetch(url, { method: "GET", body: JSON.stringify({}) });\n'
        )
        js_hits = scan_text("bot/slack.js", js_code, self.REF_DATE)
        self.assertTrue(any(h["canonicalId"] == "slack-fetch-get-body" for h in js_hits))

    def test_salesforce_oauth_and_soap_login(self) -> None:
        oauth_code = (
            'url = "https://login.salesforce.com/services/oauth2/token"\n'
            'payload = {"grant_type": "password", "username": user, "password": pw}\n'
        )
        hits = scan_text("crm/sf_auth.py", oauth_code, self.REF_DATE)
        self.assertTrue(any(h["canonicalId"] == "salesforce-oauth-username-password" for h in hits))
        self.assertEqual(hits[0]["shutdownDate"], "2027-02-20")

        soap_code = 'endpoint = "https://login.salesforce.com/services/Soap/u/60.0"\n<urn:login>\n'
        soap_hits = scan_text("crm/soap.xml", soap_code, self.REF_DATE)
        self.assertTrue(any(h["canonicalId"] == "salesforce-soap-login" for h in soap_hits))
        self.assertEqual(soap_hits[0]["shutdownDate"], "2027-01-31")

    def test_hubspot_v4_and_legacy_associations(self) -> None:
        code = (
            'POST https://api.hubapi.com/crm/v4/objects/contacts/123/associations/companies/456\n'
            'GET https://api.hubapi.com/crm/v4/owners\n'
        )
        hits = scan_text("crm/hubspot.py", code, self.REF_DATE)
        ids = {h["canonicalId"] for h in hits}
        self.assertIn("hubspot-crm-v4-associations", ids)
        self.assertIn("hubspot-v4-api-unsupported", ids)
        for h in hits:
            self.assertEqual(h["shutdownDate"], "2027-03-30")

    def test_bigcommerce_storefront_token_with_and_without_cors(self) -> None:
        unsafe = 'url = "https://api.bigcommerce.com/stores/abc/v3/storefront/api-token"\n'
        hits = scan_text("store/bc.py", unsafe, self.REF_DATE)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["shutdownDate"], "2027-03-31")

        safe = 'POST /v3/storefront/api-token {"allowed_cors_origins": ["https://shop.example.com"]}\n'
        safe_hits = scan_text("store/bc_safe.py", safe, self.REF_DATE)
        self.assertEqual(safe_hits, [])

    def test_chrome_web_store_v1_to_v2_rules(self) -> None:
        code = (
            'POST https://www.googleapis.com/upload/chromewebstore/v1.1/items\n'
            'POST https://www.googleapis.com/chromewebstore/v1.1/items/abcdef/publish\n'
            'POST https://www.googleapis.com/chromewebstore/v1.1/items/abcdef/publish?acknowledgeDeprecation=true\n'
        )
        hits = scan_text("scripts/publish_ext.sh", code, self.REF_DATE)
        ids = {h["canonicalId"] for h in hits}
        self.assertIn("cws-v1-new-publisher-cutoff", ids)
        self.assertIn("cws-v1-acknowledge-deprecation", ids)
        self.assertIn("cws-v1-endpoint-shutdown", ids)

        ack_hits = [h for h in hits if h["canonicalId"] == "cws-v1-acknowledge-deprecation"]
        self.assertEqual(len(ack_hits), 1)
        self.assertEqual(ack_hits[0]["line"], 2)

        by_id = {h["canonicalId"]: h for h in hits}
        self.assertEqual(by_id["cws-v1-new-publisher-cutoff"]["shutdownDate"], "2026-12-10")
        self.assertEqual(by_id["cws-v1-new-publisher-cutoff"]["status"], "PASSED")
        self.assertEqual(by_id["cws-v1-acknowledge-deprecation"]["shutdownDate"], "2027-04-06")
        self.assertEqual(by_id["cws-v1-endpoint-shutdown"]["shutdownDate"], "2027-06-30")

    def test_zendesk_api_token_auth(self) -> None:
        code = 'auth = (f"{email}/token:{os.environ[\'ZENDESK_API_TOKEN\']}")\n'
        hits = scan_text("support/zendesk.py", code, self.REF_DATE)
        self.assertTrue(any(h["canonicalId"] == "zendesk-api-token-auth" for h in hits))
        self.assertEqual(hits[0]["shutdownDate"], "2027-04-30")

    def test_filters_platforms_days_ahead_and_passed(self) -> None:
        code = (
            'const token = process.env.SHOPIFY_OFFLINE_TOKEN;\n'
            'const zd = process.env.ZENDESK_API_TOKEN;\n'
            'POST https://www.googleapis.com/upload/chromewebstore/v1.1/items\n'
        )
        only_zendesk = scan_text("mix.ts", code, self.REF_DATE, platforms=["zendesk"])
        self.assertEqual({h["platform"] for h in only_zendesk}, {"zendesk"})

        upcoming = scan_text("mix.ts", code, self.REF_DATE, include_already_shutdown=False)
        self.assertFalse(any(h["shutdownDate"] == "2026-12-10" for h in upcoming))

        soon = scan_text("mix.ts", code, self.REF_DATE, days_ahead=30, include_already_shutdown=False)
        self.assertEqual(soon, [])

    def test_audit_files_and_markdown_report(self) -> None:
        files = [
            ("app/shopify.ts", "const t = process.env.SHOPIFY_OFFLINE_TOKEN;\n"),
            ("app/clean.py", 'print("hello world")\n'),
        ]
        report = audit_files(files, source="test/repo@main", reference_date="2026-12-22")
        self.assertEqual(report["filesScanned"], 2)
        self.assertEqual(report["filesWithFindings"], 1)
        self.assertEqual(report["totalFindings"], 1)
        self.assertEqual(report["overallUrgency"], "HIGH")
        self.assertEqual(report["countsByPlatform"], {"shopify": 1})

        md = render_markdown_report(report)
        self.assertIn("Prioritized Migration Checklist", md)
        self.assertIn("shopify-offline-token-apr1-403", md)
        self.assertIn("https://shopify.dev/", md)

    def test_cli_outputs_json_markdown_and_dataset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            input_path = tmp_path / "input.json"
            out_dir = tmp_path / "out"
            input_path.write_text(
                json.dumps(
                    {
                        "referenceDate": "2026-12-22",
                        "snippets": [
                            {
                                "path": "support/zendesk.py",
                                "content": "ZENDESK_API_TOKEN=abc123\n",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rc = main(["--cli", "--input", str(input_path), "--output-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            output = json.loads((out_dir / "OUTPUT.json").read_text(encoding="utf-8"))
            dataset = json.loads((out_dir / "dataset.json").read_text(encoding="utf-8"))
            md = (out_dir / "REPORT.md").read_text(encoding="utf-8")
            self.assertEqual(output["totalFindings"], 1)
            self.assertEqual(len(dataset), 1)
            self.assertIn("zendesk-api-token-auth", md)

    def test_run_audit_requires_input(self) -> None:
        with self.assertRaises(ValueError):
            asyncio.run(run_audit({}))


class TestGitHubFetcherHelpers(unittest.TestCase):
    def test_parse_github_repo_url(self) -> None:
        owner, repo, branch = parse_github_repo_url("https://github.com/Shoomaii/saas-auth-deprecation-auditor-actor")
        self.assertEqual((owner, repo, branch), ("Shoomaii", "saas-auth-deprecation-auditor-actor", None))

        owner, repo, branch = parse_github_repo_url("https://github.com/foo/bar/tree/release/v2")
        self.assertEqual((owner, repo, branch), ("foo", "bar", "release/v2"))

        owner, repo, branch = parse_github_repo_url("https://github.com/foo/bar.git", branch_override="dev")
        self.assertEqual((owner, repo, branch), ("foo", "bar", "dev"))

    def test_is_scannable_path(self) -> None:
        self.assertTrue(is_scannable_path("src/main.py", 1024))
        self.assertTrue(is_scannable_path("atlassian-connect.json", 512))
        self.assertTrue(is_scannable_path("soap/login.wsdl", 2048))
        self.assertTrue(is_scannable_path(".env.example", 500))
        self.assertFalse(is_scannable_path("node_modules/pkg/index.js", 500))
        self.assertFalse(is_scannable_path("package-lock.json", 5000))
        self.assertFalse(is_scannable_path("assets/logo.png", 2048))
        self.assertFalse(is_scannable_path("src/huge.py", 500_000))


if __name__ == "__main__":
    unittest.main()
