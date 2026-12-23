# 2027 SaaS Auth & API Deprecation Auditor

Scan any **public GitHub repository** or **inline code/config snippets** for verified 2027 SaaS authentication and API breaking changes—before they return `400`, `403`, or `404` in production.

Outputs:
- **`OUTPUT` (JSON):** Structured audit report with urgency score, counts by platform/date/severity, prioritized `migrationChecklist`, and exact `file:line:column` findings with official source URLs.
- **`REPORT.md` (Markdown):** Shareable migration checklist ready for Slack, Notion, or GitHub PRs.
- **Dataset rows:** One flat row per finding for automated triage, spreadsheets, or CI gates.

---

## Covered 2027 Deprecations (Verified Dec 22, 2026)

| Platform | Rule / Pattern | Key Cutoff Date | Impact & Fix |
| --- | --- | --- | --- |
| **Chrome Web Store API** | v1 new-publisher `POST /upload/chromewebstore/v1.1/items` | **Dec 10, 2026** | New publishers receive `403 Forbidden`; initialize items in Developer Dashboard and use API v2. |
| **Shopify** | Non-expiring offline access tokens (`expiring=0`) | **Jan 1, 2027** | Public apps delisted & blocked from new installs; migrate to expiring offline tokens or app-only tokens. |
| **Atlassian Connect** | `atlassian-connect.json` & Connect SDKs | **Jan 31, 2027** | End of support begins; migrate apps to Atlassian Forge (`manifest.yml`). |
| **Salesforce** | SOAP `login()` API call | **Jan 31, 2027** *(Summer '27 full removal)* | Production enforcement for 6-mo unused orgs & broad-IP security token; migrate to External Client Apps + OAuth 2.0. |
| **Slack** | Web API `GET`/`HEAD` requests carrying a body | **Feb 17, 2027** | Returns HTTP `400`/`403`; move arguments to query string (`params=`) or use `POST`. |
| **Salesforce** | OAuth 2.0 username-password flow (`grant_type=password`) | **Feb 20, 2027** | Retired across all editions (`invalid_grant`); use Client Credentials or Web-Server Flow with PKCE. |
| **HubSpot** | v4 APIs & legacy CRM association routes (`/crm/v4/`, `/crm-associations/v1`) | **Mar 30, 2027** | Moves to unsupported status; migrate to date-based API versioning (`2026-09` / `2027-03`). |
| **BigCommerce** | Pre-July-2026 storefront tokens (s2s / no `allowed_cors_origins`) | **Mar 31, 2027** | Stops supporting server-to-server & CORS-less requests; use private API tokens for s2s. |
| **Shopify** | Non-expiring offline tokens (Admin API enforcement) | **Apr 1, 2027** | Admin REST/GraphQL requests return HTTP `403`. |
| **Chrome Web Store API** | v1 requests missing `acknowledgeDeprecation=true` | **Apr 6, 2027** | Rejected unless `?acknowledgeDeprecation=true` is included during final transition. |
| **Zendesk** | API token authentication (`{email}/token:{token}`) | **Apr 30, 2027** | Forced permanent deactivation across Ticketing, Help Center, and Voice APIs; migrate to OAuth 2.0. |
| **Chrome Web Store API** | v1 endpoints (`chromewebstore/v1.1/*`) | **Jun 30, 2027** | Permanent shutdown (`404 Not Found`); migrate to `chromewebstore.googleapis.com` v2. |

Every finding links back to the official vendor changelog or migration guide inside `src/catalog.py`.

---

## Input Example (Apify Actor)

```json
{
  "repoUrl": "https://github.com/owner/repo",
  "maxFiles": 150,
  "platforms": [],
  "daysAhead": 0,
  "includeAlreadyShutdown": true,
  "snippets": [
    {
      "path": "src/shopify.ts",
      "content": "const url = `https://${shop}/admin/oauth/access_token?expiring=0`;"
    }
  ]
}
```

## Standalone CLI Usage

```bash
python3 -m unittest discover -s tests -v

python3 -m src.main --cli \
  --input sample_input.json \
  --output-dir ./audit_out
```

Writes `./audit_out/OUTPUT.json`, `./audit_out/REPORT.md`, and `./audit_out/dataset.json`.

## x402 HTTP 402 Edge Blueprint

See [`docs/X402_BLUEPRINT.md`](docs/X402_BLUEPRINT.md) for a zero-spend blueprint detailing how to expose `/audit` as an HTTP 402 pay-per-call Cloudflare Worker later (no live wallets or deployment included).

## License

MIT — © 2026 Shoomaii
