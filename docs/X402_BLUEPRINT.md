# x402 HTTP 402 Edge Blueprint (Zero-Spend Design Doc)

> **Status:** Blueprint only. No live wallet keys, no payment addresses, no crypto spend, and no deployed Worker.

This document outlines how to expose the **2027 SaaS Auth & API Deprecation Auditor** `/audit` endpoint later as a pay-per-call **HTTP 402 (x402)** Cloudflare Worker without changing the core scanner or Apify Actor architecture.

## Architecture Overview

```text
Client / AI Agent
   │
   │  POST /audit  { "repoUrl": "...", "snippets": [...] }
   ▼
Cloudflare Worker (x402 Edge Gate)
   ├── No X-PAYMENT / PAYMENT-SIGNATURE header?
   │     └── Return HTTP 402 Payment Required
   │         Header: PAYMENT-REQUIRED (base64 JSON price + asset + network + payTo placeholder)
   │
   ├── Valid payment header present?
   │     ├── Verify & settle via configured x402 Facilitator URL
   │     ├── Forward request body to Apify Actor sync endpoint:
   │     │     POST https://api.apify.com/v2/acts/shoomaii~saas-auth-deprecation-auditor/run-sync-get-dataset-items
   │     └── Return HTTP 200 OK + JSON report
   │         Header: PAYMENT-RESPONSE (settlement receipt)
```

## Pricing & Tier Mapping (Proposed)

| Endpoint | Suggested Per-Call Price | Payload Limit | Upstream |
| --- | ---: | --- | --- |
| `POST /audit` (snippets only) | `$0.02` | Up to 20 inline snippets (<= 250 KB total) | Apify Actor sync run |
| `POST /audit` (GitHub repo) | `$0.05` | Up to `maxFiles: 150` | Apify Actor sync run |
| `GET /health` | Free (`200 OK`) | — | Static edge response |
| `GET /catalog` | Free (`200 OK`) | — | Rule IDs, dates, source URLs |

## Required Worker Environment Variables (Placeholders Only)

Set these only when you decide to deploy later via `wrangler secret put`:

- `APIFY_TOKEN` — Scoped Apify API token with run permission for `shoomaii/saas-auth-deprecation-auditor`.
- `X402_FACILITATOR_URL` — x402 facilitator base URL (use testnet first, e.g. Base Sepolia).
- `X402_PAY_TO` — Receiver address configured at deploy time (intentionally omitted here).
- `X402_NETWORK` — Network identifier (e.g. `base-sepolia` for staging).
- `X402_ASSET` — Settlement token contract/identifier configured at deploy time.

## Request / Response Contract

### `POST /audit` Request

```json
{
  "snippets": [
    {
      "path": "src/shopify.ts",
      "content": "const url = `https://${shop}/admin/oauth/access_token?expiring=0`;"
    }
  ],
  "platforms": ["shopify"],
  "referenceDate": "2026-12-22"
}
```

### `402 Payment Required` Response

```http
HTTP/1.1 402 Payment Required
Content-Type: application/json
PAYMENT-REQUIRED: <base64-encoded payment requirement object>

{
  "error": "Payment Required",
  "protocol": "x402",
  "endpoint": "/audit",
  "amountUsd": "0.02"
}
```

### `200 OK` Response

Returns the standard `OUTPUT` JSON payload from `src/scanner.py` (`overallUrgency`, `filesScanned`, `totalFindings`, `migrationChecklist`, `findings`).

## Security & Safety Checklist Before Going Live

1. Test end-to-end on a testnet facilitator (`base-sepolia`) with zero real funds.
2. Enforce request size caps, timeout limits (25s), and rate limiting per client IP.
3. Validate `repoUrl` strictly against `https://github.com/<owner>/<repo>` to prevent SSRF.
4. Keep `APIFY_TOKEN` in Worker secrets—never commit keys, tokens, or wallet credentials.
5. Add an idempotency/nonce check so replayed payment headers cannot trigger duplicate Actor runs.
