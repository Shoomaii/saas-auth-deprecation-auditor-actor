"""Verified 2027 SaaS Auth & API deprecation catalog.

Verified against official vendor changelogs and documentation on 2026-12-22:
- Shopify: https://shopify.dev/changelog/posts/migrate-to-expiring-offline-access-tokens-before-january-2027
- Atlassian Connect: https://www.atlassian.com/blog/development/getting-ready-for-connect-end-of-support
- Slack: https://docs.slack.dev/changelog/2026-11-get-head-requests-with-body
- Salesforce OAuth: https://help.salesforce.com/s/articleView?id=005461279&language=en_US&type=1
- Salesforce SOAP login(): https://help.salesforce.com/s/articleView?id=005132110&language=en_US&type=1
- HubSpot v4: https://developers.hubspot.com/changelog/deprecating-support-for-hubspot-v4-apis
- BigCommerce: https://docs.bigcommerce.com/developer/api-reference/rest/admin/authentication-apis/storefront-api-tokens/overview
- Chrome Web Store API v1->v2: https://developer.chrome.com/docs/webstore/api/migration
- Zendesk API tokens: https://developer.zendesk.com/documentation/authentication/oauth-migration/
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class DeprecationEntry:
    id: str
    platform: str  # "shopify" | "atlassian" | "slack" | "salesforce" | "hubspot" | "bigcommerce" | "chrome_web_store" | "zendesk"
    kind: str  # "auth" | "endpoint" | "descriptor" | "protocol" | "token" | "api_version"
    category: str
    shutdown_date: str  # ISO YYYY-MM-DD (primary enforcement/cutoff date)
    notice_date: str  # ISO YYYY-MM-DD
    source_url: str
    recommended_replacement: str
    migration_note: str
    base_severity: str = "HIGH"  # fallback floor when >90d out: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    milestones: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    pattern: str | None = None
    # When set, the regex only fires if this regex also matches anywhere in the same file
    require_file_pattern: str | None = None
    # When set, the regex only fires if this regex does NOT match the matched line
    exclude_line_pattern: str | None = None
    # When set, match against the file path instead of file contents
    match_path_pattern: str | None = None


CATALOG_LAST_VERIFIED = "2026-12-22"

PLATFORM_LABELS = {
    "shopify": "Shopify",
    "atlassian": "Atlassian Connect",
    "slack": "Slack",
    "salesforce": "Salesforce",
    "hubspot": "HubSpot",
    "bigcommerce": "BigCommerce",
    "chrome_web_store": "Chrome Web Store API",
    "zendesk": "Zendesk",
}

DEPRECATION_CATALOG: List[DeprecationEntry] = [
    # -------------------------------------------------------------------------
    # SHOPIFY — Non-expiring offline access tokens
    # -------------------------------------------------------------------------
    DeprecationEntry(
        id="shopify-offline-token-jan1-new-install",
        platform="shopify",
        kind="auth",
        category="oauth_tokens",
        shutdown_date="2027-01-01",
        notice_date="2026-10-27",
        milestones=(
            "2026-04-01: Public apps created on/after this date cannot use non-expiring offline tokens",
            "2026-12-01: New custom and merchant-created apps must use expiring offline tokens",
            "2027-01-01: Public apps using non-expiring offline tokens are delisted & blocked from new installs",
            "2027-01-15: Merchants see warnings in Shopify admin",
            "2027-04-01: Affected Admin API requests return HTTP 403",
        ),
        source_url="https://shopify.dev/changelog/posts/migrate-to-expiring-offline-access-tokens-before-january-2027",
        recommended_replacement="Expiring offline access tokens (expiring=1 + refresh_token) or application-only access tokens",
        migration_note=(
            "Public apps still requesting or storing non-expiring offline tokens face App Store delisting "
            "and new-install blocking on Jan 1, 2027. Update OAuth token exchange to request expiring offline "
            "tokens (1h access token + rotating refresh_token) or migrate to application-only access tokens."
        ),
        base_severity="CRITICAL",
        pattern=r"(?i)(?:expiring\s*=\s*0|['\"]expiring['\"]\s*[:=]\s*(?:0|false)|useOnlineTokens\s*[:=]\s*false|isOnline\s*[:=]\s*false)",
        require_file_pattern=r"(?i)(?:shopify|myshopify|X-Shopify-Access-Token|admin/oauth/access_token)",
    ),
    DeprecationEntry(
        id="shopify-offline-token-apr1-403",
        platform="shopify",
        kind="token",
        category="oauth_tokens",
        shutdown_date="2027-04-01",
        notice_date="2026-10-27",
        milestones=(
            "2027-01-01: Delisting and new-install restriction for public apps",
            "2027-04-01: Admin API requests using non-expiring offline tokens return HTTP 403",
        ),
        source_url="https://shopify.dev/docs/apps/build/authentication-authorization/migrate-to-expiring-offline-access-tokens",
        recommended_replacement="Rotating expiring offline token stored with expires_at + refresh_token",
        migration_note=(
            "On April 1, 2027, Shopify Admin GraphQL/REST requests using non-expiring offline tokens "
            "(or delegate tokens with no expiry / lifetime > 24h) return HTTP 403. Replace static offline "
            "token env vars/headers with a token manager that refreshes before expiry."
        ),
        base_severity="HIGH",
        pattern=r"(?i)(?:SHOPIFY_OFFLINE_TOKEN|offline_access_token|SHOPIFY_ADMIN_OFFLINE_TOKEN|shpat_[A-Za-z0-9_]{12,}|shpca_[A-Za-z0-9_]{12,})",
    ),
    # -------------------------------------------------------------------------
    # ATLASSIAN CONNECT — End of support
    # -------------------------------------------------------------------------
    DeprecationEntry(
        id="atlassian-connect-descriptor",
        platform="atlassian",
        kind="descriptor",
        category="app_framework",
        shutdown_date="2027-01-31",
        notice_date="2025-01-31",
        milestones=(
            "2025-09: Marketplace stopped accepting new Connect apps",
            "2026-03: Apps with a Connect descriptor can no longer receive updates",
            "2027-01-31: Connect end of support begins (security-only critical fixes; features may break without notice)",
        ),
        source_url="https://www.atlassian.com/blog/development/getting-ready-for-connect-end-of-support",
        recommended_replacement="Atlassian Forge (manifest.yml + Forge runtime/remote)",
        migration_note=(
            "Atlassian Connect enters end of support on Jan 31, 2027. Use Atlassian's conversion tooling "
            "to migrate atlassian-connect.json descriptors and modules to Forge manifest.yml before compatibility "
            "gaps break Jira/Confluence integrations."
        ),
        base_severity="HIGH",
        match_path_pattern=r"(?i)(?:^|/)atlassian-connect\.json$",
    ),
    DeprecationEntry(
        id="atlassian-connect-sdk-usage",
        platform="atlassian",
        kind="auth",
        category="app_framework",
        shutdown_date="2027-01-31",
        notice_date="2025-01-31",
        milestones=(
            "2027-01-31: Atlassian Connect end of support begins",
        ),
        source_url="https://developer.atlassian.com/platform/adopting-forge-from-connect/connect-end-of-support-private-apps/",
        recommended_replacement="Atlassian Forge (@forge/api, Forge Remote, OAuth 2.0 3LO)",
        migration_note=(
            "Legacy Connect SDKs (atlassian-connect-express, atlassian-connect-spring-boot) and Connect JWT "
            "descriptors are unsupported after Jan 31, 2027. Migrate custom/private and Marketplace apps to Forge."
        ),
        base_severity="HIGH",
        pattern=r"(?i)(?:atlassian-connect-express|atlassian-connect-spring-boot|atlassian-connect\.json|AC_LOCAL_BASE_URL)",
    ),
    # -------------------------------------------------------------------------
    # SLACK — GET/HEAD requests carrying a body
    # -------------------------------------------------------------------------
    DeprecationEntry(
        id="slack-get-head-with-body",
        platform="slack",
        kind="protocol",
        category="http_transport",
        shutdown_date="2027-02-17",
        notice_date="2026-11-16",
        milestones=(
            "2027-02-17: Slack Web API rejects GET/HEAD requests carrying a body (HTTP 400 / 403 at CloudFront edge)",
        ),
        source_url="https://docs.slack.dev/changelog/2026-11-get-head-requests-with-body",
        recommended_replacement="Query string parameters (params=) with Authorization: Bearer header, or switch to POST",
        migration_note=(
            "Starting Feb 17, 2027, Slack Web API rejects HTTP GET and HEAD requests that carry a body "
            "(even an empty {}). Move arguments to query string params (for GET) or switch to POST. "
            "If using Slack CLI, upgrade to v4.12.0+ and pass key=value instead of --json."
        ),
        base_severity="HIGH",
        pattern=r"(?i)(?:(?:requests|httpx|session|client)\.get\([^)\n]*slack\.com/api[^)\n]*\b(?:data|json)\s*=|axios\.get\([^)\n]*slack\.com/api[^)\n]*\bdata\s*:|slack\s+api\s+[^\n]*--json)",
    ),
    DeprecationEntry(
        id="slack-fetch-get-body",
        platform="slack",
        kind="protocol",
        category="http_transport",
        shutdown_date="2027-02-17",
        notice_date="2026-11-16",
        milestones=(
            "2027-02-17: Slack Web API rejects GET/HEAD requests carrying a body (HTTP 400 / 403)",
        ),
        source_url="https://docs.slack.dev/changelog/2026-11-get-head-requests-with-body",
        recommended_replacement="Remove body on GET/HEAD and use URLSearchParams, or use method: 'POST'",
        migration_note=(
            "Detected a GET/HEAD request with a body option in a file that calls Slack Web API. "
            "Move parameters to query string or change the HTTP method to POST before Feb 17, 2027."
        ),
        base_severity="HIGH",
        pattern=r"""(?i)\bmethod\s*[:=]\s*['"](?:GET|HEAD)['"][^\n]{0,120}\b(?:body|data|json|form_params)\s*[:=]""",
        require_file_pattern=r"(?i)slack\.com/api",
    ),
    # -------------------------------------------------------------------------
    # SALESFORCE — OAuth 2.0 Username-Password Flow & SOAP login()
    # -------------------------------------------------------------------------
    DeprecationEntry(
        id="salesforce-oauth-username-password",
        platform="salesforce",
        kind="auth",
        category="oauth_tokens",
        shutdown_date="2027-02-20",
        notice_date="2026-10-14",
        milestones=(
            "2027-02-20: Salesforce retires OAuth 2.0 username-password flow (returns invalid_grant: authentication failure)",
        ),
        source_url="https://help.salesforce.com/s/articleView?id=005461279&language=en_US&type=1",
        recommended_replacement="OAuth 2.0 Client Credentials Flow (server-to-server) or Web-Server Flow with PKCE (user login)",
        migration_note=(
            "Salesforce enforces retirement of the OAuth 2.0 username-password flow on Feb 20, 2027 across "
            "all editions. Migrate server-to-server integrations to Client Credentials Flow or JWT Bearer Flow, "
            "and interactive apps to Web-Server Flow with PKCE."
        ),
        base_severity="CRITICAL",
        pattern=r"""(?i)(?:grant_type\s*=\s*password|['"]grant_type['"]\s*[:=]\s*['"]password['"])""",
        require_file_pattern=r"(?i)(?:salesforce\.com|force\.com|/services/oauth2/token|SF_PASSWORD|SALESFORCE_PASSWORD)",
    ),
    DeprecationEntry(
        id="salesforce-soap-login",
        platform="salesforce",
        kind="auth",
        category="soap_auth",
        shutdown_date="2027-01-31",
        notice_date="2026-10-20",
        milestones=(
            "2026-12-01: Use Any API Auth permission required for SOAP login()",
            "2026-12-15: Sandbox enforcement (broad-IP security token & 6-month inactivity disablement)",
            "2027-01-31: Production enforcement (broad-IP security token & 6-month inactivity disablement)",
            "2027-06-01: Summer '27 full retirement of SOAP login() in API v31.0-64.0 (already unavailable in v65.0+)",
        ),
        source_url="https://help.salesforce.com/s/articleView?id=005132110&language=en_US&type=1",
        recommended_replacement="External Client App (ECA) + OAuth 2.0 Client Credentials or JWT Bearer Flow",
        migration_note=(
            "Salesforce enforces SOAP login() restrictions in production on Jan 31, 2027 (disabled if unused "
            "for 6 months; security token required for broad IP ranges) and fully retires SOAP login() in "
            "API versions 31.0-64.0 in Summer '27. Migrate authentication to External Client Apps + OAuth 2.0."
        ),
        base_severity="HIGH",
        pattern=r"(?i)(?:<urn:login\b|/services/Soap/[cuT]/\d+\.\d+|SalesforceLogin\s*\(|\bsforce\.login\s*\()",
    ),
    # -------------------------------------------------------------------------
    # HUBSPOT — v4 APIs & legacy CRM association routes
    # -------------------------------------------------------------------------
    DeprecationEntry(
        id="hubspot-crm-v4-associations",
        platform="hubspot",
        kind="endpoint",
        category="crm_api",
        shutdown_date="2027-03-30",
        notice_date="2026-05-21",
        milestones=(
            "2027-03-30: HubSpot v4 APIs move to unsupported state (no bug fixes, updates, or stability guarantees)",
        ),
        source_url="https://developers.hubspot.com/changelog/deprecating-support-for-hubspot-v4-apis",
        recommended_replacement="Date-based API versioning (e.g. /crm/2026-09/... or latest 2027-03 GA)",
        migration_note=(
            "HubSpot v4 CRM association endpoints and legacy /crm-associations/v1/ routes lose support on "
            "Mar 30, 2027. Migrate directly to HubSpot's date-based API version (e.g. 2026-09) rather than "
            "moving between semantic versions."
        ),
        base_severity="HIGH",
        pattern=r"(?i)(?:/crm/v4/objects/[^\s'\"`)]*/associations\b|/crm/v4/associations\b|/crm-associations/v1\b)",
    ),
    DeprecationEntry(
        id="hubspot-v4-api-unsupported",
        platform="hubspot",
        kind="api_version",
        category="crm_api",
        shutdown_date="2027-03-30",
        notice_date="2026-05-21",
        milestones=(
            "2027-03-30: HubSpot v4 APIs unsupported (Marketplace apps may lose certification/recertification)",
        ),
        source_url="https://developers.hubspot.com/changelog/deprecating-support-for-hubspot-v4-apis",
        recommended_replacement="Date-based API version (e.g. 2026-09 or 2027-03 GA)",
        migration_note=(
            "HubSpot's semantic v4 API paths (/crm/v4/, /automation/v4/, /v4/objects/) become unsupported on "
            "Mar 30, 2027. Update base paths to date-based versioning (2026-09 recommended target) and validate "
            "response schemas."
        ),
        base_severity="HIGH",
        pattern=r"(?i)(?:api\.hubapi\.com/(?:crm|automation|marketing)/v4\b|/crm/v4/|/automation/v4/)",
    ),
    # -------------------------------------------------------------------------
    # BIGCOMMERCE — Pre-July-2026 storefront tokens
    # -------------------------------------------------------------------------
    DeprecationEntry(
        id="bigcommerce-storefront-token-s2s",
        platform="bigcommerce",
        kind="token",
        category="storefront_auth",
        shutdown_date="2027-03-31",
        notice_date="2026-06-30",
        milestones=(
            "2026-06-30: Storefront tokens created after this date cannot be used for server-to-server (s2s) or without allowed_cors_origins",
            "2027-03-31: Pre-July-2026 storefront tokens lose s2s support and CORS-less tokens are rejected",
        ),
        source_url="https://docs.bigcommerce.com/developer/api-reference/rest/admin/authentication-apis/storefront-api-tokens/overview",
        recommended_replacement="BigCommerce Private API Tokens for s2s; allowed_cors_origins on browser storefront tokens",
        migration_note=(
            "On Mar 31, 2027, BigCommerce storefront tokens created on or before June 30, 2026 stop working "
            "for server-to-server (s2s) requests, and storefront tokens without allowed_cors_origins are rejected. "
            "Switch server-side GraphQL calls to private tokens and explicitly configure allowed_cors_origins for browser tokens."
        ),
        base_severity="HIGH",
        pattern=r"(?i)(?:/v3/storefront/api-token\b|BC_STOREFRONT_TOKEN|BIGCOMMERCE_STOREFRONT_TOKEN)",
        exclude_line_pattern=r"(?i)allowed_cors_origins",
    ),
    # -------------------------------------------------------------------------
    # CHROME WEB STORE API v1 -> v2
    # -------------------------------------------------------------------------
    DeprecationEntry(
        id="cws-v1-new-publisher-cutoff",
        platform="chrome_web_store",
        kind="endpoint",
        category="chrome_web_store_v1",
        shutdown_date="2026-12-10",
        notice_date="2026-12-10",
        milestones=(
            "2026-12-10: New publisher v1 registrations closed (403 Forbidden for new publishers)",
            "2027-01: Deprecation HTTP headers appear on all v1 responses",
            "2027-04-06: acknowledgeDeprecation=true required on all v1 requests",
            "2027-06-30: All v1 endpoints permanently shut down (404 Not Found)",
        ),
        source_url="https://developer.chrome.com/docs/webstore/api/migration",
        recommended_replacement="Create initial item manually in Developer Dashboard, then use v2 POST :upload / :publish",
        migration_note=(
            "Chrome Web Store API v2 removes the legacy v1 item-insert endpoint (POST /upload/chromewebstore/v1.1/items). "
            "New publishers created after Dec 10, 2026 receive 403 Forbidden on v1. Create the initial listing manually "
            "in the Developer Dashboard and migrate automation to chromewebstore.googleapis.com/v2/publishers/{id}/items/{id}."
        ),
        base_severity="CRITICAL",
        pattern=r"(?i)(?:POST\s+/upload/chromewebstore/v1\.1/items(?!/)|/upload/chromewebstore/v1\.1/items(?:\s|['\"`?]|$))",
    ),
    DeprecationEntry(
        id="cws-v1-acknowledge-deprecation",
        platform="chrome_web_store",
        kind="endpoint",
        category="chrome_web_store_v1",
        shutdown_date="2027-04-06",
        notice_date="2026-12-10",
        milestones=(
            "2027-04-06: Existing v1 requests rejected unless acknowledgeDeprecation=true is included",
            "2027-06-30: Final v1 shutdown (404 Not Found)",
        ),
        source_url="https://developer.chrome.com/docs/webstore/api/migration",
        recommended_replacement="Interim: append ?acknowledgeDeprecation=true; permanent: migrate to API v2",
        migration_note=(
            "Starting Apr 6, 2027, Chrome Web Store API v1 requests without acknowledgeDeprecation=true are blocked. "
            "Add acknowledgeDeprecation=true only as a short-term bridge while migrating to v2 endpoints "
            "(:upload, :fetchStatus, :publish, :setPublishedDeployPercentage) before Jun 30, 2027."
        ),
        base_severity="HIGH",
        pattern=r"(?i)(?:googleapis\.com/(?:upload/)?chromewebstore/v1\.1/items/[^\s'\"`)]*)",
        exclude_line_pattern=r"(?i)acknowledgeDeprecation\s*=\s*true",
    ),
    DeprecationEntry(
        id="cws-v1-endpoint-shutdown",
        platform="chrome_web_store",
        kind="api_version",
        category="chrome_web_store_v1",
        shutdown_date="2027-06-30",
        notice_date="2026-12-10",
        milestones=(
            "2026-12-10: New publisher cutoff",
            "2027-04-06: acknowledgeDeprecation=true required",
            "2027-06-30: Final shutdown (Sunset: Wed, 30 Jun 2027 07:00:00 GMT, HTTP 404)",
        ),
        source_url="https://developer.chrome.com/blog/cws-updates-dec-2026",
        recommended_replacement="chromewebstore.googleapis.com/v2/publishers/{PUBLISHER_ID}/items/{EXTENSION_ID}",
        migration_note=(
            "Chrome Web Store API v1 permanently shuts down on Jun 30, 2027. Route all requests to "
            "chromewebstore.googleapis.com v2 using your Publisher ID UUID, replace publishTarget with "
            "Dashboard visibility settings, and handle AIP-193 JSON error responses."
        ),
        base_severity="MEDIUM",
        pattern=r"(?i)(?:/chromewebstore/v1\.1/|\bpublishTarget\b|chromewebstore-upload)",
    ),
    # -------------------------------------------------------------------------
    # ZENDESK — API token authentication shutdown
    # -------------------------------------------------------------------------
    DeprecationEntry(
        id="zendesk-api-token-auth",
        platform="zendesk",
        kind="auth",
        category="api_tokens",
        shutdown_date="2027-04-30",
        notice_date="2026-06-01",
        milestones=(
            "2026-07-28: Unused API tokens (30d+) auto-deactivated; new accounts blocked from API tokens",
            "2026-10-27: New API token creation blocked for all accounts",
            "2027-04-30: Forced permanent deactivation of all Zendesk API tokens (no reactivation)",
        ),
        source_url="https://developer.zendesk.com/documentation/authentication/oauth-migration/",
        recommended_replacement="Zendesk OAuth 2.0 access tokens (with refresh token rotation)",
        migration_note=(
            "Zendesk permanently shuts down API token authentication across Ticketing, Help Center, and Voice APIs "
            "on Apr 30, 2027. Create a dedicated OAuth client per integration and replace {email}/token:{api_token} "
            "Basic Auth with Authorization: Bearer OAuth access tokens."
        ),
        base_severity="HIGH",
        pattern=r"(?i)(?:ZENDESK_API_TOKEN|ZENDESK_TOKEN|/token\s*[:'\"]|email/token\b)",
    ),
]
