# EAA & WCAG 2.2 E-Commerce Accessibility Auditor

Deterministic, `robots.txt`-compliant **European Accessibility Act (EAA — Directive (EU) 2019/882 / EN 301 549 / WCAG 2.2 Level AA)** & checkout readiness auditor for **Shopify, WooCommerce, Magento, Next.js, and custom storefronts**.

Since **June 28, 2025** (actively enforced across EU member states in 2025–2026), e-commerce businesses selling to EU consumers are legally required to provide accessible product discovery, cart, and checkout experiences — and EU regulators / the European Disability Forum explicitly warn that third-party JavaScript overlay widgets alone do **not** establish EN 301 549 conformity.

---

## What It Audits Across Storefronts & Checkout Flows

| Audit Pillar | Standard Mapping | Deterministic Checks Performed |
| :--- | :--- | :--- |
| **1. Document, Language & Viewport Scaling** | `WCAG 3.1.1`, `2.4.2`, `1.4.4` | Missing `<html lang="...">`, empty `<title>`, and mobile viewport scaling locks (`user-scalable=no` or `maximum-scale < 2.0`). |
| **2. Product & Storefront Media** | `WCAG 1.1.1` | `<img>` tags missing `alt` attributes entirely while distinguishing valid decorative `alt=""` images from product gallery images. |
| **3. Forms, Search & Checkout** | `WCAG 1.3.1`, `1.3.5`, `3.3.2`, `4.1.2` | Unlabeled `<input>`, `<select>`, and `<textarea>` fields (including placeholder-only traps) plus missing `autocomplete` tokens on customer email/name/phone/address fields. |
| **4. Buttons, Cart Icons & Links** | `WCAG 2.4.4`, `4.1.2` | Icon-only cart/search/menu `<button>` and `<a href>` elements with zero accessible text, `aria-label`, or SVG/image labels, plus ambiguous `"Click here"` links. |
| **5. Headings & Landmarks** | `WCAG 1.3.1`, `2.4.1`, `2.4.6` | Missing `<h1>`, skipped heading hierarchy (`<h1>` -> `<h3>`), missing `<main>` landmark, and missing keyboard skip-to-content links. |
| **6. Overlay Widget Risk Flag** | `EAA / EN 301 549 Advisory` | Detects superficial overlay toolbars (`accessiBe`, `UserWay`, `EqualWeb`, `AudioEye`, `MaxAccess`, `User1st`, `FACIL'iti`) and flags regulatory non-reliance warnings. |
| **7. EAA Legal Statement & Stack** | `Directive (EU) 2019/882 Art. 13` | Checks for `/accessibility` or `Accessibility Statement` links and fingerprints `Shopify`, `WooCommerce`, `Magento`, `Next.js`, or `Custom` storefronts. |

---

## Input Configuration

```json
{
  "startUrls": [
    { "url": "https://khoaphan.dev" }
  ],
  "maxPagesPerSite": 5,
  "respectRobotsTxt": true,
  "timeoutSecs": 15
}
```

- **Smart Storefront Route Discovery:** When `maxPagesPerSite > 1`, the crawler automatically prioritizes internal `/checkout`, `/cart`, `/products`, `/collections`, `/accessibility`, and `/contact` routes on the same domain.
- **Built-in SSRF Protection:** Blocks localhost, loopback, link-local cloud metadata (`169.254.169.254`), and RFC1918 private IPs across initial requests and HTTP redirects.

---

## Sample Output Item (`Dataset` + `EAA_AUDIT_REPORT.md`)

In addition to structured JSON dataset items (`site_summary` and `page_audit`) ready for **n8n, Make, Zapier, CI pipelines, and MCP agents**, every run writes a ready-to-share **`EAA_AUDIT_REPORT.md`** into the Apify Default Key-Value Store for non-technical store owners and agencies.

```json
{
  "record_type": "page_audit",
  "domain": "example-shop.eu",
  "url": "https://example-shop.eu/checkout",
  "page_type": "checkout",
  "http_status": 200,
  "score_0_to_100": 64,
  "eaa_readiness_verdict": "HIGH_RISK_EAA_NON_COMPLIANT",
  "platform_detected": "Shopify",
  "overlay_widget_detected": "accessiBe",
  "has_accessibility_statement_link": false,
  "pages_audited": 1,
  "critical_violations_count": 2,
  "warnings_count": 2,
  "violations": [
    {
      "rule_id": "EAA-FORM-UNLABELED-INPUT",
      "severity": "critical",
      "wcag_criterion": "WCAG 2.2 SC 1.3.1, 3.3.2 & 4.1.2 (AA) / EN 301 549 9.3.3.2",
      "element_selector": "input[name=\"email\"]",
      "html_snippet": "<input name=\"email\" placeholder=\"Email address\" type=\"email\"/>",
      "issue": "Form/checkout control <input> has no associated programmatic label (currently relies only on placeholder='Email address', which disappears when typing).",
      "fix_instruction": "Connect a visible <label for=\"field-id\">Field Name</label> to the input's id, or add an explicit aria-label attribute so screen-reader and voice-control shoppers can complete forms and checkout."
    }
  ],
  "audited_at_utc": "2026-11-27T03:35:00Z"
}
```

---

## Author & Custom EAA Remediation / CI Integration

**Author:** Khoa Phan — [https://khoaphan.dev](https://khoaphan.dev)  
**Contact:** `khoa@khoaphan.dev` (custom EAA storefront remediation, Playwright authenticated checkout testing, GitHub Actions CI accessibility gates, and MCP / agency white-label integrations).

---

## Self-Hosted Docker / Gumroad Kit
- **Self-Hosted API (`$19` — Instant Download):** [KIT-03 — EAA / WCAG 2.2 Auditor API (Docker + FastAPI)](https://khoapster1.gumroad.com/l/eaa-wcag-auditor-api) for unlimited private storefront & CI/CD scans.
- **Live Apify Task Example:** [Audit Shopify EU Storefront (EAA / WCAG 2.2)](https://apify.com/khoaphan/eaa-accessibility-auditor/examples/audit-shopify-eu-storefront-eaa-wcag22) · **48h Storefront Remediation (`$65–$145`, 100% Async):** [khoaphan.dev/services](https://khoaphan.dev/services/?ref=gh-apify-eaa-readme)
