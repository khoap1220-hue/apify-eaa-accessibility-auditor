from __future__ import annotations

import httpx
import pytest

from src.auditor import (
    audit_html_page,
    build_site_summary,
    detect_ecommerce_platform,
    discover_internal_storefront_links,
    is_safe_ip_address,
    render_markdown_audit_report,
    validate_public_url,
)
from src.main import extract_seed_urls

VALID_ACCESSIBLE_STORE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Nordic Wool Studio — Checkout Ready Store</title>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <header>
    <nav aria-label="Primary">
      <a href="/collections/all">Shop Collection</a>
      <a href="/cart" aria-label="View shopping cart (2 items)">Cart (2)</a>
    </nav>
  </header>
  <main id="main-content">
    <h1>Merino Crewneck Sweater</h1>
    <img src="/products/sweater-front.jpg" alt="Charcoal merino wool crewneck sweater, front view" />
    <img src="/assets/divider-wave.svg" alt="" />
    <h2>Express Newsletter &amp; Checkout Lookup</h2>
    <form action="/checkout" method="post">
      <label for="customer-email">Email address</label>
      <input id="customer-email" name="email" type="email" autocomplete="email" />
      <button type="submit">Continue to Checkout</button>
    </form>
  </main>
  <footer>
    <a href="/accessibility">Accessibility Statement (EAA)</a>
  </footer>
</body>
</html>
"""


def test_valid_accessible_page_scores_100_of_100() -> None:
    result = audit_html_page(VALID_ACCESSIBLE_STORE_HTML, "https://nordicwool.eu/products/sweater")
    assert result["score_0_to_100"] == 100
    assert result["eaa_readiness_verdict"] == "PASS_AUTOMATED_EAA_BASELINE"
    assert result["critical_violations_count"] == 0
    assert result["warnings_count"] == 0
    assert result["has_accessibility_statement_link"] is True
    assert result["overlay_widget_detected"] == ""
    assert result["page_type"] == "product"
    assert result["violations"] == []


def test_detects_viewport_pinch_zoom_block_and_missing_lang() -> None:
    html = """<!DOCTYPE html>
    <html>
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
      <title></title>
    </head>
    <body><main><h1>Store</h1></main><a href="/accessibility">Accessibility</a></body>
    </html>
    """
    result = audit_html_page(html, "https://shop.example.eu/")
    rule_ids = {v["rule_id"] for v in result["violations"]}
    assert "EAA-DOC-MISSING-LANG" in rule_ids
    assert "EAA-DOC-MISSING-TITLE" in rule_ids
    assert "EAA-DOC-ZOOM-DISABLED" in rule_ids
    assert result["critical_violations_count"] == 3
    assert result["eaa_readiness_verdict"] == "HIGH_RISK_EAA_NON_COMPLIANT"


def test_detects_unlabeled_checkout_input_and_missing_autocomplete() -> None:
    html = """<!DOCTYPE html>
    <html lang="de">
    <head><title>Kasse</title></head>
    <body>
      <main>
        <h1>Checkout</h1>
        <form id="checkout">
          <input type="email" name="customer_email" placeholder="E-Mail-Adresse" />
          <input type="hidden" name="csrf_token" value="xyz" />
        </form>
      </main>
      <footer><a href="/barrierefreiheit">Barrierefreiheit</a></footer>
    </body>
    </html>
    """
    result = audit_html_page(html, "https://shop.example.de/checkout")
    rule_ids = {v["rule_id"] for v in result["violations"]}
    assert "EAA-FORM-UNLABELED-INPUT" in rule_ids
    assert "EAA-FORM-MISSING-AUTOCOMPLETE" in rule_ids
    assert result["has_accessibility_statement_link"] is True
    assert result["page_type"] == "checkout"


def test_detects_icon_only_cart_button_and_empty_link() -> None:
    html = """<!DOCTYPE html>
    <html lang="en">
    <head><title>Cart</title></head>
    <body>
      <main>
        <h1>Your Cart</h1>
        <button class="cart-drawer-btn"><svg aria-hidden="true"><path d="M0 0"/></svg></button>
        <a href="/checkout"><span aria-hidden="true">→</span></a>
        <a href="/terms">Click here</a>
      </main>
      <a href="/accessibility">Accessibility Statement</a>
    </body>
    </html>
    """
    result = audit_html_page(html, "https://store.example.com/cart")
    rule_ids = {v["rule_id"] for v in result["violations"]}
    assert "EAA-BTN-EMPTY-NAME" in rule_ids
    assert "EAA-LINK-EMPTY-NAME" in rule_ids
    assert "EAA-LINK-AMBIGUOUS-TEXT" in rule_ids
    assert result["critical_violations_count"] == 2


def test_distinguishes_decorative_empty_alt_from_missing_product_alt() -> None:
    html = """<!DOCTYPE html>
    <html lang="en">
    <head><title>Product</title></head>
    <body>
      <main>
        <h1>Leather Boots</h1>
        <img src="https://cdn.shopify.com/s/files/1/products/boot.jpg" class="product-hero" />
        <img src="/decorative-sparkle.svg" alt="" />
        <img src="/pixel.gif" width="1" height="1" />
      </main>
      <a href="/accessibility">Accessibility Statement</a>
    </body>
    </html>
    """
    result = audit_html_page(html, "https://boots.example.com/products/leather-boots")
    img_violations = [v for v in result["violations"] if v["rule_id"] == "EAA-IMG-MISSING-ALT"]
    assert len(img_violations) == 1
    assert "Product/storefront image" in img_violations[0]["issue"]
    assert result["platform_detected"] == "Shopify"


def test_detects_overlay_widgets_and_flags_eaa_regulatory_warning() -> None:
    html = """<!DOCTYPE html>
    <html lang="en">
    <head>
      <title>Store with Overlay</title>
      <script src="https://acsbapp.com/apps/app/dist/js/app.js" async></script>
      <script src="https://cdn.userway.org/widget.js"></script>
    </head>
    <body>
      <main><h1>Home</h1></main>
      <a href="/accessibility">Accessibility Statement</a>
    </body>
    </html>
    """
    result = audit_html_page(html, "https://overlay-shop.eu/")
    assert "accessiBe" in result["overlay_widget_detected"]
    assert "UserWay" in result["overlay_widget_detected"]
    assert result["eaa_readiness_verdict"] == "NEEDS_EAA_REMEDIATION"
    assert any(v["rule_id"] == "EAA-OVERLAY-WIDGET-RISK" for v in result["violations"])


def test_detects_shopify_woocommerce_magento_nextjs_and_custom_platforms() -> None:
    assert (
        detect_ecommerce_platform('<link href="https://cdn.shopify.com/s/theme.css">', httpx.Headers())
        == "Shopify"
    )
    woo_html = (
        '<body class="woocommerce-page">'
        '<script src="/wp-content/plugins/woocommerce/a.js"></script></body>'
    )
    assert detect_ecommerce_platform(woo_html) == "WooCommerce"
    assert detect_ecommerce_platform('<script type="text/x-magento-init">{}</script>') == "Magento"
    assert detect_ecommerce_platform('<script id="__NEXT_DATA__" type="application/json">{}</script>') == "Next.js"
    assert detect_ecommerce_platform("<html><body>Plain Store</body></html>") == "Custom"


def test_detects_skipped_headings_missing_main_and_missing_skiplink() -> None:
    html = """<!DOCTYPE html>
    <html lang="fr">
    <head><title>Boutique</title></head>
    <body>
      <nav><a href="/products">Produits</a></nav>
      <div>
        <h2>Sous-titre sans H1</h2>
        <h4>Niveau sauté</h4>
      </div>
    </body>
    </html>
    """
    result = audit_html_page(html, "https://boutique.example.fr/")
    rule_ids = {v["rule_id"] for v in result["violations"]}
    assert "EAA-STRUCT-MISSING-H1" in rule_ids
    assert "EAA-STRUCT-SKIPPED-HEADING" in rule_ids
    assert "EAA-LANDMARK-MISSING-MAIN" in rule_ids
    assert "EAA-LANDMARK-MISSING-SKIPLINK" in rule_ids
    assert "EAA-LEGAL-MISSING-STATEMENT" in rule_ids


@pytest.mark.parametrize(
    "unsafe_url",
    [
        "http://127.0.0.1:8080/admin",
        "http://localhost:3000/checkout",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.15/internal",
        "http://192.168.1.1/",
        "http://172.16.5.4/",
        "http://[::1]/",
        "http://0.0.0.0/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
    ],
)
def test_ssrf_guard_blocks_private_loopback_metadata_and_bad_schemes(unsafe_url: str) -> None:
    with pytest.raises(ValueError):
        validate_public_url(unsafe_url, resolve_dns=False)


def test_ssrf_guard_allows_clean_public_urls_and_ips() -> None:
    assert validate_public_url("https://khoaphan.dev/services", resolve_dns=False) == "https://khoaphan.dev/services"
    assert is_safe_ip_address("93.184.216.34") is True
    assert is_safe_ip_address("127.0.0.1") is False
    assert is_safe_ip_address("::ffff:127.0.0.1") is False


def test_discover_internal_storefront_links_prioritizes_checkout_and_products() -> None:
    html = """
    <html><body>
      <a href="/blog/news">Blog</a>
      <a href="https://external.example.org/checkout">External</a>
      <a href="/products/ergonomic-chair">Chair</a>
      <a href="/checkout">Checkout</a>
      <a href="/cart">Cart</a>
      <a href="/accessibility">Accessibility</a>
      <a href="/assets/brochure.pdf">PDF</a>
    </body></html>
    """
    links = discover_internal_storefront_links(html, "https://ergoshop.eu/", max_links=4)
    assert links[0] == "https://ergoshop.eu/checkout"
    assert links[1] == "https://ergoshop.eu/cart"
    assert "https://ergoshop.eu/products/ergonomic-chair" in links
    assert all("external.example.org" not in u for u in links)
    assert all(not u.endswith(".pdf") for u in links)


def test_site_summary_and_markdown_report_generation() -> None:
    p1 = audit_html_page(VALID_ACCESSIBLE_STORE_HTML, "https://nordicwool.eu/")
    cart_html = (
        '<!DOCTYPE html><html lang="en"><head><title>Cart</title></head>'
        '<body><main><h1>Cart</h1><img src="/p.jpg"/></main></body></html>'
    )
    p2 = audit_html_page(cart_html, "https://nordicwool.eu/cart")
    summary = build_site_summary("https://nordicwool.eu/", [p1, p2])
    assert summary["record_type"] == "site_summary"
    assert summary["pages_audited"] == 2
    assert summary["has_accessibility_statement_link"] is True
    assert summary["critical_violations_count"] == 1
    assert summary["eaa_readiness_verdict"] == "HIGH_RISK_EAA_NON_COMPLIANT"

    report_md = render_markdown_audit_report([summary], [p1, p2])
    assert "European Accessibility Act (EAA)" in report_md
    assert "`nordicwool.eu`" in report_md
    assert "EAA-IMG-MISSING-ALT" in report_md


def test_extract_seed_urls_handles_apify_request_list_and_plain_strings() -> None:
    seeds = extract_seed_urls([{"url": "https://khoaphan.dev"}, "https://example.com"])
    assert seeds == ["https://khoaphan.dev", "https://example.com"]
    assert extract_seed_urls([]) == ["https://khoaphan.dev"]
