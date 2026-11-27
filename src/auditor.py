from __future__ import annotations

import datetime as dt
import ipaddress
import re
import socket
import urllib.parse
from typing import Any

import httpx
from bs4 import BeautifulSoup, Tag

USER_AGENT = "ApifyEAAAccessibilityAuditor/1.0 (+https://khoaphan.dev; robots-compliant)"

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "instance-data",
}
BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan", ".home", ".corp")

OVERLAY_VENDOR_SIGNATURES: dict[str, tuple[str, ...]] = {
    "accessiBe": ("acsbapp.com", "accessibe.com", "acsbjs", "acsb-trigger"),
    "UserWay": ("cdn.userway.org", "userway.org", "userway-s"),
    "EqualWeb": ("equalweb.com", "nagich.com", "interdeal.com/accessibility"),
    "AudioEye": ("audioeye.com", "wsm.audioeye.com", "ae_launcher"),
    "MaxAccess": ("maxaccess.io", "onlineada.com"),
    "User1st": ("user1st.com", "u1st.info"),
    "FACIL'iti": ("faciliti.com", "ws.facil-iti.com"),
}

ACCESSIBILITY_HREF_PATTERNS: tuple[str, ...] = (
    "/accessibility",
    "/accessibility-statement",
    "/eaa",
    "/wcag",
    "/barrierefreiheit",
    "/erklaerung-zur-barrierefreiheit",
    "/accessibilite",
    "/accesibilidad",
    "/accessibilita",
    "/toegankelijkheid",
)
ACCESSIBILITY_TEXT_KEYWORDS: tuple[str, ...] = (
    "accessibility statement",
    "accessibility policy",
    "accessibility",
    "barrierefreiheit",
    "erklärung zur barrierefreiheit",
    "accessibilité",
    "accesibilidad",
    "accessibilità",
    "toegankelijkheid",
)

PRIORITY_STORE_PATH_KEYWORDS: tuple[tuple[str, int], ...] = (
    ("/checkout", 100),
    ("/cart", 95),
    ("/basket", 90),
    ("/bag", 88),
    ("/products/", 85),
    ("/product/", 85),
    ("/shop/", 80),
    ("/collections/", 75),
    ("/category/", 72),
    ("/accessibility", 70),
    ("/barrierefreiheit", 70),
    ("/accessibilite", 70),
    ("/contact", 65),
)

GENERIC_LINK_TEXTS = {
    "click here",
    "here",
    "read more",
    "more",
    "learn more",
    "details",
    "link",
}

PERSONAL_INPUT_PURPOSE_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("email", ("email", "e-mail", "customer_email", "billing_email")),
    ("tel", ("phone", "telephone", "mobile", "billing_phone", "shipping_phone")),
    ("given-name", ("first_name", "firstname", "fname", "given_name", "given-name")),
    ("family-name", ("last_name", "lastname", "lname", "surname", "family_name", "family-name")),
    ("name", ("full_name", "fullname", "cardholder", "customer_name")),
    ("street-address", ("address1", "address_1", "street", "billing_address", "shipping_address")),
    ("postal-code", ("postal", "postcode", "zip", "zipcode", "zip_code", "plz")),
    ("address-level2", ("city", "town", "locality", "billing_city", "shipping_city")),
    ("country", ("country", "country_code", "billing_country", "shipping_country")),
)
NON_PERSONAL_INPUT_EXCLUSIONS = ("search", "query", "coupon", "promo", "discount", "qty", "quantity", "newsletter")

PRODUCT_IMAGE_HINTS = ("product", "shopify", "woocommerce", "gallery", "featured", "collection", "catalog", "item")


def is_safe_ip_address(ip_text: str) -> bool:
    """Return True strictly if ip_text parses to a public routable unicast IP."""
    cleaned = ip_text.strip().strip("[]")
    if "%" in cleaned:
        return False
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def validate_public_url(raw_url: str, *, resolve_dns: bool = False) -> str:
    """Normalize and validate an HTTP(S) URL against SSRF / private-network targets.

    Raises ValueError if the URL is malformed or resolves to a non-public host/IP.
    """
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL must not be empty.")
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'; only http and https are allowed.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in URLs are forbidden.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("URL is missing a valid hostname.")
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"Blocked internal/reserved hostname: {hostname}")

    # Check literal IPv4 / IPv6 addresses immediately
    try:
        ipaddress.ip_address(hostname)
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False

    if is_literal_ip:
        if not is_safe_ip_address(hostname):
            raise ValueError(f"Blocked private, loopback, or reserved IP address: {hostname}")
    else:
        if "." not in hostname:
            raise ValueError(f"Hostname '{hostname}' is not a public fully-qualified domain.")
        if resolve_dns:
            try:
                infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
            except OSError as exc:
                raise ValueError(f"DNS resolution failed for {hostname}: {exc}") from exc
            if not infos:
                raise ValueError(f"DNS resolution returned no records for {hostname}.")
            for info in infos:
                resolved_ip = str(info[4][0])
                if not is_safe_ip_address(resolved_ip):
                    raise ValueError(f"Hostname {hostname} resolved to blocked non-public IP {resolved_ip}.")

    normalized_path = parsed.path or "/"
    rebuilt = urllib.parse.urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc,
            normalized_path,
            "",
            parsed.query,
            "",
        )
    )
    return rebuilt


def classify_page_type(url: str) -> str:
    path = (urllib.parse.urlparse(url).path or "/").lower()
    if path in {"", "/"}:
        return "home"
    if any(seg in path for seg in ("/checkout", "/pay")):
        return "checkout"
    if any(seg in path for seg in ("/cart", "/basket", "/bag")):
        return "cart"
    if any(seg in path for seg in ("/products/", "/product/", "/item/")):
        return "product"
    if any(seg in path for seg in ("/collections/", "/collection/", "/category/", "/shop")):
        return "collection"
    if any(seg in path for seg in ACCESSIBILITY_HREF_PATTERNS):
        return "accessibility"
    if "/contact" in path:
        return "contact"
    return "general"


def detect_ecommerce_platform(html: str, headers: httpx.Headers | dict[str, str] | None = None) -> str:
    hdr_map = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    header_blob = " ".join(f"{k}:{v}" for k, v in hdr_map.items())
    lower_html = html.lower()
    combined = f"{lower_html}\n{header_blob}"

    if any(
        sig in combined
        for sig in ("cdn.shopify.com", "shopify.theme", "shopify.shop", "shopify-section", "x-shopid:")
    ):
        return "Shopify"
    if any(
        sig in combined
        for sig in ("/wp-content/plugins/woocommerce", "woocommerce-page", "woocommerce-js", "wc-blocks")
    ):
        return "WooCommerce"
    if any(
        sig in combined
        for sig in ("data-mage-init", "magento_", "mage/cookies", "x-magento-")
    ):
        return "Magento"
    if any(sig in combined for sig in ("/_next/static/", "__next_data__", "x-nextjs-")):
        return "Next.js"
    return "Custom"


def detect_overlay_widgets(html: str) -> list[str]:
    lower_html = html.lower()
    found: list[str] = []
    for vendor, needles in OVERLAY_VENDOR_SIGNATURES.items():
        if any(needle in lower_html for needle in needles):
            found.append(vendor)
    return found


def _is_aria_or_dom_hidden(tag: Tag) -> bool:
    curr: Tag | None = tag
    while curr is not None and isinstance(curr, Tag):
        if curr.has_attr("hidden"):
            return True
        aria_hidden = str(curr.get("aria-hidden", "")).strip().lower()
        if aria_hidden == "true":
            return True
        curr = curr.parent if isinstance(curr.parent, Tag) else None
    return False


def _build_selector(tag: Tag) -> str:
    name = tag.name or "element"
    el_id = str(tag.get("id", "")).strip()
    if el_id:
        return f"{name}#{el_id}"
    classes = [c for c in (tag.get("class") or []) if isinstance(c, str) and c.strip()]
    if classes:
        return f"{name}.{'.'.join(classes[:2])}"
    attr_name = str(tag.get("name", "")).strip()
    if attr_name:
        return f'{name}[name="{attr_name}"]'
    href = str(tag.get("href", "")).strip()
    if href and name == "a":
        short_href = href[:36]
        return f'a[href="{short_href}"]'
    src = str(tag.get("src", "")).strip()
    if src and name == "img":
        short_src = src.rsplit("/", 1)[-1][:36] or src[:36]
        return f'img[src*="{short_src}"]'
    return name


def _clean_snippet(tag: Tag, max_len: int = 200) -> str:
    raw = re.sub(r"\s+", " ", str(tag)).strip()
    if len(raw) <= max_len:
        return raw
    return f"{raw[: max_len - 3]}..."


def _visible_text_excluding_hidden(root: Tag) -> str:
    parts: list[str] = []
    for desc in root.descendants:
        if isinstance(desc, Tag):
            continue
        parent = desc.parent
        if not isinstance(parent, Tag):
            continue
        if parent.name in {"script", "style", "noscript", "template"}:
            continue
        if _is_aria_or_dom_hidden(parent):
            continue
        txt = str(desc).strip()
        if txt:
            parts.append(txt)
    return re.sub(r"\s+", " ", " ".join(parts)).strip()


def _resolve_labelledby_text(tag: Tag, soup: BeautifulSoup) -> str:
    raw_ids = str(tag.get("aria-labelledby", "")).strip()
    if not raw_ids:
        return ""
    texts: list[str] = []
    for ref_id in raw_ids.split():
        ref_el = soup.find(id=ref_id)
        if isinstance(ref_el, Tag):
            txt = re.sub(r"\s+", " ", ref_el.get_text(" ", strip=True)).strip()
            if txt:
                texts.append(txt)
    return " ".join(texts).strip()


def compute_accessible_name(tag: Tag, soup: BeautifulSoup) -> str:
    labelledby = _resolve_labelledby_text(tag, soup)
    if labelledby:
        return labelledby

    aria_label = str(tag.get("aria-label", "")).strip()
    if aria_label:
        return aria_label

    if tag.name == "input":
        inp_type = str(tag.get("type", "text")).strip().lower()
        if inp_type in {"submit", "button", "reset"}:
            val = str(tag.get("value", "")).strip()
            if val:
                return val
            if inp_type in {"submit", "reset"}:
                return inp_type.capitalize()
        if inp_type == "image":
            alt = str(tag.get("alt", "")).strip()
            if alt:
                return alt

    text_chunks: list[str] = []
    vis = _visible_text_excluding_hidden(tag)
    if vis:
        text_chunks.append(vis)

    for img in tag.find_all("img"):
        if isinstance(img, Tag) and not _is_aria_or_dom_hidden(img):
            alt = str(img.get("alt", "")).strip()
            if alt:
                text_chunks.append(alt)

    for svg in tag.find_all("svg"):
        if isinstance(svg, Tag) and not _is_aria_or_dom_hidden(svg):
            title_el = svg.find("title")
            if isinstance(title_el, Tag):
                svg_title = title_el.get_text(" ", strip=True)
                if svg_title:
                    text_chunks.append(svg_title)

    joined = " ".join(text_chunks).strip()
    if joined:
        return joined

    title_attr = str(tag.get("title", "")).strip()
    return title_attr


def has_accessibility_statement_link(soup: BeautifulSoup, page_url: str = "") -> bool:
    if page_url:
        lower_path = (urllib.parse.urlparse(page_url).path or "").lower()
        if any(pat in lower_path for pat in ACCESSIBILITY_HREF_PATTERNS):
            return True

    for link in soup.find_all("a", href=True):
        if not isinstance(link, Tag):
            continue
        href = str(link.get("href", "")).strip().lower()
        if any(pat in href for pat in ACCESSIBILITY_HREF_PATTERNS):
            return True
        link_text = re.sub(r"\s+", " ", link.get_text(" ", strip=True)).lower()
        aria = str(link.get("aria-label", "")).strip().lower()
        combined = f"{link_text} {aria}".strip()
        if any(kw in combined for kw in ACCESSIBILITY_TEXT_KEYWORDS):
            return True
    return False


def _check_document_and_viewport(soup: BeautifulSoup, violations: list[dict[str, str]]) -> None:
    html_tag = soup.find("html")
    lang_val = ""
    if isinstance(html_tag, Tag):
        lang_val = str(html_tag.get("lang") or html_tag.get("xml:lang") or "").strip()
    if not lang_val or len(lang_val) < 2:
        snippet = "<html>" if not isinstance(html_tag, Tag) else _clean_snippet(html_tag, 90)
        violations.append(
            {
                "rule_id": "EAA-DOC-MISSING-LANG",
                "severity": "critical",
                "wcag_criterion": "WCAG 2.2 SC 3.1.1 (A) / EN 301 549 9.3.1.1",
                "element_selector": "html",
                "html_snippet": snippet,
                "issue": "Document <html> element is missing a valid 'lang' attribute.",
                "fix_instruction": (
                    'Add the primary storefront language to your root HTML tag (for example, <html lang="en">, '
                    '<html lang="de">, or <html lang="fr">) in your theme layout file so screen readers use the '
                    "correct pronunciation engine."
                ),
            }
        )

    title_tag = soup.find("title")
    title_text = title_tag.get_text(" ", strip=True) if isinstance(title_tag, Tag) else ""
    if not title_text:
        violations.append(
            {
                "rule_id": "EAA-DOC-MISSING-TITLE",
                "severity": "critical",
                "wcag_criterion": "WCAG 2.2 SC 2.4.2 (A) / EN 301 549 9.2.4.2",
                "element_selector": "head > title",
                "html_snippet": str(title_tag) if isinstance(title_tag, Tag) else "<head> (no <title>)",
                "issue": "Page is missing a non-empty <title> element.",
                "fix_instruction": (
                    "Ensure every product, cart, and checkout template outputs a descriptive <title> "
                    "(e.g. 'Checkout — Store Name')."
                ),
            }
        )

    for meta in soup.find_all("meta"):
        if not isinstance(meta, Tag):
            continue
        if str(meta.get("name", "")).strip().lower() != "viewport":
            continue
        content = str(meta.get("content", "")).strip().lower()
        zoom_locked = False
        if re.search(r"user-scalable\s*=\s*(?:no|0|false)\b", content):
            zoom_locked = True
        max_scale_match = re.search(r"maximum-scale\s*=\s*([0-9]+(?:\.[0-9]+)?)", content)
        if max_scale_match:
            try:
                if float(max_scale_match.group(1)) < 2.0:
                    zoom_locked = True
            except ValueError:
                pass
        if zoom_locked:
            violations.append(
                {
                    "rule_id": "EAA-DOC-ZOOM-DISABLED",
                    "severity": "critical",
                    "wcag_criterion": "WCAG 2.2 SC 1.4.4 (AA) / EN 301 549 9.1.4.4",
                    "element_selector": 'meta[name="viewport"]',
                    "html_snippet": _clean_snippet(meta),
                    "issue": "Viewport meta tag disables pinch-to-zoom or caps magnification below 200%.",
                    "fix_instruction": (
                        "Remove 'user-scalable=no' and any 'maximum-scale=1' restriction from your theme's "
                        '<meta name="viewport"> tag. Use content="width=device-width, initial-scale=1".'
                    ),
                }
            )


def _check_images(soup: BeautifulSoup, violations: list[dict[str, str]]) -> None:
    for img in soup.find_all("img"):
        if not isinstance(img, Tag) or _is_aria_or_dom_hidden(img):
            continue
        role = str(img.get("role", "")).strip().lower()
        if role in {"presentation", "none"}:
            continue
        if str(img.get("width", "")).strip() == "1" and str(img.get("height", "")).strip() == "1":
            continue

        # Note: alt="" is explicitly valid for decorative images; missing alt altogether is a violation.
        if "alt" not in img.attrs or img.get("alt") is None:
            aria_name = str(img.get("aria-label", "")).strip() or _resolve_labelledby_text(img, soup)
            if aria_name:
                continue
            context_blob = " ".join(
                [
                    str(img.get("src", "")),
                    " ".join(img.get("class") or []),
                    " ".join((img.parent.get("class") or []) if isinstance(img.parent, Tag) else []),
                ]
            ).lower()
            is_product_media = any(hint in context_blob for hint in PRODUCT_IMAGE_HINTS)
            media_label = "Product/storefront image" if is_product_media else "Image"
            violations.append(
                {
                    "rule_id": "EAA-IMG-MISSING-ALT",
                    "severity": "critical",
                    "wcag_criterion": "WCAG 2.2 SC 1.1.1 (A) / EN 301 549 9.1.1.1",
                    "element_selector": _build_selector(img),
                    "html_snippet": _clean_snippet(img),
                    "issue": f"{media_label} is missing an 'alt' attribute entirely.",
                    "fix_instruction": (
                        "Add descriptive alt text in your Shopify/WooCommerce media editor describing the product "
                        '(e.g. alt="Navy merino wool crewneck sweater, front view"), or set explicit empty alt="" '
                        "if the graphic is purely decorative."
                    ),
                }
            )


def _has_programmatic_form_label(control: Tag, soup: BeautifulSoup) -> bool:
    if _resolve_labelledby_text(control, soup):
        return True
    if str(control.get("aria-label", "")).strip():
        return True

    ctrl_id = str(control.get("id", "")).strip()
    if ctrl_id:
        for lbl in soup.find_all("label", attrs={"for": ctrl_id}):
            if isinstance(lbl, Tag) and lbl.get_text(" ", strip=True):
                return True

    parent_lbl = control.find_parent("label")
    if isinstance(parent_lbl, Tag):
        lbl_text = parent_lbl.get_text(" ", strip=True)
        if lbl_text:
            return True

    if str(control.get("title", "")).strip():
        return True
    return False


def _infer_expected_autocomplete(control: Tag) -> str | None:
    if control.name not in {"input", "select"}:
        return None
    inp_type = str(control.get("type", "text")).strip().lower()
    if inp_type in {"hidden", "checkbox", "radio", "file", "submit", "button", "reset", "password", "search"}:
        return None

    descriptor = " ".join(
        [
            inp_type,
            str(control.get("name", "")),
            str(control.get("id", "")),
            str(control.get("placeholder", "")),
        ]
    ).lower()
    if any(excl in descriptor for excl in NON_PERSONAL_INPUT_EXCLUSIONS):
        return None

    if inp_type == "email":
        return "email"
    if inp_type == "tel":
        return "tel"

    for token, hints in PERSONAL_INPUT_PURPOSE_HINTS:
        if any(h in descriptor for h in hints):
            return token
    return None


def _check_forms_and_checkout_inputs(soup: BeautifulSoup, violations: list[dict[str, str]]) -> None:
    excluded_input_types = {"hidden", "submit", "button", "reset", "image"}
    for control in soup.find_all(["input", "select", "textarea"]):
        if not isinstance(control, Tag) or _is_aria_or_dom_hidden(control):
            continue
        if control.name == "input":
            inp_type = str(control.get("type", "text")).strip().lower()
            if inp_type in excluded_input_types:
                continue

        if not _has_programmatic_form_label(control, soup):
            placeholder = str(control.get("placeholder", "")).strip()
            placeholder_note = (
                f" (currently relies only on placeholder='{placeholder}', which disappears when typing)"
                if placeholder
                else ""
            )
            violations.append(
                {
                    "rule_id": "EAA-FORM-UNLABELED-INPUT",
                    "severity": "critical",
                    "wcag_criterion": "WCAG 2.2 SC 1.3.1, 3.3.2 & 4.1.2 (AA) / EN 301 549 9.3.3.2",
                    "element_selector": _build_selector(control),
                    "html_snippet": _clean_snippet(control),
                    "issue": (
                        f"Form/checkout control <{control.name}> has no associated "
                        f"programmatic label{placeholder_note}."
                    ),
                    "fix_instruction": (
                        'Connect a visible <label for="field-id">Field Name</label> to the input\'s id, '
                        "or add an explicit aria-label attribute so screen-reader and voice-control shoppers "
                        "can complete forms and checkout."
                    ),
                }
            )

        expected_ac = _infer_expected_autocomplete(control)
        if expected_ac:
            ac_val = str(control.get("autocomplete", "")).strip().lower()
            if not ac_val or ac_val == "off":
                violations.append(
                    {
                        "rule_id": "EAA-FORM-MISSING-AUTOCOMPLETE",
                        "severity": "warning",
                        "wcag_criterion": "WCAG 2.2 SC 1.3.5 (AA) / EN 301 549 9.1.3.5",
                        "element_selector": _build_selector(control),
                        "html_snippet": _clean_snippet(control),
                        "issue": (
                            f"Customer checkout/contact field is missing a valid 'autocomplete' token "
                            f"(recommended: autocomplete=\"{expected_ac}\")."
                        ),
                        "fix_instruction": (
                            f'Add autocomplete="{expected_ac}" to this field so assistive technologies '
                            "and browser autofill help shoppers with motor or cognitive disabilities "
                            "complete checkout without errors."
                        ),
                    }
                )


def _check_interactive_elements(soup: BeautifulSoup, violations: list[dict[str, str]]) -> None:
    for btn in soup.find_all(["button", "input"]):
        if not isinstance(btn, Tag) or _is_aria_or_dom_hidden(btn):
            continue
        if btn.name == "input":
            inp_type = str(btn.get("type", "")).strip().lower()
            if inp_type not in {"button", "submit", "reset", "image"}:
                continue
        if not compute_accessible_name(btn, soup):
            violations.append(
                {
                    "rule_id": "EAA-BTN-EMPTY-NAME",
                    "severity": "critical",
                    "wcag_criterion": "WCAG 2.2 SC 4.1.2 (A) / EN 301 549 9.4.1.2",
                    "element_selector": _build_selector(btn),
                    "html_snippet": _clean_snippet(btn),
                    "issue": (
                        "Interactive button has no accessible name "
                        "(e.g., icon-only cart, search, or menu button)."
                    ),
                    "fix_instruction": (
                        'Add an explicit aria-label (for example, aria-label="Open shopping cart" or '
                        'aria-label="Search products") or visually-hidden span text inside the <button>.'
                    ),
                }
            )

    for link in soup.find_all("a", href=True):
        if not isinstance(link, Tag) or _is_aria_or_dom_hidden(link):
            continue
        href = str(link.get("href", "")).strip()
        if not href or href.lower().startswith("javascript:void"):
            continue
        acc_name = compute_accessible_name(link, soup)
        if not acc_name:
            violations.append(
                {
                    "rule_id": "EAA-LINK-EMPTY-NAME",
                    "severity": "critical",
                    "wcag_criterion": "WCAG 2.2 SC 2.4.4 & 4.1.2 (A) / EN 301 549 9.2.4.4",
                    "element_selector": _build_selector(link),
                    "html_snippet": _clean_snippet(link),
                    "issue": "Link <a href> has zero accessible text, aria-label, or image alt text.",
                    "fix_instruction": (
                        'Provide descriptive link text, an aria-label (e.g. aria-label="View shopping cart"), '
                        "or alt text on the image inside the link."
                    ),
                }
            )
        elif acc_name.strip().lower().strip(".!›»>") in GENERIC_LINK_TEXTS and not link.get("aria-label"):
            violations.append(
                {
                    "rule_id": "EAA-LINK-AMBIGUOUS-TEXT",
                    "severity": "warning",
                    "wcag_criterion": "WCAG 2.2 SC 2.4.4 (A) / EN 301 549 9.2.4.4",
                    "element_selector": _build_selector(link),
                    "html_snippet": _clean_snippet(link),
                    "issue": f"Ambiguous non-descriptive link text '{acc_name.strip()}'.",
                    "fix_instruction": (
                        "Replace generic link text like 'Click here' or 'Read more' with specific "
                        "destination text (e.g. 'Read shipping & returns policy') or add an aria-label."
                    ),
                }
            )


def _check_headings_and_landmarks(soup: BeautifulSoup, violations: list[dict[str, str]]) -> None:
    headings: list[tuple[int, Tag]] = []
    for tag in soup.find_all(re.compile(r"^h[1-6]$", re.IGNORECASE)):
        if isinstance(tag, Tag) and not _is_aria_or_dom_hidden(tag):
            level = int(tag.name[1])
            headings.append((level, tag))

    if not any(lvl == 1 for lvl, _ in headings):
        violations.append(
            {
                "rule_id": "EAA-STRUCT-MISSING-H1",
                "severity": "warning",
                "wcag_criterion": "WCAG 2.2 SC 1.3.1 & 2.4.6 (AA) / EN 301 549 9.2.4.6",
                "element_selector": "body",
                "html_snippet": "<body> (no <h1> heading found)",
                "issue": "Page does not contain a primary <h1> heading.",
                "fix_instruction": (
                    "Ensure each storefront, collection, product, and checkout page has one clear <h1> "
                    "describing the primary topic or product name."
                ),
            }
        )

    prev_level = 0
    for lvl, h_tag in headings:
        if prev_level > 0 and lvl > prev_level + 1:
            violations.append(
                {
                    "rule_id": "EAA-STRUCT-SKIPPED-HEADING",
                    "severity": "warning",
                    "wcag_criterion": "WCAG 2.2 SC 1.3.1 (A) / EN 301 549 9.1.3.1",
                    "element_selector": _build_selector(h_tag),
                    "html_snippet": _clean_snippet(h_tag),
                    "issue": f"Skipped heading hierarchy level from <h{prev_level}> directly to <h{lvl}>.",
                    "fix_instruction": (
                        f"Maintain sequential heading levels (<h{prev_level}> followed by <h{prev_level + 1}>) "
                        "and use CSS classes for visual font sizing instead of jumping heading tags."
                    ),
                }
            )
            break
        prev_level = lvl

    has_main = bool(soup.find("main") or soup.find(attrs={"role": "main"}))
    if not has_main:
        violations.append(
            {
                "rule_id": "EAA-LANDMARK-MISSING-MAIN",
                "severity": "warning",
                "wcag_criterion": "WCAG 2.2 SC 1.3.1 & 2.4.1 (A) / EN 301 549 9.2.4.1",
                "element_selector": "body",
                "html_snippet": "<body> (missing <main> landmark)",
                "issue": "Page is missing a <main> (or role='main') primary content landmark.",
                "fix_instruction": (
                    'Wrap your primary page content in a <main id="main-content">...</main> element so screen '
                    "reader users can jump straight past header/menu navigation."
                ),
            }
        )

    has_nav = bool(soup.find("nav") or soup.find(attrs={"role": "navigation"}))
    if has_nav:
        top_links = soup.find_all("a", href=True)[:6]
        has_skip_link = False
        for a_tag in top_links:
            if not isinstance(a_tag, Tag):
                continue
            href = str(a_tag.get("href", "")).strip()
            txt = compute_accessible_name(a_tag, soup).lower()
            if href.startswith("#") and len(href) > 1 or "skip" in txt:
                has_skip_link = True
                break
        if not has_skip_link:
            violations.append(
                {
                    "rule_id": "EAA-LANDMARK-MISSING-SKIPLINK",
                    "severity": "warning",
                    "wcag_criterion": "WCAG 2.2 SC 2.4.1 (A) / EN 301 549 9.2.4.1",
                    "element_selector": "body > header / nav",
                    "html_snippet": '<nav> present without leading <a href="#main">Skip to content</a>',
                    "issue": (
                        "Navigation landmark detected without a keyboard 'Skip to main content' "
                        "link at top of page."
                    ),
                    "fix_instruction": (
                        'Add <a class="skip-link" href="#main-content">Skip to main content</a> as the '
                        "first focusable element inside <body> so keyboard shoppers can bypass menus."
                    ),
                }
            )


def compute_readiness_score_and_verdict(
    violations: list[dict[str, str]],
    overlay_vendors: list[str],
) -> tuple[int, str, int, int]:
    critical_by_rule: dict[str, int] = {}
    warning_by_rule: dict[str, int] = {}

    for v in violations:
        rid = v["rule_id"]
        if v["severity"] == "critical":
            critical_by_rule[rid] = critical_by_rule.get(rid, 0) + 1
        else:
            warning_by_rule[rid] = warning_by_rule.get(rid, 0) + 1

    deduction = 0
    for count in critical_by_rule.values():
        deduction += min(30, 18 + 4 * (count - 1))
    for rid, count in warning_by_rule.items():
        base = 12 if rid == "EAA-OVERLAY-WIDGET-RISK" else 6
        deduction += min(16, base + 2 * (count - 1))

    score = max(0, min(100, 100 - deduction))
    crit_total = sum(critical_by_rule.values())
    warn_total = sum(warning_by_rule.values())

    if crit_total > 0:
        verdict = "HIGH_RISK_EAA_NON_COMPLIANT"
    elif overlay_vendors or warn_total > 0 or score < 90:
        verdict = "NEEDS_EAA_REMEDIATION"
    else:
        verdict = "PASS_AUTOMATED_EAA_BASELINE"

    return score, verdict, crit_total, warn_total


def audit_html_page(
    html: str,
    url: str,
    *,
    http_status: int = 200,
    headers: httpx.Headers | dict[str, str] | None = None,
    require_accessibility_statement: bool = True,
) -> dict[str, Any]:
    """Perform deterministic EAA / EN 301 549 / WCAG 2.2 Level AA checks on a single HTML document."""
    soup = BeautifulSoup(html, "html.parser")
    parsed = urllib.parse.urlparse(url)
    domain = (parsed.hostname or "").lower().removeprefix("www.")
    violations: list[dict[str, str]] = []

    _check_document_and_viewport(soup, violations)
    _check_images(soup, violations)
    _check_forms_and_checkout_inputs(soup, violations)
    _check_interactive_elements(soup, violations)
    _check_headings_and_landmarks(soup, violations)

    overlays = detect_overlay_widgets(html)
    if overlays:
        vendors_str = ", ".join(overlays)
        violations.append(
            {
                "rule_id": "EAA-OVERLAY-WIDGET-RISK",
                "severity": "warning",
                "wcag_criterion": "EAA Directive (EU) 2019/882 & EN 301 549 Regulatory Advisory",
                "element_selector": "script[overlay-widget]",
                "html_snippet": f"Detected superficial overlay script(s): {vendors_str}",
                "issue": (
                    f"Third-party accessibility overlay widget detected ({vendors_str}). The European Commission "
                    "and European Disability Forum explicitly warn that overlays do NOT satisfy EN 301 549."
                ),
                "fix_instruction": (
                    "Do not rely on JavaScript overlay toolbars for EAA legal compliance. Fix underlying HTML "
                    "labels, keyboard focus, contrast, and checkout controls directly in your store theme."
                ),
            }
        )

    has_statement = has_accessibility_statement_link(soup, page_url=url)
    if require_accessibility_statement and not has_statement:
        violations.append(
            {
                "rule_id": "EAA-LEGAL-MISSING-STATEMENT",
                "severity": "warning",
                "wcag_criterion": "EAA Directive (EU) 2019/882 Art. 13 & Annex V",
                "element_selector": "footer",
                "html_snippet": "No /accessibility or 'Accessibility Statement' link detected on page",
                "issue": "No link to an EAA Accessibility Statement (/accessibility) was detected on this page.",
                "fix_instruction": (
                    "Publish a clear Accessibility Statement page (/accessibility) documenting conformance "
                    "status, known limitations, and an accessible contact channel, linked in your footer."
                ),
            }
        )

    platform = detect_ecommerce_platform(html, headers=headers)
    score, verdict, crit_count, warn_count = compute_readiness_score_and_verdict(violations, overlays)

    return {
        "record_type": "page_audit",
        "domain": domain,
        "url": url,
        "page_type": classify_page_type(url),
        "http_status": http_status,
        "score_0_to_100": score,
        "eaa_readiness_verdict": verdict,
        "platform_detected": platform,
        "overlay_widget_detected": ", ".join(overlays),
        "has_accessibility_statement_link": has_statement,
        "pages_audited": 1,
        "critical_violations_count": crit_count,
        "warnings_count": warn_count,
        "violations": violations,
        "audited_at_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def discover_internal_storefront_links(html: str, base_url: str, max_links: int = 25) -> list[str]:
    """Discover and rank internal e-commerce, checkout, contact, and accessibility URLs on the same host."""
    soup = BeautifulSoup(html, "html.parser")
    base_parsed = urllib.parse.urlparse(base_url)
    base_host = (base_parsed.hostname or "").lower().removeprefix("www.")
    skip_exts = (
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".svg",
        ".pdf",
        ".zip",
        ".css",
        ".js",
        ".xml",
        ".json",
        ".ico",
    )

    candidates: dict[str, int] = {}
    for link in soup.find_all("a", href=True):
        if not isinstance(link, Tag):
            continue
        raw_href = str(link.get("href", "")).strip()
        if not raw_href or raw_href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        joined = urllib.parse.urljoin(base_url, raw_href)
        parsed = urllib.parse.urlparse(joined)
        if parsed.scheme.lower() not in {"http", "https"}:
            continue
        cand_host = (parsed.hostname or "").lower().removeprefix("www.")
        if cand_host != base_host:
            continue
        path_lower = (parsed.path or "/").lower()
        if path_lower.endswith(skip_exts):
            continue
        normalized = urllib.parse.urlunparse(
            (parsed.scheme.lower(), parsed.netloc, parsed.path or "/", "", "", "")
        )
        if normalized.rstrip("/") == base_url.rstrip("/"):
            continue

        priority = 10
        for kw, weight in PRIORITY_STORE_PATH_KEYWORDS:
            if kw in path_lower:
                priority = max(priority, weight)
        candidates[normalized] = max(candidates.get(normalized, 0), priority)

    ranked = sorted(candidates.items(), key=lambda kv: (-kv[1], len(kv[0]), kv[0]))
    return [url for url, _ in ranked[:max_links]]


def build_site_summary(start_url: str, page_records: list[dict[str, Any]]) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(start_url)
    domain = (parsed.hostname or "").lower().removeprefix("www.")
    if not page_records:
        return {
            "record_type": "site_summary",
            "domain": domain,
            "url": start_url,
            "page_type": "site_summary",
            "http_status": 0,
            "score_0_to_100": 0,
            "eaa_readiness_verdict": "UNREACHABLE_OR_BLOCKED",
            "platform_detected": "Custom",
            "overlay_widget_detected": "",
            "has_accessibility_statement_link": False,
            "pages_audited": 0,
            "critical_violations_count": 0,
            "warnings_count": 0,
            "violations": [],
            "audited_at_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    platforms = [r["platform_detected"] for r in page_records if r["platform_detected"] != "Custom"]
    platform = platforms[0] if platforms else "Custom"

    overlays_set: set[str] = set()
    for r in page_records:
        if r["overlay_widget_detected"]:
            for v in str(r["overlay_widget_detected"]).split(","):
                if v.strip():
                    overlays_set.add(v.strip())
    overlays_sorted = sorted(overlays_set)

    any_statement = any(bool(r["has_accessibility_statement_link"]) for r in page_records)
    total_crit = sum(int(r["critical_violations_count"]) for r in page_records)
    total_warn = sum(int(r["warnings_count"]) for r in page_records)
    avg_score = round(sum(int(r["score_0_to_100"]) for r in page_records) / len(page_records))

    # Deduplicate representative violations across pages for site-level summary
    seen_keys: set[tuple[str, str]] = set()
    dedup_violations: list[dict[str, str]] = []
    for r in page_records:
        for v in r["violations"]:
            if v["rule_id"] == "EAA-LEGAL-MISSING-STATEMENT" and any_statement:
                continue
            key = (v["rule_id"], v["element_selector"])
            if key not in seen_keys:
                seen_keys.add(key)
                dedup_violations.append({**v, "page_url": r["url"]})

    if total_crit > 0:
        verdict = "HIGH_RISK_EAA_NON_COMPLIANT"
    elif overlays_sorted or total_warn > 0 or avg_score < 90:
        verdict = "NEEDS_EAA_REMEDIATION"
    else:
        verdict = "PASS_AUTOMATED_EAA_BASELINE"

    return {
        "record_type": "site_summary",
        "domain": domain,
        "url": start_url,
        "page_type": "site_summary",
        "http_status": int(page_records[0]["http_status"]),
        "score_0_to_100": avg_score,
        "eaa_readiness_verdict": verdict,
        "platform_detected": platform,
        "overlay_widget_detected": ", ".join(overlays_sorted),
        "has_accessibility_statement_link": any_statement,
        "pages_audited": len(page_records),
        "critical_violations_count": total_crit,
        "warnings_count": total_warn,
        "violations": dedup_violations[:50],
        "audited_at_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def render_markdown_audit_report(summaries: list[dict[str, Any]], page_records: list[dict[str, Any]]) -> str:
    now_utc = dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines: list[str] = [
        "# European Accessibility Act (EAA) & WCAG 2.2 AA Readiness Report",
        "",
        f"**Generated:** `{now_utc}`  ",
        "**Standard:** Directive (EU) 2019/882 · EN 301 549 · WCAG 2.2 Level AA",
        "",
        "## Executive Storefront Summary",
        "",
        "| Domain | Platform | Pages | Score | Verdict | Critical | Warnings | Overlay Widget | Statement Link |",
        "| :--- | :--- | :---: | :---: | :--- | :---: | :---: | :--- | :---: |",
    ]
    for s in summaries:
        overlay_txt = s["overlay_widget_detected"] or "None"
        stmt_txt = "Yes" if s["has_accessibility_statement_link"] else "Missing"
        lines.append(
            f"| `{s['domain']}` | {s['platform_detected']} | {s['pages_audited']} | "
            f"**{s['score_0_to_100']}/100** | `{s['eaa_readiness_verdict']}` | "
            f"{s['critical_violations_count']} | {s['warnings_count']} | {overlay_txt} | {stmt_txt} |"
        )

    lines.extend(
        [
            "",
            "> **Important Regulatory Note:** Automated HTML inspection deterministically catches structural code "
            "blockers (zoom locks, unlabeled checkout fields, empty icon buttons, missing image alt text, missing "
            "accessibility statements, and non-compliant overlay widgets). Complete EAA / EN 301 549 conformity "
            "also requires manual keyboard and screen-reader testing across live payment and checkout states.",
            "",
            "---",
            "",
            "## Page-by-Page Findings & Plain-English Fixes",
            "",
        ]
    )

    for page in page_records:
        lines.append(f"### `{page['url']}` ({page['page_type']} — **{page['score_0_to_100']}/100**)")
        lines.append(
            f"- **Verdict:** `{page['eaa_readiness_verdict']}` | **Platform:** `{page['platform_detected']}` | "
            f"**Critical:** `{page['critical_violations_count']}` | **Warnings:** `{page['warnings_count']}`"
        )
        if not page["violations"]:
            lines.append("- **All automated EAA / WCAG 2.2 AA baseline checks passed on this page.**")
            lines.append("")
            continue

        lines.append("")
        for idx, v in enumerate(page["violations"], start=1):
            sev_badge = "CRITICAL" if v["severity"] == "critical" else "WARNING"
            lines.append(f"{idx}. **[{sev_badge}] `{v['rule_id']}`** — *{v['wcag_criterion']}*")
            lines.append(f"   - **Issue:** {v['issue']}")
            lines.append(f"   - **Selector:** `{v['element_selector']}`")
            lines.append(f"   - **Snippet:** `{v['html_snippet']}`")
            lines.append(f"   - **How to Fix:** {v['fix_instruction']}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"
