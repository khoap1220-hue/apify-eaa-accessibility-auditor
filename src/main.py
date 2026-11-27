from __future__ import annotations

import asyncio
import logging
import urllib.parse
import urllib.robotparser
from typing import Any

import httpx

from .auditor import (
    USER_AGENT,
    audit_html_page,
    build_site_summary,
    discover_internal_storefront_links,
    render_markdown_audit_report,
    validate_public_url,
)

try:
    from apify import Actor  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - local fallback outside Actor runtime
    Actor = None  # type: ignore[assignment]

logger = logging.getLogger("eaa_accessibility_auditor")

MAX_REDIRECT_HOPS = 5


def extract_seed_urls(raw_start_urls: Any) -> list[str]:
    if not isinstance(raw_start_urls, list):
        return ["https://khoaphan.dev"]
    urls: list[str] = []
    for item in raw_start_urls:
        if isinstance(item, str) and item.strip():
            urls.append(item.strip())
        elif isinstance(item, dict):
            u = str(item.get("url") or "").strip()
            if u:
                urls.append(u)
    return urls or ["https://khoaphan.dev"]


async def fetch_safe_public_response(
    client: httpx.AsyncClient,
    url: str,
    timeout_secs: int,
) -> httpx.Response:
    """Fetch an HTTP(S) URL while validating every redirect hop against SSRF."""
    current_url = await asyncio.to_thread(validate_public_url, url, resolve_dns=True)
    for _ in range(MAX_REDIRECT_HOPS + 1):
        resp = await client.get(current_url, timeout=float(timeout_secs), follow_redirects=False)
        if resp.is_redirect and resp.headers.get("location"):
            next_target = urllib.parse.urljoin(current_url, resp.headers["location"])
            current_url = await asyncio.to_thread(validate_public_url, next_target, resolve_dns=True)
            continue
        return resp
    raise ValueError(f"Exceeded {MAX_REDIRECT_HOPS} redirect hops for {url}")


async def load_robots_parser(
    client: httpx.AsyncClient,
    origin: str,
    timeout_secs: int,
) -> urllib.robotparser.RobotFileParser | None:
    try:
        resp = await fetch_safe_public_response(client, f"{origin}/robots.txt", min(timeout_secs, 8))
        if resp.status_code != 200:
            return None
        rp = urllib.robotparser.RobotFileParser()
        rp.parse(resp.text.splitlines())
        return rp
    except (httpx.HTTPError, ValueError):
        return None


async def crawl_and_audit_storefront(
    client: httpx.AsyncClient,
    raw_seed_url: str,
    max_pages_per_site: int,
    respect_robots: bool,
    timeout_secs: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    safe_seed = await asyncio.to_thread(validate_public_url, raw_seed_url, resolve_dns=True)
    parsed_seed = urllib.parse.urlparse(safe_seed)
    origin = f"{parsed_seed.scheme}://{parsed_seed.netloc}"

    rp = await load_robots_parser(client, origin, timeout_secs) if respect_robots else None

    queue: list[str] = [safe_seed]
    visited: set[str] = set()
    page_records: list[dict[str, Any]] = []
    bounded_max = max(1, min(25, int(max_pages_per_site)))

    while queue and len(page_records) < bounded_max:
        target_url = queue.pop(0)
        norm_key = target_url.rstrip("/")
        if norm_key in visited:
            continue
        visited.add(norm_key)

        if rp is not None and not rp.can_fetch(USER_AGENT, target_url):
            continue

        try:
            resp = await fetch_safe_public_response(client, target_url, timeout_secs)
        except (httpx.HTTPError, ValueError) as exc:
            if Actor is not None:
                Actor.log.warning(f"Skipping {target_url}: {exc}")
            else:
                logger.warning("Skipping %s: %s", target_url, exc)
            continue

        content_type = resp.headers.get("content-type", "").lower()
        if resp.status_code >= 400 or ("html" not in content_type and content_type != ""):
            continue

        final_url = str(resp.url) if resp.url else target_url
        html = resp.text[:450_000]
        record = audit_html_page(
            html=html,
            url=final_url,
            http_status=resp.status_code,
            headers=resp.headers,
        )
        page_records.append(record)

        if len(page_records) == 1 and bounded_max > 1:
            discovered = discover_internal_storefront_links(html, final_url, max_links=bounded_max * 2)
            for cand in discovered:
                if cand.rstrip("/") not in visited and cand not in queue:
                    queue.append(cand)

    summary = build_site_summary(safe_seed, page_records)
    return summary, page_records


async def main() -> None:
    if Actor is None:
        raise RuntimeError("apify SDK is required inside the Actor container.")
    async with Actor:
        actor_input = await Actor.get_input() or {}
        seed_urls = extract_seed_urls(actor_input.get("startUrls"))
        max_pages = max(1, min(25, int(actor_input.get("maxPagesPerSite", 5))))
        respect_robots = bool(actor_input.get("respectRobotsTxt", True))
        timeout_secs = max(3, min(60, int(actor_input.get("timeoutSecs", 15))))

        Actor.log.info(
            f"Starting EAA & WCAG 2.2 AA audit on {len(seed_urls)} storefront(s) "
            f"(maxPagesPerSite={max_pages}, respectRobotsTxt={respect_robots})"
        )

        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }

        all_summaries: list[dict[str, Any]] = []
        all_pages: list[dict[str, Any]] = []

        async with httpx.AsyncClient(headers=headers) as client:
            for raw_url in seed_urls[:50]:
                try:
                    summary, pages = await crawl_and_audit_storefront(
                        client=client,
                        raw_seed_url=raw_url,
                        max_pages_per_site=max_pages,
                        respect_robots=respect_robots,
                        timeout_secs=timeout_secs,
                    )
                except ValueError as exc:
                    Actor.log.warning(f"Rejected unsafe or invalid URL '{raw_url}': {exc}")
                    continue

                all_summaries.append(summary)
                all_pages.extend(pages)
                await Actor.push_data(summary)
                for page_rec in pages:
                    await Actor.push_data(page_rec)

                Actor.log.info(
                    f"Audited {summary['domain']}: pages={summary['pages_audited']} "
                    f"score={summary['score_0_to_100']}/100 verdict={summary['eaa_readiness_verdict']} "
                    f"critical={summary['critical_violations_count']} warnings={summary['warnings_count']}"
                )

        report_md = render_markdown_audit_report(all_summaries, all_pages)
        await Actor.set_value("EAA_AUDIT_REPORT.md", report_md, content_type="text/markdown; charset=utf-8")
        Actor.log.info("Saved downloadable report EAA_AUDIT_REPORT.md to Default Key-Value Store.")
