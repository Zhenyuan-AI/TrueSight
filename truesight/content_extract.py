"""HTML/JSON content extraction and JS-upgrade detection helpers."""
from __future__ import annotations

from bs4 import BeautifulSoup

try:
    from markdownify import markdownify as md
except Exception:
    md = None

try:
    import trafilatura
except Exception:
    trafilatura = None

CHALLENGE_MARKERS = (
    "just a moment...",
    "cf-browser-verification",
    "checking your browser",
    "enable javascript and cookies",
    "verify you are human",
    "ddos-guard",
)


def extract_clean_content(html: str, content_type: str, final_url: str) -> tuple[str, str, str]:
    """Return (title, markdown_content, extractor_name)."""
    ct = (content_type or "").lower()
    if any(
        k in ct
        for k in ("application/json", "text/plain", "text/markdown", "application/xml", "text/xml")
    ):
        return "", html.strip()[:40000], "raw"

    soup = BeautifulSoup(html, "html.parser")
    title = (soup.title.string or "").strip()[:200] if soup.title and soup.title.string else ""

    if trafilatura is not None:
        try:
            extracted = trafilatura.extract(
                html,
                url=final_url,
                output_format="markdown",
                include_links=True,
                include_tables=True,
                favor_precision=False,
            )
            if extracted and len(extracted.strip()) >= 120:
                return title, extracted.strip()[:40000], "trafilatura"
        except Exception:
            pass

    for tag in soup(
        ["script", "style", "noscript", "svg", "iframe", "nav", "header", "footer", "aside", "form"]
    ):
        tag.decompose()
    main_node = soup.find("article") or soup.find("main") or soup.body or soup
    if md is not None:
        text_md = md(str(main_node), heading_style="ATX", strip=["img"]).strip()
    else:
        text_md = main_node.get_text("\n", strip=True)
    lines = [ln.strip() for ln in text_md.splitlines() if ln.strip()]
    return title, "\n".join(lines)[:40000], "bs4"


def needs_js_upgrade(status_code: int, html: str, extracted_md: str) -> bool:
    """Heuristic detecting JS-rendered SPA shells or anti-bot challenge pages."""
    if status_code in (403, 429, 503):
        return True
    low = (html or "")[:6000].lower()
    if any(m in low for m in CHALLENGE_MARKERS):
        return True
    if len(html or "") > 1500 and len(extracted_md.strip()) < 120:
        return True
    return False
