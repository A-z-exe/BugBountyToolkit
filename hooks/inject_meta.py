"""Inject Open Graph + Twitter card meta tags into every built page.

Runs as a post_build hook (MkDocs >= 1.5), so it operates on the final HTML
files in the site/ directory — no fragile template overrides needed.
"""

import re
from pathlib import Path

SITE_URL = "https://a-z-exe.github.io/BugBountyToolkit"
TITLE = "BugBountyToolkit"
DESC = "Advanced bug bounty toolkit with parallel recon, endpoint discovery, SSRF testing & rate limiting"
TWITTER_SITE = "@A-z-exe"

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _og_block(page_title: str, og_url: str) -> str:
    return (
        '<meta property="og:type" content="website">\n'
        '<meta property="og:site_name" content="%s">\n'
        '<meta property="og:title" content="%s">\n'
        '<meta property="og:description" content="%s">\n'
        '<meta property="og:url" content="%s">\n'
        '<meta property="og:image" content="%s">\n'
        '<meta property="og:image:width" content="1200">\n'
        '<meta property="og:image:height" content="630">\n'
        '<meta property="og:image:alt" content="%s - official site">\n'
        '<meta name="twitter:card" content="summary_large_image">\n'
        '<meta name="twitter:title" content="%s">\n'
        '<meta name="twitter:description" content="%s">\n'
        '<meta name="twitter:site" content="%s">\n'
        '<meta name="twitter:image" content="%s">\n'
    ) % (
        TITLE,
        page_title,
        DESC,
        og_url,
        SITE_URL + "/og-image.png",
        TITLE,
        page_title,
        DESC,
        TWITTER_SITE,
        SITE_URL + "/og-image.png",
    )


def on_post_build(config) -> None:
    site_dir = Path(config.site_dir)
    for html in site_dir.rglob("*.html"):
        rel = html.relative_to(site_dir)
        parts = list(rel.parts)
        if parts[-1] == "index.html":
            parts = parts[:-1]
        url_path = "/" + "/".join(parts) if parts else ""
        og_url = SITE_URL + url_path

        text = html.read_text(encoding="utf-8")
        if "og:title" in text or "</head>" not in text:
            continue
        m = _TITLE_RE.search(text)
        page_title = m.group(1).strip() if m else TITLE
        text = text.replace(
            "</head>",
            _og_block(page_title, og_url) + "</head>",
            1,
        )
        html.write_text(text, encoding="utf-8")
