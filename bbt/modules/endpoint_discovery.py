"""Endpoint discovery module.

Finds API endpoints from HTML sources, JavaScript bundles, robots.txt,
sitemap.xml and common test/debug paths. Also detects GraphQL endpoints.
Returns findings with severity based on sensitivity.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List
from urllib.parse import urljoin, urlparse

from ..findings import Finding
from ..target import Target
from .base import BaseModule


SENSITIVE_PATHS: set[str] = {
    "/debug", "/trace", "/server-status", "/server-info", "/actuator",
    "/actuator/health", "/actuator/env", "/actuator/logfile",
    "/admin", "/administrator", "/console", "/phpmyadmin",
    "/swagger-ui.html", "/swagger/index.html", "/api-docs",
    "/openapi.json", "/graphql", "/graphiql", "/graphql-playground",
    "/.env", "/.git/HEAD", "/wp-admin", "/wp-login.php",
    "/robots.txt", "/sitemap.xml",
}


_JS_URL_RE = re.compile(
    r"[\"'\x60](/{2,200}?[^\"'\x60\s<>]{3,200})[\"'\x60]",
    re.I,
)

_ROBOTS_ALLOW_RE = re.compile(r"^\s*allow:\s*(.+)$", re.I | re.M)
_ROBOTS_DISALLOW_RE = re.compile(r"^\s*disallow:\s*(.+)$", re.I | re.M)
_SITEMAP_LOC_RE = re.compile(r"<loc>([^<]+)</loc>", re.I)

_GRAPHQL_HINTS = ("/graphql", "/graphiql", "/graphql-playground", "/api/graphql")


class EndpointDiscoveryModule(BaseModule):
    name = "endpoint_discovery"
    description = "API endpoint discovery from HTML, JS, robots, sitemap and debug probes"
    modes = ("web", "full")
    required_tools = ()

    def applies(self, target: Target) -> bool:
        return target.is_web

    def run(self, target: Target) -> List[Finding]:
        from ..checks import resolve_web_entry
        base_url, resp = resolve_web_entry(self.ctx, target)
        if not base_url:
            return []

        findings: List[Finding] = []
        parsed = urlparse(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        discovered: Dict[str, str] = {}

        html = (resp.text or "") if resp is not None else ""
        self._extract_from_html(discovered, html, base_url, origin)

        if self.config.extract_js:
            js_paths = self._fetch_js_bundles(base_url, html, origin)
            for js_path in js_paths:
                js_resp = self.http.get(js_path)
                if js_resp is None or js_resp.status_code != 200:
                    continue
                self._extract_from_text(discovered, js_resp.text or "", js_path)

        robots_resp = self.http.get(urljoin(origin, "/robots.txt"))
        if robots_resp is not None and robots_resp.status_code == 200:
            self._extract_from_robots(discovered, robots_resp.text or "")

        sitemap_resp = self.http.get(urljoin(origin, "/sitemap.xml"))
        if sitemap_resp is not None and sitemap_resp.status_code == 200:
            self._extract_from_sitemap(discovered, sitemap_resp.text or "")

        debug_findings = self._probe_debug_endpoints(base_url, origin)
        findings.extend(debug_findings)

        # GraphQL detection
        graphql_findings = self._check_graphql(base_url, origin, html, discovered)
        findings.extend(graphql_findings)

        if not discovered:
            return findings

        sensitive: List[tuple] = []
        informational: List[tuple] = []
        for path, source in sorted(discovered.items()):
            normalized = path.lstrip("/")
            if normalized in SENSITIVE_PATHS or any(
                normalized.startswith(p.lstrip("/")) for p in SENSITIVE_PATHS
            ):
                sensitive.append((path, source))
            else:
                informational.append((path, source))

        if sensitive:
            evidence_lines = [f"  {p} (via {src})" for p, src in sensitive[:20]]
            findings.append(
                Finding(
                    title=f"Sensitive endpoint(s) discovered ({len(sensitive)})",
                    severity="medium",
                    category="endpoint-discovery",
                    target=base_url,
                    description=(
                        f"{len(sensitive)} endpoint(s) matching sensitive patterns were found. "
                        "Review each for unintended exposure of debugging interfaces, "
                        "management consoles, or unauthenticated API routes."
                    ),
                    evidence="\n".join(evidence_lines),
                    remediation=(
                        "Restrict access to sensitive endpoints behind authentication and/or IP "
                        "allowlists. Remove debug interfaces from production builds."
                    ),
                    confidence="high",
                )
            )

        if informational:
            evidence_lines = [f"  {p} (via {src})" for p, src in informational[:30]]
            findings.append(
                Finding(
                    title=f"API endpoints discovered ({len(informational)})",
                    severity="info",
                    category="endpoint-discovery",
                    target=base_url,
                    description="Endpoints exposed through static analysis of HTML, JS and XML.",
                    evidence="\n".join(evidence_lines),
                    remediation=(
                        "Ensure all API endpoints enforce proper authentication and authorisation. "
                        "Avoid leaking internal route structure to unauthenticated users."
                    ),
                    confidence="high",
                )
            )

        self.ctx.write_json(
            "endpoints.json",
            [{"path": p, "source": s} for p, s in sorted(discovered.items())],
            key="endpoints",
        )
        return findings

    @staticmethod
    def _extract_from_html(
        discovered: Dict[str, str], html: str, base_url: str, origin: str
    ) -> None:
        for match in _JS_URL_RE.findall(html):
            path = match.strip().rstrip(".,;'`")
            if path.startswith("//"):
                path = f"https:{path}"
            elif not path.startswith(("http://", "https://")):
                path = urljoin(base_url, path)
            parsed = urlparse(path)
            if f"{parsed.scheme}://{parsed.netloc}" == origin:
                url_path = parsed.path.rstrip("/")
                if url_path and len(url_path) <= 250 and url_path not in discovered:
                    discovered[url_path] = "html"

    @staticmethod
    def _extract_from_text(discovered: Dict[str, str], text: str, source: str) -> None:
        for match in _JS_URL_RE.findall(text):
            path = match.strip().rstrip(".,;'`")
            if not path.startswith(("http://", "https://", "/")):
                continue
            if path.startswith("//"):
                path = f"https:{path}"
            parsed = urlparse(path)
            if parsed.path and len(parsed.path) <= 250 and parsed.path not in discovered:
                discovered[parsed.path] = source

    @staticmethod
    def _fetch_js_bundles(base_url: str, html: str, origin: str) -> List[str]:
        script_re = re.compile(
            r"['\"](/[^'\">\s]{3,200})['\"]",
            re.I,
        )
        scripts: List[str] = []
        for src in script_re.findall(html or ""):
            absolute = urljoin(base_url, src)
            if absolute.startswith(origin) and absolute not in scripts:
                scripts.append(absolute)
        return scripts[:8]

    @staticmethod
    def _extract_from_robots(discovered: Dict[str, str], text: str) -> None:
        for match in _ROBOTS_ALLOW_RE.findall(text) + _ROBOTS_DISALLOW_RE.findall(text):
            path = match.strip()
            if path and not path.startswith(("http://", "https://", "#", "*")):
                full = urljoin("http://example.com/", path)
                if parsed.path and len(parsed.path) <= 250 and parsed.path not in discovered:
                    discovered[parsed.path] = "robots.txt"

    @staticmethod
    def _extract_from_sitemap(discovered: Dict[str, str], text: str) -> None:
        for loc in _SITEMAP_LOC_RE.findall(text or ""):
            loc = loc.strip()
            if not loc.startswith(("http://", "https://")):
                continue
            parsed = urlparse(loc)
            if parsed.path and len(parsed.path) <= 250 and parsed.path not in discovered:
                discovered[parsed.path] = "sitemap.xml"

    def _probe_debug_endpoints(self, base_url: str, origin: str) -> List[Finding]:
        findings: List[Finding] = []
        probes = [
            "/debug", "/trace", "/server-status", "/server-info",
            "/actuator", "/actuator/health", "/actuator/env",
            "/admin", "/administrator", "/console",
            "/swagger-ui.html", "/swagger/index.html",
            "/api-docs", "/openapi.json",
            "/.env", "/.git/HEAD",
            "/graphql", "/graphiql",
            "/wp-admin", "/wp-login.php",
        ]
        alive: List[str] = []
        for path in probes:
            url = urljoin(origin, path)
            try:
                resp = self.http.get(url, timeout=5)
            except Exception:  # noqa: BLE001
                continue
            if resp is None:
                continue
            if resp.status_code in (200, 401, 403):
                alive.append(f"{url} (HTTP {resp.status_code})")
        if alive:
            findings.append(
                Finding(
                    title=f"Debug/test endpoint(s) reachable ({len(alive)})",
                    severity="medium",
                    category="endpoint-discovery",
                    target=base_url,
                    description=(
                        "One or more diagnostic, administrative or development-only paths returned "
                        "a non-error response. These can leak configuration, internals or allow "
                        "unauthorised access when left exposed in production."
                    ),
                    evidence="\n".join(f"  {u}" for u in alive[:20]),
                    remediation=(
                        "Disable or restrict access to all debug, admin and diagnostic interfaces "
                        "in production environments. Use network-level controls and authentication."
                    ),
                    confidence="high",
                )
            )
        return findings

    def _check_graphql(
        self, base_url: str, origin: str, html: str, discovered: Dict[str, str]
    ) -> List[Finding]:
        findings: List[Finding] = []
        hit_urls: List[str] = []
        for hint in _GRAPHQL_HINTS:
            url = urljoin(origin, hint)
            if url in discovered:
                hit_urls.append(url)
                continue
            try:
                resp = self.http.get(url, timeout=5)
            except Exception:  # noqa: BLE001
                continue
            if resp is None:
                continue
            body = (resp.text or "").lower()
            status = resp.status_code
            is_endpoint = status in (200, 400, 405)
            has_gql_signals = any(
                kw in body
                for kw in ("graphql", "gql", '"query"', '"mutation"', "__schema", "playground", "graphiql")
            )
            html_has_hint = any(h in html.lower() for h in ("graphql", "gql"))
            if is_endpoint and (has_gql_signals or html_has_hint or hint.endswith("/graphql")):
                hit_urls.append(f"{url} (HTTP {status})")
        if hit_urls:
            findings.append(
                Finding(
                    title="GraphQL endpoint detected",
                    severity="medium",
                    category="endpoint-discovery",
                    target=base_url,
                    description=(
                        "One or more GraphQL-related paths responded or were referenced in page "
                        "source. GraphQL APIs may expose introspection and bulk data access if "
                        "not hardened."
                    ),
                    evidence="\n".join(f"  {u}" for u in hit_urls[:10]),
                    remediation=(
                        "Disable introspection in production, enforce query depth/complexity limits, "
                        "and add authentication/authorisation checks on the GraphQL entry point."
                    ),
                    confidence="high",
                )
            )
        return findings
