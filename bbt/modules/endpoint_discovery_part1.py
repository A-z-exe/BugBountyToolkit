"""Endpoint discovery module.

Finds API endpoints from HTML sources, JavaScript bundles, robots.txt,
sitemap.xml and common test/debug paths. Also detects GraphQL endpoints.
Returns findings with severity based on sensitivity.
"""
from __future__ import annotations

import re
from typing import Dict, List
from urllib.parse import urljoin, urlparse

from ..findings import Finding
from ..target import Target
from .base import BaseModule


SENSITIVE_PATHS = {
    "/debug", "/trace", "/server-status", "/server-info", "/actuator",
    "/actuator/health", "/actuator/env", "/actuator/logfile",
    "/admin", "/administrator", "/console", "/phpmyadmin",
    "/swagger-ui.html", "/swagger/index.html", "/api-docs",
    "/openapi.json", "/graphql", "/graphiql", "/graphql-playground",
    "/.env", "/.git/HEAD", "/wp-admin", "/wp-login.php",
    "/robots.txt", "/sitemap.xml",
}


JS_URL_RE = re.compile(
    r'["'`](/{2,200}?[^"'`\s<>]{3,200})["'`]'
    re.I,
)


ROBOTS_ALLOW_RE = re.compile(r"^\s*allow:\s*(.+)$", re.I | re.M)
ROBOTS_DISALLOW_RE = re.compile(r"^\s*disallow:\s*(.+)$", re.I | re.M)
SITEMAP_LOC_RE = re.compile(r"<loc>([^<]+)</loc>", re.I)