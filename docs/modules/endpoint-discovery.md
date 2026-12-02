# Endpoint Discovery Module

Extract API endpoints from HTML, JavaScript bundles, robots.txt, and sitemap.xml.

## Overview

The **EndpointDiscoveryModule** finds API endpoints and debug/test routes from web applications. It supports:

- HTML and JavaScript static analysis
- robots.txt parsing
- Sitemap.xml parsing
- Debug endpoint probing

## Usage

```bash
# Run from CLI
bbt modules endpoint_discovery --target example.com

# Or via the main scanner
bbt scan example.com --modules endpoint_discovery
```

## Configuration Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `extract_js` | boolean | `true` | Fetch and analyze JavaScript bundles |
| `probe_debug` | boolean | `true` | Probe for common debug endpoints |
| `max_workers` | integer | `4` | Parallel worker count |

## Example Output

```
🔍 Discovered 42 API endpoints
  • /api/v1/users (html)
  • /api/v1/login (js)
  • /graphql (robots.txt)
  • /debug/server-status (sitemap)
```

### Sensitive Endpoints Flagged

- `/debug/*`, `/trace/*`, `/server-status`, `/server-info`
- `/actuator/*`, `/console`, `/phpmyadmin`
- `/swagger-ui.html`, `/api-docs`, `/graphql`
