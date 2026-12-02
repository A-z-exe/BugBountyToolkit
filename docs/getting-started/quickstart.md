# Quick Start

## Basic Scan

```bash
# Scan a target with all enabled modules
bbt scan example.com

# Scan with specific modules
bbt scan example.com --modules endpoint_discovery,ssrf

# Parallel execution (4 workers)
bbt scan example.com --parallel --workers 4
```

## Output Formats

```bash
# JSON output
bbt scan example.com --format json --output results.json

# Markdown report
bbt scan example.com --format markdown --output report.md

# Console (default)
bbt scan example.com
```

## Configuration File

Create a `bbt-config.yaml`:

```yaml
target: "example.com"
modules:
  - endpoint_discovery
  - ssrf
parallel: true
max_workers: 4
rate_limit: 10
timeout: 30
```

Then run:
```bash
bbt scan --config bbt-config.yaml
```
