# BugBountyToolkit

**Advanced bug bounty toolkit with parallel recon, endpoint discovery, SSRF testing & rate limiting. Python-only, zero dependencies.**

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🚀 **Parallel Recon Runner** | Run multiple modules concurrently with `ThreadPoolExecutor` |
| 🔍 **Endpoint Discovery** | Extract API paths from HTML, JS bundles, robots.txt, sitemap.xml, GraphQL |
| 🛡️ **SSRF Testing** | Improved response classification and payload generation |
| ⚡ **Rate Limiting** | Configurable per-module rate limits |
| 🐍 **Python-only** | No external binary dependencies |

---

## 📦 Quick Start

```bash
# Clone and install
git clone https://github.com/A-z-exe/BugBountyToolkit.git
cd BugBountyToolkit
pip install -e .

# Run a scan
bbt scan example.com

# Or run specific modules
bbt scan example.com --modules endpoint_discovery,ssrf
```

---

## 📚 Documentation

- [Installation](getting-started/installation.md)
- [Quick Start](getting-started/quickstart.md)
- [Configuration](getting-started/configuration.md)
- [Modules](modules/endpoint-discovery.md)
- [CLI Reference](cli.md)

---

## 🔗 Related Projects

| Project | Description |
|---------|-------------|
| [**dns-intel**](https://github.com/A-z-exe/dns-intel) | DNS recon & asset discovery platform |
| [**SchnellVPN**](https://github.com/A-z-exe/SchnellVPN) | Xray-core VPN client for Android/Desktop |
| [**bbt-os**](https://github.com/A-z-exe/bbt-os) | Kali-based bug bounty workstation overlay |

---

## 📄 License

MIT License — Copyright (c) 2026 AmirHossein Zarei (A-z-exe)
