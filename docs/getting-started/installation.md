# Installation

## Requirements

- Python 3.8+
- pip
- Git

## Install from Source

```bash
# Clone the repository
git clone https://github.com/A-z-exe/BugBountyToolkit.git
cd BugBountyToolkit

# Install in development mode
pip install -e .

# Or install with optional dependencies
pip install -e ".[recon]"  # for DNS recon features
pip install -e ".[dev]"    # for development
```

## Verify Installation

```bash
# Check version
bbt --version

# List available modules
bbt modules
```
