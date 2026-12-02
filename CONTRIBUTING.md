# Contributing to BugBountyToolkit

Thank you for considering contributing! BugBountyToolkit is an open-source project aimed at helping security researchers and bug bounty hunters.

## 📖 Code of Conduct

Please read our [Code of Conduct](CODE_OF_CONDUCT.md) to ensure a welcoming environment for all contributors.

## 🛠️ Development Setup

1. Fork the repository
2. Clone your fork: `git clone https://github.com/your-username/BugBountyToolkit.git`
3. Create a branch: `git checkout -b feature/amazing-feature`
4. Install dependencies: `pip install -e ".[recon]"`
5. Make your changes
6. Run tests: `pytest tests -v`
7. Commit: `git commit -m "feat: add amazing feature"`
8. Push: `git push origin feature/amazing-feature`
9. Open a Pull Request

## 📋 Pull Request Guidelines

- Follow the existing code style (ruff configured for Python 3.8+)
- Add or update documentation as needed
- Ensure all tests pass
- Add a clear description of what your PR changes and why

## 🐛 Reporting Issues

- Use the [Issues](https://github.com/A-z-exe/BugBountyToolkit/issues) page
- Include reproduction steps and environment details
- Label issues appropriately (bug, enhancement, question)

## 💡 Development Tips

- Lint with: `ruff check bbt tests bugbounty_tool.py`
- Format with: `ruff format`
- Type hints are appreciated for all new functions
- Keep the modular architecture intact
