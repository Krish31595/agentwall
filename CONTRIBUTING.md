# Contributing to agentwall

Thanks for helping make AI agents safer!

## Setup

```bash
git clone https://github.com/Krish31595/agentwall && cd agentwall
pip install -e ".[dev]"
pytest -q
```

## Guidelines

- Keep the runtime **dependency-free** (pure Python standard library).
- Add tests for any new detector, policy rule, or monitor check.
- Run `agentwall replay examples/replay_injection_exfil.jsonl` before opening a PR.
- Synthetic incident recordings in `examples/` are especially welcome.

## Questions & Ideas

Use [GitHub Discussions](https://github.com/Krish31595/agentwall/discussions) for design ideas, policies, and questions.
For security vulnerabilities, see [SECURITY.md](SECURITY.md).
