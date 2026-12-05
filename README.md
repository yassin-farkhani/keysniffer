# Keysniffer

Find leaked secrets (API keys, tokens, private keys) in your code before someone else does.

> **Status:** work in progress. This README will be expanded as the project grows.

## Quick start

```bash
pip install -e ".[dev]"
keysniffer scan path/to/project
```

Exit codes: `0` no secrets found, `1` secrets found, `2` error.

## Running the tests

```bash
pytest
```

## License

MIT
