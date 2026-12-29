# Contributing to Mac Migration Buddy

Thanks for helping make Apple Silicon migrations safer for everyone!

## Principles

- **Zero third-party runtime dependencies:** Everything under `src/mac_migration_buddy/` must run on Apple's built-in `/usr/bin/python3` (Python 3.9+ standard library only).
- **Safety over convenience:** Never weaken prerequisite checks, SHA-256 verification, conflict preservation, or scoped `sudo` boundaries.
- **No personal data in commits:** Never commit local audit outputs (`before*.json`, `report*.md`, `lab-results/`), usernames, or machine-specific paths. Use `--redact-home` when sharing reports in issues.

## Running Tests Locally

All local tests run in isolated temporary directories and never modify your Mac:

```bash
# Core application regression suite (93 tests)
/usr/bin/python3 -B -m unittest discover -s tests -v

# Optional AWS lab offline tests (16 tests, zero cloud calls)
/usr/bin/python3 -B -m unittest discover -s infrastructure/aws-mac -p "test_*.py" -v
```

## Pull Requests

1. Add or update unit tests in `tests/` covering any bugfix or new behavior.
2. Update `CHANGELOG.md` under `[Unreleased]` for user-visible fixes or features.
3. Verify both test commands above pass cleanly before opening a PR.
