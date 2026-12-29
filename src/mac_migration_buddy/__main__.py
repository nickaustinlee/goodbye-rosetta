"""Allow running via `python3 -m mac_migration_buddy`."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
