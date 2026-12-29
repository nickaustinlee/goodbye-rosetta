"""Allow running via `python3 -m goodbye_rosetta`."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
