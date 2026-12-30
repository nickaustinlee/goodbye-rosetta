"""Shared safe, read-only system helpers."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import datetime
import json
import os
import re
import plistlib
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


_scan = ContextVar("scan", default=None)


@contextmanager
def track_scan(coverage: dict, name: str, warnings: Optional[list] = None):
    coverage[name] = "complete"
    token = _scan.set((coverage, name, warnings))
    try:
        yield
    finally:
        _scan.reset(token)


def mark_incomplete(name: Optional[str] = None) -> None:
    active = _scan.get()
    if active:
        coverage, current, _ = active
        coverage[name or current] = "partial"


def scan_warning(path, reason: str, *, scope: str = "path") -> None:
    """Record the narrowest known gap so that unrelated items remain comparable."""
    active = _scan.get()
    if active and active[2] is not None:
        active[2].append({"scanner": active[1], "path": str(path),
                          "reason": reason, "scope": scope})


def run_cmd(cmd: List[str], timeout: int = 15) -> Tuple[int, str, str]:
    """Run a subprocess safely without shell interpolation."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return -1, "", ""


def valid_package(name: str) -> bool:
    return isinstance(name, str) and bool(re.fullmatch(
        r"(?:[A-Za-z0-9_][\w.-]*/[A-Za-z0-9_][\w.-]*/)?[A-Za-z0-9_][\w@.+-]*", name, re.ASCII))


def brew_packages(raw: str) -> Dict[str, List[str]]:
    """Normalize the installed inventory from brew info --json=v2 --installed."""
    data = json.loads(raw)
    result = {}
    for kind, key, field, official in (
        ("--formula", "formulae", "name", "homebrew/core"),
        ("--cask", "casks", "token", "homebrew/cask"),
    ):
        if not isinstance(data, dict) or not isinstance(data.get(key), list):
            raise ValueError("Missing Homebrew inventory section")
        names = set()
        for item in data[key]:
            if not isinstance(item, dict) or not valid_package(item.get(field)):
                raise ValueError("Invalid installed package record")
            name = item[field]
            tap = item.get("tap")
            full = item.get("full_" + field) or name
            if not valid_package(full) or "/" in name or full.split("/")[-1] != name:
                raise ValueError("Invalid full package name")
            if tap:
                qualified = f"{tap}/{name}"
                if not valid_package(qualified) or full not in (name, qualified):
                    raise ValueError(f"Inconsistent tap for {name}")
                full = name if tap == official else qualified
            elif full.startswith(official + "/"):
                full = name
            if full in names:
                raise ValueError(f"Duplicate Homebrew package {full}")
            names.add(full)
        result[kind] = sorted(names)
    return result


def brew_package_aliases(raw: str) -> Dict[str, Dict[str, set]]:
    """Map each installed formula/cask short name to all disk dir names it may match."""
    data = json.loads(raw)
    result: Dict[str, Dict[str, set]] = {"--formula": {}, "--cask": {}}
    if not isinstance(data, dict):
        raise ValueError("Invalid Homebrew JSON root")
    for kind, key, field, extra_fields in (
        ("--formula", "formulae", "name", ("oldnames", "aliases")),
        ("--cask", "casks", "token", ("old_tokens",)),
    ):
        for item in data.get(key, []):
            if not isinstance(item, dict) or not isinstance(item.get(field), str):
                continue
            name = item[field]
            names = {name}
            for extra in extra_fields:
                vals = item.get(extra) or []
                if isinstance(vals, list):
                    names.update(v for v in vals if isinstance(v, str) and v)
            result[kind][name] = names
    return result


def qualify_leaves(names, packages) -> List[str]:
    installed = packages["--formula"]
    installed_set = set(installed)
    result = []
    for name in names:
        if name in installed_set:
            result.append(name)
            continue
        matches = [p for p in installed if p.split("/")[-1] == name]
        if len(matches) != 1:
            raise ValueError(f"Missing or ambiguous installed formula {name}")
        result.append(matches[0])
    return sorted(result)


def fs_identity(path: Path) -> Optional[Tuple[int, int]]:
    """Return (st_dev, st_ino) for path via lstat, or None if unavailable."""
    try:
        info = path.lstat()
        return (info.st_dev, info.st_ino)
    except OSError:
        return None


def dirent_key(path: Path) -> Optional[Tuple[int, int, int, int, str]]:
    """Identify a directory entry across case-only aliases while keeping hard links distinct."""
    try:
        info = path.lstat()
        parent = path.parent.lstat()
        return (parent.st_dev, parent.st_ino, info.st_dev, info.st_ino, path.name.casefold())
    except OSError:
        return None


def read_plist(path: Path) -> Optional[Dict[str, Any]]:
    """Read a binary or XML macOS property list, returning None on error."""
    try:
        if not path.is_file():
            if path.exists():
                scan_warning(path, "Expected a regular plist file")
            return None
        with path.open("rb") as f:
            data = plistlib.load(f)
            if not isinstance(data, dict):
                raise ValueError("Unexpected plist root")
            return data
    except FileNotFoundError:
        return None
    except Exception as exc:
        scan_warning(path, f"Unreadable plist ({type(exc).__name__})")
        return None


def file_version(path: Path) -> list:
    """Detect a replaced directory, symlink or executable between review and use."""
    info = path.lstat()
    return [info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def mtime_year(path: Path) -> Optional[int]:
    """Return the modification year of a path, or None if inaccessible."""
    try:
        return datetime.datetime.fromtimestamp(path.stat().st_mtime).year
    except OSError:
        return None


def redact_home(obj: Any, home_str: Optional[str] = None) -> Any:
    """Recursively replace the user's home directory path with '~' for safe sharing."""
    home = (home_str or str(Path.home())).rstrip("/")
    if not home:
        return obj
    if isinstance(obj, str):
        return obj.replace(home, "~")
    if isinstance(obj, list):
        return [redact_home(item, home) for item in obj]
    if isinstance(obj, dict):
        return {k: redact_home(v, home) for k, v in obj.items()}
    return obj
