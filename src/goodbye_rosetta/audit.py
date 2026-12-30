"""Read-only macOS Intel / Rosetta 2 readiness scanner and before/after diff engine."""

from __future__ import annotations

import ctypes
import ctypes.util
import datetime
import json
import os
import platform
import re
import shutil
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import __version__
from .macho import classify_archs, inspect_macho_archs, is_intel_problem
from .utils import (
    brew_package_aliases, brew_packages, dirent_key, file_version, fs_identity,
    mark_incomplete, mtime_year, qualify_leaves, read_plist, run_cmd, scan_warning, track_scan,
)

P_TRANSLATED = 0x00020000  # sys/proc.h: process is executing under Rosetta 2

DATA_DIR_PREFIXES = ("mysql", "mariadb", "postgres", "mongodb", "redis")


def _detect_intel_data_dirs() -> List[str]:
    """Discover local database data directories under /usr/local/var regardless of version."""
    found: Set[str] = set()
    var_dir = Path("/usr/local/var")
    if var_dir.is_dir():
        try:
            for entry in var_dir.iterdir():
                if not entry.is_dir() or entry.is_symlink():
                    continue
                low = entry.name.lower()
                if any(
                    low == p
                    or low.startswith((p + "@", p + "-", p + "_"))
                    or (p == "postgres" and low.startswith("postgresql"))
                    for p in DATA_DIR_PREFIXES
                ):
                    found.add(f"/usr/local/var/{entry.name}")
        except OSError:
            pass
    if Path("/usr/local/var/db/redis").is_dir():
        found.add("/usr/local/var/db/redis")
    return sorted(found)


# ---------------------------------------------------------------------------
# System Info & Spotlight Helper
# ---------------------------------------------------------------------------

def get_system_info() -> Dict[str, Any]:
    _, macos_ver, _ = run_cmd(["sw_vers", "-productVersion"])
    _, build_ver, _ = run_cmd(["sw_vers", "-buildVersion"])
    _, chip, _ = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"])
    _, model, _ = run_cmd(["sysctl", "-n", "hw.model"])
    arch = platform.machine()
    _, translated_out, _ = run_cmd(["sysctl", "-n", "sysctl.proc_translated"])
    shell_translated = translated_out == "1"
    rosetta_installed = (
        Path("/Library/Apple/usr/share/rosetta/rosetta").exists()
        or run_cmd(["pkgutil", "--pkg-info", "com.apple.pkg.RosettaUpdateAuto"])[0] == 0
    )
    major_ver = 0
    m = re.match(r"^(\d+)", macos_ver)
    if m:
        major_ver = int(m.group(1))
    return {
        "macos_version": macos_ver,
        "macos_major": major_ver,
        "build_version": build_ver,
        "chip": chip,
        "model": model,
        "arch": arch,
        "shell_translated": shell_translated,
        "rosetta_installed": rosetta_installed,
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "tool_version": __version__,
    }


def batch_last_used_dates(paths: List[Path]) -> Dict[str, str]:
    """Query Spotlight last-used dates in a single fast mdls invocation."""
    if not paths:
        return {}
    cmd = ["mdls", "-name", "kMDItemLastUsedDate", "-raw"] + [str(p) for p in paths]
    rc, out, _ = run_cmd(cmd, timeout=15)
    if rc != 0:
        scan_warning("mdls", "Last-used dates unavailable or incomplete", scope="metadata")
        return {}
    values = out.split("\x00")
    if len(values) < len(paths):
        scan_warning("mdls", "Last-used dates unavailable or incomplete", scope="metadata")
    result: Dict[str, str] = {}
    for p, val in zip(paths, values):
        val = val.strip()
        if val and val != "(null)":
            result[str(p)] = val.split()[0]
        else:
            result[str(p)] = "never / unknown"
    return result


# ---------------------------------------------------------------------------
# 1. Applications & Games Audit
# ---------------------------------------------------------------------------

def find_app_bundles(roots: List[Path], max_depth: int = 3) -> List[Path]:
    """Find .app bundles (case-insensitive) under roots without descending into .app/Contents."""
    found: List[Path] = []
    seen_real: Set[str] = set()
    seen_ids: Set[Tuple[int, int]] = set()
    seen_dirents: Set[Tuple[int, int, int, int, str]] = set()

    def walk(directory: Path, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name.lower())
        except OSError as exc:
            if depth == 0:
                mark_incomplete()
            scan_warning(directory, f"Cannot list directory ({type(exc).__name__})")
            return
        for entry in entries:
            if entry.name.startswith("."):
                continue
            try:
                if entry.suffix.lower() == ".app" and entry.is_dir():
                    real_path = entry.resolve()
                    real = str(real_path)
                    fid = fs_identity(real_path)
                    dkey = dirent_key(entry)
                    if (
                        real not in seen_real
                        and (fid is None or fid not in seen_ids)
                        and (dkey is None or dkey not in seen_dirents)
                    ):
                        seen_real.add(real)
                        if fid is not None:
                            seen_ids.add(fid)
                        if dkey is not None:
                            seen_dirents.add(dkey)
                        found.append(entry)
                    continue
                if entry.is_dir() and not entry.is_symlink():
                    walk(entry, depth + 1)
            except (OSError, RuntimeError):
                scan_warning(entry, "Cannot inspect directory entry")
                continue

    for root in roots:
        if root.exists():
            walk(root, 0)
    return found


def _safe_bundle_child(bundle_root: Path, base_dir: Path, rel_name: str) -> Optional[Path]:
    """Resolve a declared relative executable inside bundle_root without allowing traversal."""
    if not rel_name or rel_name.startswith("/") or ".." in Path(rel_name).parts:
        return None
    candidate = base_dir / rel_name
    try:
        root_real = bundle_root.resolve()
        if candidate.exists() or candidate.is_symlink():
            cand_real = candidate.resolve()
            if cand_real != root_real and root_real not in cand_real.parents:
                return None
    except (OSError, RuntimeError):
        return None
    return candidate


def _strip_script_comments(snippet: str) -> str:
    """Strip shebang line and unquoted shell `#` comments from a launcher script."""
    out_lines: List[str] = []
    for idx, line in enumerate(snippet.splitlines()):
        if idx == 0 and line.startswith("#!"):
            continue
        in_sq = in_dq = escaped = False
        cut = len(line)
        for pos, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and not in_sq:
                escaped = True
            elif ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq and (pos == 0 or line[pos - 1] in " \t;|&()<>"):
                cut = pos
                break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _launcher_references_sibling(snippet: str, sibling_name: str) -> bool:
    """Return True when non-comment launcher script code references sibling_name as a token/path segment."""
    code = _strip_script_comments(snippet)
    if not code:
        return False
    return bool(re.search(
        rf"(?<![A-Za-z0-9_.-]){re.escape(sibling_name)}(?![A-Za-z0-9_.-])",
        code,
    ))


def _inspect_embedded_bundle(bundle_root: Path, item: Path) -> Tuple[str, Optional[Tuple[int, int]]]:
    """Safely inspect an embedded .app/.xpc/.framework inside bundle_root."""
    try:
        root_real = bundle_root.resolve()
        item_real = item.resolve()
        if item_real != root_real and root_real not in item_real.parents:
            return "non_macho", None
        fid = fs_identity(item_real)
    except (OSError, RuntimeError):
        return "non_macho", None

    suffix = item.suffix.lower()
    if suffix in (".app", ".xpc"):
        sub = read_plist(item / "Contents" / "Info.plist") or {}
        sub_exe = sub.get("CFBundleExecutable")
        if isinstance(sub_exe, str) and sub_exe.strip():
            exe = _safe_bundle_child(item, item / "Contents" / "MacOS", sub_exe.strip())
            if exe is None:
                scan_warning(item, f"Declared CFBundleExecutable escapes bundle ({sub_exe.strip()})")
                return "non_macho", fid
            if not exe.exists() or not exe.is_file():
                scan_warning(item, f"Declared CFBundleExecutable missing or not a regular file ({sub_exe.strip()})")
                return "non_macho", fid
            return classify_archs(inspect_macho_archs(exe)), fid
        macos_dir = item / "Contents" / "MacOS"
        if macos_dir.is_dir():
            try:
                for cand in sorted(macos_dir.iterdir()):
                    if cand.is_file():
                        st = classify_archs(inspect_macho_archs(cand))
                        if st != "non_macho":
                            return st, fid
            except OSError:
                scan_warning(macos_dir, "Cannot inspect bundle contents")
        return "non_macho", fid
    if suffix == ".framework":
        status, _ = inspect_bundle_executable(item)
        return status, fid
    if item.is_file():
        return classify_archs(inspect_macho_archs(item)), fid
    return "non_macho", fid


def inspect_app_bundle(app_path: Path) -> Dict[str, Any]:
    """Inspect a .app bundle for architecture, metadata, and embedded Intel helpers."""
    wrapper_dir = app_path / "Wrapper"
    is_ios_wrapped = False
    target_bundle = app_path
    if wrapper_dir.is_dir():
        wrapped_apps = [p for p in wrapper_dir.iterdir() if p.suffix.lower() == ".app" and p.is_dir()]
        if wrapped_apps:
            is_ios_wrapped = True
            target_bundle = wrapped_apps[0]

    info_path = (
        target_bundle / "Info.plist"
        if is_ios_wrapped and (target_bundle / "Info.plist").exists()
        else target_bundle / "Contents" / "Info.plist"
    )
    info = read_plist(info_path) or {}

    name = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or app_path.stem)
    bundle_id = str(info.get("CFBundleIdentifier") or "")
    version = str(
        info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or ""
    )
    category = str(info.get("LSApplicationCategoryType") or "")
    arch_priority = info.get("LSArchitecturePriority") or []
    raw_exe_name = info.get("CFBundleExecutable")
    exe_name = str(raw_exe_name).strip() if isinstance(raw_exe_name, str) and raw_exe_name.strip() else ""

    exe_path: Optional[Path] = None
    declared_exe_invalid = False
    if "CFBundleExecutable" in info and not exe_name:
        scan_warning(app_path, "Invalid CFBundleExecutable in Info.plist")
        declared_exe_invalid = True
    elif exe_name:
        base_dir = target_bundle if is_ios_wrapped else target_bundle / "Contents" / "MacOS"
        exe_path = _safe_bundle_child(target_bundle, base_dir, exe_name)
        if exe_path is None:
            scan_warning(app_path, f"Declared CFBundleExecutable escapes bundle ({exe_name})")
            declared_exe_invalid = True
        elif not exe_path.exists():
            scan_warning(app_path, f"Declared CFBundleExecutable missing ({exe_name})")
            declared_exe_invalid = True
        elif not exe_path.is_file():
            scan_warning(app_path, f"Declared CFBundleExecutable is not a regular file ({exe_name})")
            declared_exe_invalid = True

    archs: Optional[Set[str]] = None
    note = ""
    is_steam_shortcut = False
    unreferenced_macos_helpers: List[str] = []

    # Fallback ONLY when Info.plist did not declare a CFBundleExecutable (e.g. Steam shortcut stubs)
    if not exe_name and not declared_exe_invalid:
        macos_dir = target_bundle / "Contents" / "MacOS"
        if macos_dir.is_dir():
            try:
                candidates = [c for c in sorted(macos_dir.iterdir()) if c.is_file()]
                if candidates:
                    exe_path = candidates[0]
            except OSError:
                scan_warning(macos_dir, "Cannot inspect bundle contents")

    if not declared_exe_invalid and exe_path and exe_path.is_file():
        archs = inspect_macho_archs(exe_path)
        if archs is None:
            try:
                with exe_path.open(errors="ignore") as launcher:
                    snippet = launcher.read(8192)
            except OSError:
                scan_warning(exe_path, "Cannot inspect bundle contents")
                snippet = ""
            if "steam://run/" in snippet:
                is_steam_shortcut = True
                note = "Steam game shortcut"
            else:
                note = "launcher script"
                macos_dir = target_bundle / "Contents" / "MacOS"
                referenced_archs: Optional[Set[str]] = None
                referenced_name = ""
                if macos_dir.is_dir():
                    try:
                        for candidate in sorted(macos_dir.iterdir(), key=lambda p: p.name.lower()):
                            if candidate == exe_path or not candidate.is_file():
                                continue
                            c_archs = inspect_macho_archs(candidate)
                            if not c_archs:
                                continue
                            # Only promote a sibling binary if non-comment launcher code actually references it.
                            if _launcher_references_sibling(snippet, candidate.name) and referenced_archs is None:
                                referenced_archs = c_archs
                                referenced_name = candidate.name
                            elif is_intel_problem(classify_archs(c_archs)):
                                unreferenced_macos_helpers.append(f"MacOS/{candidate.name}")
                    except OSError:
                        scan_warning(macos_dir, "Cannot inspect bundle contents")
                if referenced_archs is not None:
                    archs = referenced_archs
                    note = f"script -> {referenced_name}"
                elif snippet.startswith("#!"):
                    first_line = snippet.splitlines()[0]
                    parts = first_line[2:].strip().split()
                    if parts:
                        interp = parts[0]
                        if interp == "/usr/bin/env":
                            note = f"script ({first_line[2:].strip()})"
                        else:
                            interp_archs = inspect_macho_archs(Path(interp))
                            if interp_archs:
                                archs = interp_archs
                                note = f"script using {interp}"

    status = "steam_shortcut" if is_steam_shortcut else classify_archs(archs)
    if is_ios_wrapped and status == "apple_silicon":
        note = "iOS/iPadOS app (native)"

    plist_forces_rosetta = (
        status == "universal"
        and isinstance(arch_priority, list)
        and len(arch_priority) > 0
        and str(arch_priority[0]) == "x86_64"
    )

    # Check embedded LoginItems, Helpers, XPCServices & Frameworks inside native apps
    embedded_intel: List[str] = list(unreferenced_macos_helpers)
    if status in ("universal", "apple_silicon") and not is_ios_wrapped:
        seen_helper_ids: Set[Tuple[int, int]] = set()
        helper_dirs = (
            (target_bundle / "Contents" / "Library" / "LoginItems", True),
            (target_bundle / "Contents" / "Helpers", True),
            (target_bundle / "Contents" / "XPCServices", True),
            (target_bundle / "Contents" / "Frameworks", False),
        )
        for cdir, check_plain_files in helper_dirs:
            if not cdir.is_dir():
                continue
            try:
                for item in sorted(cdir.iterdir(), key=lambda p: p.name.lower()):
                    if item.name.startswith("."):
                        continue
                    suffix = item.suffix.lower()
                    if suffix in (".app", ".xpc", ".framework") and item.is_dir():
                        sub_status, fid = _inspect_embedded_bundle(target_bundle, item)
                        if fid is not None and fid in seen_helper_ids:
                            continue
                        if fid is not None:
                            seen_helper_ids.add(fid)
                        if is_intel_problem(sub_status):
                            embedded_intel.append(f"{cdir.name}/{item.name}")
                    elif check_plain_files and item.is_file():
                        sub_status, fid = _inspect_embedded_bundle(target_bundle, item)
                        if fid is not None and fid in seen_helper_ids:
                            continue
                        if fid is not None:
                            seen_helper_ids.add(fid)
                        if is_intel_problem(sub_status):
                            embedded_intel.append(f"{cdir.name}/{item.name}")
            except OSError:
                scan_warning(cdir, "Cannot inspect bundle contents")

    is_game = "games" in category.lower()
    fid = fs_identity(app_path)

    return {
        "name": str(name),
        "path": str(app_path),
        "fs_id": list(fid) if fid is not None else None,
        "bundle_id": bundle_id,
        "version": version,
        "status": status,
        "archs": sorted(archs) if archs else [],
        "is_game": is_game,
        "plist_forces_rosetta": plist_forces_rosetta,
        "embedded_intel_helpers": sorted(set(embedded_intel)),
        "note": note,
        "last_used": "",
        "mtime_year": mtime_year(app_path),
    }


def query_system_profiler_intel_apps() -> List[Dict[str, str]]:
    """Query macOS system_profiler to discover Intel-only .app bundles anywhere on disk."""
    rc, out, _ = run_cmd(["system_profiler", "SPApplicationsDataType", "-json"], timeout=30)
    if rc != 0 or not out:
        mark_incomplete("system_profiler")
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        data = None
    if not isinstance(data, dict) or not isinstance(data.get("SPApplicationsDataType"), list):
        mark_incomplete("system_profiler")
        return []
    found: List[Dict[str, str]] = []
    for item in data.get("SPApplicationsDataType", []):
        if not isinstance(item, dict):
            mark_incomplete("system_profiler")
            continue
        ak = str(item.get("arch_kind", ""))
        path = str(item.get("path", ""))
        if not path:
            continue
        is_intel_only = ak in ("arch_i64", "arch_i32", "arch_i32_i64", "arch_ppc") or (
            "i64" in ak and "arm" not in ak
        )
        if is_intel_only and Path(path).exists():
            found.append({
                "name": str(item.get("_name") or Path(path).stem),
                "path": path,
                "version": str(item.get("version") or ""),
                "arch_kind": ak,
            })
    return found


def _inspect_app(path: Path) -> Optional[dict]:
    try:
        return inspect_app_bundle(path)
    except (OSError, ValueError, RuntimeError) as exc:
        scan_warning(path, f"Cannot inspect application ({type(exc).__name__})")
        return None


def _is_archive_or_conda_parent(parent: Path) -> bool:
    if parent == Path("/Users/Shared/Previously Relocated Items"):
        return True
    name = parent.name
    if name in ("anaconda2", "anaconda3") or name.startswith(("miniconda", "miniforge", "mambaforge")):
        try:
            return (
                (parent / "conda-meta").is_dir()
                or (parent / "bin" / "python").exists()
                or (parent / "bin" / "conda").exists()
                or (parent / "condabin" / "conda").exists()
            )
        except OSError:
            return False
    return False


def audit_applications(include_system_profiler: bool = True) -> Dict[str, Any]:
    primary_roots = [Path("/Applications"), Path.home() / "Applications"]
    primary_apps = [app for p in find_app_bundles(primary_roots, max_depth=3) if (app := _inspect_app(p))]
    seen_real: Set[str] = set()
    seen_ids: Set[Tuple[int, int]] = set()
    for a in primary_apps:
        rp = Path(a["path"]).resolve()
        seen_real.add(str(rp))
        fid = fs_identity(rp)
        if fid is not None:
            seen_ids.add(fid)

    # Scan Steam library separately (Apple plans limited Rosetta retention for legacy games)
    steam_common = Path.home() / "Library/Application Support/Steam/steamapps/common"
    steam_games: List[Dict[str, Any]] = []
    if steam_common.is_dir():
        for app_path in find_app_bundles([steam_common], max_depth=3):
            info = _inspect_app(app_path)
            if info is None or info["status"] == "non_macho":
                # Skip uninstalled Steam game stubs with empty Contents/MacOS
                continue
            info["is_game"] = True
            steam_games.append(info)
            rp = app_path.resolve()
            seen_real.add(str(rp))
            fid = fs_identity(rp)
            if fid is not None:
                seen_ids.add(fid)

    other_intel_apps: List[Dict[str, Any]] = []
    support_intel_apps: List[Dict[str, Any]] = []
    leftover_intel_apps: List[Dict[str, Any]] = []

    extra_candidates: List[Path] = []
    if include_system_profiler:
        for sp_item in query_system_profiler_intel_apps():
            extra_candidates.append(Path(sp_item["path"]))
    for p in find_app_bundles([Path("/Library/Application Support")], max_depth=3):
        extra_candidates.append(p)

    for p in extra_candidates:
        try:
            rp = p.resolve()
            real = str(rp)
        except (OSError, RuntimeError):
            scan_warning(p, "Cannot resolve bundle")
            continue
        fid = fs_identity(rp)
        if real in seen_real or (fid is not None and fid in seen_ids):
            continue
        if real.startswith("/usr/local/Cellar/"):
            continue
        info = _inspect_app(p)
        if info is None or not is_intel_problem(info["status"]):
            continue
        seen_real.add(real)
        if fid is not None:
            seen_ids.add(fid)

        p_str = str(p)
        if any(_is_archive_or_conda_parent(parent) for parent in p.parents):
            leftover_intel_apps.append(info)
        elif "/Library/Application Support/" in p_str:
            support_intel_apps.append(info)
        else:
            other_intel_apps.append(info)

    date_targets = [
        Path(a["path"])
        for a in (primary_apps + other_intel_apps + support_intel_apps + steam_games)
        if is_intel_problem(a["status"])
    ]
    last_used = batch_last_used_dates(date_targets)
    for group in (primary_apps, other_intel_apps, support_intel_apps, steam_games):
        for app in group:
            if app["path"] in last_used:
                app["last_used"] = last_used[app["path"]]

    counts = Counter(a["status"] for a in primary_apps)
    return {
        "primary_apps": primary_apps,
        "other_intel_apps": sorted(other_intel_apps, key=lambda x: x["name"].lower()),
        "support_intel_apps": sorted(support_intel_apps, key=lambda x: x["name"].lower()),
        "leftover_intel_apps": sorted(leftover_intel_apps, key=lambda x: x["path"].lower()),
        "steam_games": sorted(steam_games, key=lambda x: x["name"].lower()),
        "counts": dict(counts),
    }


# ---------------------------------------------------------------------------
# 2. Forced-Rosetta ("Open using Rosetta") Check
# ---------------------------------------------------------------------------

def audit_forced_rosetta(all_apps: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_bid: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for app in all_apps:
        if app["bundle_id"]:
            by_bid[app["bundle_id"]].append(app)

    forced_universal: List[Dict[str, Any]] = []
    stale_entries: List[str] = []

    for app in all_apps:
        if app["plist_forces_rosetta"]:
            forced_universal.append({
                "name": app["name"],
                "path": app["path"],
                "bundle_id": app["bundle_id"],
                "source": "Info.plist LSArchitecturePriority",
            })

    ls_plist_path = (
        Path.home()
        / "Library/Preferences/com.apple.LaunchServices/com.apple.LaunchServices.plist"
    )
    ls_data = read_plist(ls_plist_path) or {}
    arm_prefs = ls_data.get("Architectures for arm64")
    if isinstance(arm_prefs, dict):
        seen_paths = {x["path"] for x in forced_universal}
        for bid, entries in sorted(arm_prefs.items()):
            wants_x86 = (
                isinstance(entries, list)
                and any(isinstance(v, str) and v == "x86_64" for v in entries)
            )
            if not wants_x86:
                continue
            matched = by_bid.get(bid, [])
            if not matched:
                stale_entries.append(bid)
                continue
            for app in matched:
                if app["status"] == "universal" and app["path"] not in seen_paths:
                    seen_paths.add(app["path"])
                    forced_universal.append({
                        "name": app["name"],
                        "path": app["path"],
                        "bundle_id": bid,
                        "source": "Finder Get Info ('Open using Rosetta')",
                    })

    return {
        "forced_universal": forced_universal,
        "stale_entries": sorted(set(stale_entries)),
    }


# ---------------------------------------------------------------------------
# 3. Currently Running Rosetta 2 Processes
# ---------------------------------------------------------------------------

def audit_running_rosetta() -> List[Dict[str, Any]]:
    """Detect processes running under Rosetta 2 via P_TRANSLATED flag.

    Uses libproc.proc_pidpath (executable path only — never inspects CLI args or secrets).
    """
    libproc_path = ctypes.util.find_library("proc")
    pidpath_fn = None
    if libproc_path:
        libproc = ctypes.CDLL(libproc_path)
        libproc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        libproc.proc_pidpath.restype = ctypes.c_int

        def _get_path(pid: int) -> str:
            buf = ctypes.create_string_buffer(4096)
            n = libproc.proc_pidpath(pid, buf, 4096)
            return buf.value.decode("utf-8", "replace") if n > 0 else ""

        pidpath_fn = _get_path

    rc, out, _ = run_cmd(["ps", "-axo", "pid=,ppid=,flags="])
    if rc != 0 or not out or pidpath_fn is None:
        mark_incomplete()
        return []

    proc_table: Dict[int, Tuple[int, int]] = {}
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) != 3:
            continue
        try:
            pid, ppid, flags = int(parts[0]), int(parts[1]), int(parts[2], 16)
            proc_table[pid] = (ppid, flags)
        except ValueError:
            continue

    if not proc_table:
        mark_incomplete()
        return []

    def find_rosetta_ancestor(pid: int) -> str:
        cur = pid
        seen: Set[int] = set()
        ancestor_path = ""
        while cur in proc_table and cur not in seen:
            seen.add(cur)
            ppid, _ = proc_table[cur]
            if ppid in proc_table and (proc_table[ppid][1] & P_TRANSLATED):
                p_path = pidpath_fn(ppid) if pidpath_fn else ""
                if p_path:
                    ancestor_path = p_path
                cur = ppid
            else:
                break
        return ancestor_path

    grouped: Dict[str, Dict[str, Any]] = {}
    for pid, (_ppid, flags) in proc_table.items():
        if not (flags & P_TRANSLATED):
            continue
        exe_path = pidpath_fn(pid) if pidpath_fn else ""
        if not exe_path:
            scan_warning(pid, "Translated process exited or is inaccessible", scope="pid")
            continue
        if exe_path not in grouped:
            archs = inspect_macho_archs(Path(exe_path))
            status = classify_archs(archs)
            ancestor = find_rosetta_ancestor(pid) if status == "universal" else ""
            grouped[exe_path] = {
                "path": exe_path,
                "name": Path(exe_path).name,
                "binary_status": status,
                "rosetta_ancestor": ancestor if ancestor != exe_path else "",
                "pids": [],
            }
        grouped[exe_path]["pids"].append(pid)

    results = list(grouped.values())
    results.sort(key=lambda x: (x["binary_status"] != "intel_only", x["path"].lower()))
    return results


# ---------------------------------------------------------------------------
# 4. LaunchAgents & LaunchDaemons
# ---------------------------------------------------------------------------

def _parse_launch_targets(prog: Any, args: List[Any], plist_path: Path) -> List[Tuple[str, Optional[str]]]:
    """Statically unwrap env/arch/open/shell wrappers without executing or leaking env values."""
    argv: List[str] = []
    if prog:
        argv = [str(prog)] + [str(a) for a in args[1:]]
    elif args:
        argv = [str(a) for a in args]
    if not argv:
        return []

    results: List[Tuple[str, Optional[str]]] = []
    forced_arch: Optional[str] = None
    idx = 0
    # Unwrap chained /usr/bin/env and /usr/bin/arch invocations statically.
    for _ in range(8):
        if idx >= len(argv):
            break
        cmd_name = Path(argv[idx]).name
        if cmd_name == "env":
            idx += 1
            while idx < len(argv):
                tok = argv[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in ("-u", "-C", "-P", "-S"):
                    idx += 2
                    continue
                if tok.startswith("-"):
                    idx += 1
                    continue
                if "=" in tok and not tok.startswith("/"):
                    # Never record environment variable values (may contain secrets).
                    idx += 1
                    continue
                break
            continue
        if cmd_name == "arch":
            idx += 1
            while idx < len(argv):
                tok = argv[idx]
                if tok == "--":
                    idx += 1
                    break
                if tok in ("-x86_64", "-x86_64h", "-i386", "-arm64", "-arm64e", "-ppc", "-ppc64"):
                    forced_arch = tok.lstrip("-")
                    idx += 1
                    continue
                if tok == "-arch" and idx + 1 < len(argv):
                    forced_arch = argv[idx + 1]
                    idx += 2
                    continue
                if tok in ("-e", "-d"):
                    idx += 2
                    continue
                if tok.startswith("-"):
                    idx += 1
                    continue
                break
            continue
        break

    if idx < len(argv):
        primary = argv[idx]
        if primary.startswith("/"):
            results.append((primary, forced_arch))
        elif forced_arch or idx > 0:
            scan_warning(plist_path, "Launch item wrapper targets an unresolved relative command")
        if Path(primary).name in ("open", "sh", "bash", "zsh") and idx + 1 < len(argv):
            for a in argv[idx + 1:]:
                if a.startswith("/") and Path(a).exists():
                    results.append((a, forced_arch))
    elif forced_arch:
        scan_warning(plist_path, "Launch item wrapper has no target executable")
    return results


def audit_launch_items() -> List[Dict[str, Any]]:
    dirs = [
        ("User LaunchAgent", Path.home() / "Library/LaunchAgents"),
        ("System LaunchAgent", Path("/Library/LaunchAgents")),
        ("System LaunchDaemon", Path("/Library/LaunchDaemons")),
    ]
    findings: List[Dict[str, Any]] = []
    for scope, d in dirs:
        try:
            plists = sorted(p for p in d.iterdir() if p.suffix == ".plist")
        except FileNotFoundError:
            continue
        except OSError:
            mark_incomplete()
            continue
        for plist_path in plists:
            data = read_plist(plist_path)
            if not data:
                continue
            label = str(data.get("Label") or plist_path.stem)
            disabled = bool(data.get("Disabled", False))
            prog = data.get("Program")
            args = data.get("ProgramArguments") or []
            if not isinstance(args, list):
                scan_warning(plist_path, "Malformed ProgramArguments")
                continue

            candidates = _parse_launch_targets(prog, args, plist_path)
            for cand, forced_arch in candidates:
                cpath = Path(cand)
                if not cpath.exists():
                    continue
                if cpath.suffix.lower() == ".app" and cpath.is_dir():
                    app_info = _inspect_app(cpath)
                    if not app_info:
                        scan_warning(plist_path, "Could not inspect target application")
                        continue
                    status = app_info["status"]
                    archs = app_info["archs"]
                else:
                    archs_set = inspect_macho_archs(cpath)
                    status = classify_archs(archs_set)
                    archs = sorted(archs_set) if archs_set else []

                if forced_arch in ("x86_64", "x86_64h", "i386", "ppc", "ppc64"):
                    if status == "universal" or is_intel_problem(status):
                        status = "intel_only"
                elif forced_arch in ("arm64", "arm64e") and status == "universal":
                    continue

                if is_intel_problem(status):
                    findings.append({
                        "scope": scope,
                        "label": label,
                        "plist": str(plist_path),
                        "executable": cand,
                        "status": status,
                        "archs": archs,
                        "forced_arch": forced_arch or "",
                        "disabled": disabled,
                    })
                    break
    return findings


# ---------------------------------------------------------------------------
# 5. Plugins, Drivers, Extensions, Frameworks & JVMs
# ---------------------------------------------------------------------------

def inspect_bundle_executable(bundle_path: Path) -> Tuple[str, List[str]]:
    """Inspect a macOS bundle (.component, .vst3, .prefPane, .kext, .jdk, etc.)."""
    for info_rel, macos_rel in [
        (Path("Contents/Info.plist"), Path("Contents/MacOS")),
        (Path("Resources/Info.plist"), Path("Versions/Current")),
    ]:
        info = read_plist(bundle_path / info_rel)
        if info and info.get("CFBundleExecutable"):
            exe = bundle_path / macos_rel / str(info["CFBundleExecutable"])
            if exe.exists():
                archs = inspect_macho_archs(exe)
                if archs:
                    return classify_archs(archs), sorted(archs)

    if bundle_path.suffix == ".framework":
        fw_bin = bundle_path / bundle_path.stem
        if fw_bin.exists():
            archs = inspect_macho_archs(fw_bin)
            if archs:
                return classify_archs(archs), sorted(archs)

    if bundle_path.suffix == ".jdk":
        java_bin = bundle_path / "Contents/Home/bin/java"
        if java_bin.exists():
            archs = inspect_macho_archs(java_bin)
            if archs:
                return classify_archs(archs), sorted(archs)

    macos_dir = bundle_path / "Contents/MacOS"
    if macos_dir.is_dir():
        try:
            for item in macos_dir.iterdir():
                if item.is_file():
                    archs = inspect_macho_archs(item)
                    if archs:
                        return classify_archs(archs), sorted(archs)
        except OSError:
            scan_warning(macos_dir, "Cannot inspect bundle contents")

    return "non_macho", []


def audit_plugins_and_drivers() -> Dict[str, List[Dict[str, Any]]]:
    home = Path.home()
    bundle_locations: List[Tuple[str, Path]] = [
        ("Audio Plug-Ins (AU)", Path("/Library/Audio/Plug-Ins/Components")),
        ("Audio Plug-Ins (AU)", home / "Library/Audio/Plug-Ins/Components"),
        ("Audio Plug-Ins (VST)", Path("/Library/Audio/Plug-Ins/VST")),
        ("Audio Plug-Ins (VST)", home / "Library/Audio/Plug-Ins/VST"),
        ("Audio Plug-Ins (VST3)", Path("/Library/Audio/Plug-Ins/VST3")),
        ("Audio Plug-Ins (VST3)", home / "Library/Audio/Plug-Ins/VST3"),
        ("Audio HAL Drivers", Path("/Library/Audio/Plug-Ins/HAL")),
        ("Preference Panes", Path("/Library/PreferencePanes")),
        ("Preference Panes", home / "Library/PreferencePanes"),
        ("QuickLook Generators", Path("/Library/QuickLook")),
        ("QuickLook Generators", home / "Library/QuickLook"),
        ("Spotlight Importers", Path("/Library/Spotlight")),
        ("Spotlight Importers", home / "Library/Spotlight"),
        ("Screen Savers", Path("/Library/Screen Savers")),
        ("Screen Savers", home / "Library/Screen Savers"),
        ("Input Methods", Path("/Library/Input Methods")),
        ("Input Methods", home / "Library/Input Methods"),
        ("Internet Plug-Ins", Path("/Library/Internet Plug-Ins")),
        ("Internet Plug-Ins", home / "Library/Internet Plug-Ins"),
        ("Color Pickers", Path("/Library/ColorPickers")),
        ("Color Pickers", home / "Library/ColorPickers"),
        ("Scanner / Image Capture", Path("/Library/Image Capture/Devices")),
        ("Scanner / TWAIN", Path("/Library/Image Capture/TWAIN Data Sources")),
        ("Kernel Extensions (Legacy)", Path("/Library/Extensions")),
        ("Third-Party Frameworks", Path("/Library/Frameworks")),
        ("Third-Party Frameworks", home / "Library/Frameworks"),
        ("Java Virtual Machines", Path("/Library/Java/JavaVirtualMachines")),
    ]

    findings: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    seen: Set[str] = set()

    for category, directory in bundle_locations:
        if not directory.is_dir():
            continue
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            mark_incomplete()
            continue
        for entry in entries:
            if entry.name.startswith("."):
                continue
            key = str(entry)
            if key in seen:
                continue
            seen.add(key)
            if entry.is_dir():
                status, archs = inspect_bundle_executable(entry)
            elif entry.is_file():
                a = inspect_macho_archs(entry)
                status = classify_archs(a)
                archs = sorted(a) if a else []
            else:
                continue
            if is_intel_problem(status):
                yr = mtime_year(entry)
                likely_obsolete = (
                    category == "Kernel Extensions (Legacy)"
                    or (yr is not None and yr <= 2019)
                )
                try:
                    version = file_version(entry)
                except OSError:
                    scan_warning(entry, "Plug-in changed during inspection")
                    continue
                findings[category].append({
                    "name": entry.name,
                    "file_version": version,
                    "path": str(entry),
                    "status": status,
                    "archs": archs,
                    "mtime_year": yr,
                    "likely_obsolete": likely_obsolete,
                })

    printers_root = Path("/Library/Printers")
    if printers_root.is_dir():
        try:
            for vendor_dir in sorted(printers_root.iterdir()):
                if not vendor_dir.is_dir() or vendor_dir.name in ("PPDs", "Icons"):
                    continue
                intel_bins: List[str] = []
                for root, dirs, files in os.walk(vendor_dir, onerror=lambda exc: scan_warning(exc.filename, "Unreadable printer directory")):
                    dirs[:] = [d for d in dirs if not d.endswith(".lproj")]
                    for fname in files:
                        fpath = Path(root) / fname
                        if fpath.suffix in (
                            ".png", ".icns", ".plist", ".strings", ".pdf",
                            ".ppd", ".gz", ".txt", ".nib",
                        ):
                            continue
                        a = inspect_macho_archs(fpath)
                        if is_intel_problem(classify_archs(a)):
                            intel_bins.append(str(fpath.relative_to(vendor_dir)))
                            if len(intel_bins) >= 25:
                                break
                    if len(intel_bins) >= 25:
                        break
                if intel_bins:
                    findings["Printer Drivers"].append({
                        "name": f"{vendor_dir.name} ({len(intel_bins)}{'+' if len(intel_bins) == 25 else ''} Intel binaries)",
                        "path": str(vendor_dir),
                        "status": "intel_only",
                        "archs": ["x86_64"],
                        "mtime_year": mtime_year(vendor_dir),
                        "likely_obsolete": False,
                        "samples": intel_bins[:5],
                    })
        except OSError:
            mark_incomplete()

    return dict(findings)


# ---------------------------------------------------------------------------
# 6. Homebrew, MacPorts, Developer Runtimes & CLI Binaries
# ---------------------------------------------------------------------------

def intel_path_references(line: str) -> List[str]:
    """Show locations and path fragments only, never arbitrary startup file contents."""
    if line.lstrip().startswith("#"):
        return []
    refs: List[str] = []
    if re.search(r"\b(?:PATH|path)\s*(?:\+?=)", line):
        refs.extend(re.findall(r"/usr/local/(?:opt/[\w@.+-]+(?:/(?:s?bin))?|s?bin)\b", line))
    if re.search(r"/usr/local/bin/brew\b[^\n#]*\bshellenv\b", line):
        refs.append("/usr/local/bin/brew shellenv")
    return refs


def _detect_opt_formulae_in_env_and_rc(shell_files: List[Path]) -> List[str]:
    """Detect keg-only formulae referenced via /usr/local/opt/<formula>/ in PATH or shell rc."""
    pattern = re.compile(r"/usr/local/opt/([A-Za-z0-9@._+-]+)")
    found: Set[str] = set()
    for m in pattern.finditer(os.environ.get("PATH", "")):
        found.add(m.group(1))
    for rc in shell_files:
        try:
            text = rc.read_text(errors="ignore")
            for line in text.splitlines():
                for ref in intel_path_references(line):
                    found.update(pattern.findall(ref))
        except OSError:
            mark_incomplete()
    # Only keep ones that actually exist in /usr/local/Cellar
    cellar = Path("/usr/local/Cellar")
    return sorted(f for f in found if f not in (".", "..") and (cellar / f).is_dir())


def audit_homebrew() -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "intel_brew_present": False,
        "arm_brew_present": False,
        "intel_formula_count": 0,
        "intel_cask_count": 0,
        "intel_leaves": [],
        "intel_taps": [],
        "path_references": [],
        "intel_casks": [],
        "intel_formulae": [],
        "intel_untracked_cellar": [],
        "intel_untracked_caskroom": [],
        "intel_path_opt_formulae": [],
        "intel_data_dirs": [],
        "arm_formula_count": 0,
        "shell_refs_usr_local": [],
        "macports_intel_present": False,
    }

    intel_brew = Path("/usr/local/bin/brew")
    arm_brew = Path("/opt/homebrew/bin/brew")

    if arm_brew.exists():
        result["arm_brew_present"] = True
        cellar = Path("/opt/homebrew/Cellar")
        if cellar.is_dir():
            result["arm_formula_count"] = sum(
                1 for p in cellar.iterdir() if p.is_dir() and not p.name.startswith(".")
            )

    home = Path.home()
    shell_files_with_ref: List[Path] = []
    for rc_name in (".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile"):
        rc_path = home / rc_name
        if rc_path.is_file():
            try:
                text = rc_path.read_text(errors="ignore")
                if "/usr/local" in text:
                    shell_files_with_ref.append(rc_path)
                    result["shell_refs_usr_local"].append(str(rc_path))
                    for number, line in enumerate(text.splitlines(), 1):
                        for match in intel_path_references(line):
                            result["path_references"].append({
                                "file": str(rc_path), "line": number, "reference": match,
                            })
            except OSError:
                mark_incomplete()

    def _has_intel_brew_binaries(brew_repo: Path, cellar_dir: Path) -> bool:
        # 1. Check Homebrew's own vendored portable-ruby (x86_64 on Intel Homebrew installs)
        vendor_ruby_root = brew_repo / "Library/Homebrew/vendor/portable-ruby"
        if vendor_ruby_root.is_dir():
            for cand in [vendor_ruby_root / "current/bin/ruby"]:
                if cand.is_file() and is_intel_problem(classify_archs(inspect_macho_archs(cand))):
                    return True
            try:
                for sub in sorted(vendor_ruby_root.iterdir()):
                    cand = sub / "bin/ruby"
                    if cand.is_file() and is_intel_problem(classify_archs(inspect_macho_archs(cand))):
                        return True
            except OSError:
                pass
        # 2. Check /usr/local/bin symlinks pointing into Cellar
        usr_local_bin = Path("/usr/local/bin")
        checked = 0
        if usr_local_bin.is_dir():
            try:
                for item in usr_local_bin.iterdir():
                    if item.is_symlink():
                        try:
                            target = os.readlink(item)
                        except OSError:
                            mark_incomplete()
                            continue
                        if "Cellar/" in target:
                            a = inspect_macho_archs(item)
                            if a:
                                checked += 1
                                if is_intel_problem(classify_archs(a)):
                                    return True
                                if checked >= 15:
                                    break
            except OSError:
                mark_incomplete()
        # 3. Check Cellar keg binaries directly (catches keg-only formulae not linked in /usr/local/bin)
        if cellar_dir.is_dir():
            keg_checked = 0
            try:
                for pkg_dir in sorted(cellar_dir.iterdir()):
                    if not pkg_dir.is_dir() or pkg_dir.name.startswith("."):
                        continue
                    for ver_dir in sorted(pkg_dir.iterdir()):
                        bin_sub = ver_dir / "bin"
                        if not bin_sub.is_dir():
                            continue
                        for b in sorted(bin_sub.iterdir()):
                            if not b.is_file():
                                continue
                            a = inspect_macho_archs(b)
                            if a:
                                keg_checked += 1
                                if is_intel_problem(classify_archs(a)):
                                    return True
                                if keg_checked >= 15:
                                    return False
            except OSError:
                pass
        return False

    intel_repo = Path("/usr/local/Homebrew")
    intel_cellar = Path("/usr/local/Cellar")
    intel_caskroom = Path("/usr/local/Caskroom")

    if intel_brew.exists():
        is_intel_cellar = False
        if intel_cellar.is_dir():
            formulae = sorted(
                p.name for p in intel_cellar.iterdir()
                if p.is_dir() and not p.name.startswith(".")
            )
            result["intel_formulae"] = formulae
            result["intel_formula_count"] = len(formulae)
        is_intel_cellar = _has_intel_brew_binaries(intel_repo, intel_cellar)
        if not is_intel_cellar:
            rc, cfg, _ = run_cmd([str(intel_brew), "config"], timeout=8)
            if rc:
                mark_incomplete()
            if rc == 0:
                if "-x86_64" in cfg or "Rosetta 2: true" in cfg:
                    is_intel_cellar = True
                else:
                    # On Apple Silicon, invoking /usr/local/bin/brew config natively prints
                    # macOS: ...-arm64 and Rosetta 2: false even for an Intel /usr/local install.
                    m_ruby = re.search(r"^Homebrew Ruby:.*=>\s*(\S+)", cfg, re.MULTILINE)
                    if m_ruby and is_intel_problem(classify_archs(inspect_macho_archs(Path(m_ruby.group(1))))):
                        is_intel_cellar = True
                    elif (
                        "HOMEBREW_PREFIX: /usr/local" in cfg
                        and platform.machine() == "arm64"
                        and (intel_caskroom.is_dir() and any(
                            p.is_dir() and not p.name.startswith(".") for p in intel_caskroom.iterdir()
                        ) or result["intel_formula_count"] > 0)
                    ):
                        is_intel_cellar = True

        result["intel_brew_present"] = is_intel_cellar

        if is_intel_cellar:
            if intel_caskroom.is_dir():
                casks = sorted(
                    p.name for p in intel_caskroom.iterdir()
                    if p.is_dir() and not p.name.startswith(".")
                )
                result["intel_casks"] = casks
                result["intel_cask_count"] = len(casks)

            rc, leaves_out, _ = run_cmd([str(intel_brew), "leaves"], timeout=60)
            tap_rc, taps, _ = run_cmd([str(intel_brew), "tap"], timeout=30)
            info_rc, inventory, _ = run_cmd([str(intel_brew), "info", "--json=v2", "--installed"], timeout=90)
            if rc or tap_rc or info_rc or (not leaves_out and result["intel_formula_count"]):
                mark_incomplete()
            result["intel_taps"] = sorted(taps.splitlines())
            result["intel_leaves"] = leaves_out.splitlines()
            opt = _detect_opt_formulae_in_env_and_rc(shell_files_with_ref)
            try:
                packages = brew_packages(inventory)
                alias_map = brew_package_aliases(inventory)
                disk_formulae = set(result["intel_formulae"])
                disk_casks = set(result["intel_casks"])
                # Every package reported by Homebrew metadata should correspond to a
                # Cellar/Caskroom directory (by canonical name, oldname, or alias).
                missing_on_disk = [
                    name for name in packages["--formula"]
                    if not (alias_map["--formula"].get(name.split("/")[-1], {name.split("/")[-1]}) & disk_formulae)
                ] + [
                    name for name in packages["--cask"]
                    if not (alias_map["--cask"].get(name.split("/")[-1], {name.split("/")[-1]}) & disk_casks)
                ]
                if missing_on_disk:
                    raise ValueError(
                        f"Installed inventory disagrees with the Intel prefix (missing on disk: {', '.join(missing_on_disk[:5])})"
                    )
                claimed_formula_dirs = set().union(*alias_map["--formula"].values()) if alias_map["--formula"] else set()
                claimed_cask_dirs = set().union(*alias_map["--cask"].values()) if alias_map["--cask"] else set()
                untracked_cellar = sorted(disk_formulae - claimed_formula_dirs)
                untracked_caskroom = sorted(disk_casks - claimed_cask_dirs)
                for name in untracked_cellar:
                    scan_warning(Path("/usr/local/Cellar") / name, "Untracked or untapped Cellar directory not reported by Homebrew metadata")
                for name in untracked_caskroom:
                    scan_warning(Path("/usr/local/Caskroom") / name, "Untracked or untapped Caskroom directory not reported by Homebrew metadata")
                result["intel_untracked_cellar"] = untracked_cellar
                result["intel_untracked_caskroom"] = untracked_caskroom
                result["intel_casks"] = packages["--cask"]
                result["intel_leaves"] = qualify_leaves(result["intel_leaves"], packages)
                # Map renamed/aliased opt PATH entries (e.g. /usr/local/opt/sdl2) to canonical formula
                alias_to_canonical = {
                    alias: canonical
                    for canonical, aliases in alias_map["--formula"].items()
                    for alias in aliases
                }
                canonical_opt = [alias_to_canonical.get(f, f) for f in opt if alias_to_canonical.get(f, f) in alias_map["--formula"]]
                result["intel_path_opt_formulae"] = qualify_leaves(canonical_opt, packages)
                result["intel_installed"] = packages
            except ValueError as exc:
                mark_incomplete()
                scan_warning(intel_brew, str(exc))
            result["intel_data_dirs"] = _detect_intel_data_dirs()
    else:
        # Entry point (/usr/local/bin/brew) is missing or dangling — check whether
        # populated Intel Homebrew directories remain from an interrupted retirement.
        remnant_formulae = (
            sorted(p.name for p in intel_cellar.iterdir() if p.is_dir() and not p.name.startswith("."))
            if intel_cellar.is_dir() else []
        )
        remnant_casks = (
            sorted(p.name for p in intel_caskroom.iterdir() if p.is_dir() and not p.name.startswith("."))
            if intel_caskroom.is_dir() else []
        )
        has_repo = intel_repo.is_dir() and ((intel_repo / "bin/brew").exists() or any(intel_repo.iterdir()))
        if has_repo or remnant_formulae or remnant_casks:
            result["intel_formulae"] = remnant_formulae
            result["intel_formula_count"] = len(remnant_formulae)
            result["intel_casks"] = remnant_casks
            result["intel_cask_count"] = len(remnant_casks)
            result["intel_data_dirs"] = _detect_intel_data_dirs()
            mark_incomplete()
            scan_warning(
                intel_brew,
                "Intel Homebrew entry point is missing or dangling while Homebrew directories remain",
            )

    # Check MacPorts (/opt/local/bin/port)
    macports_tclsh = Path("/opt/local/libexec/macports/bin/tclsh8.6")
    if macports_tclsh.is_file():
        a = inspect_macho_archs(macports_tclsh)
        if is_intel_problem(classify_archs(a)):
            result["macports_intel_present"] = True

    return result


def audit_cli_and_runtimes(intel_brew_present: bool) -> Dict[str, Any]:
    """Scan CLI directories and developer runtime installs for Intel-only binaries."""
    home = Path.home()
    bin_dirs: List[Path] = []
    seen_dirs: Set[str] = set()

    candidates = [
        Path("/usr/local/bin"),
        Path("/usr/local/sbin"),
        Path("/opt/homebrew/bin"),
        Path("/opt/homebrew/sbin"),
        Path("/opt/local/bin"),
        home / ".local/bin",
        home / "bin",
        home / ".cargo/bin",
        home / "go/bin",
        Path("/usr/local/share/dotnet"),
    ]
    for p_str in os.environ.get("PATH", "").split(":"):
        if not p_str:
            continue
        p = Path(p_str).expanduser()
        if str(p).startswith(("/System/", "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/var/run/com.apple")):
            continue
        candidates.append(p)

    for d in candidates:
        if d.is_dir():
            real = str(d.resolve())
            if real not in seen_dirs:
                seen_dirs.add(real)
                bin_dirs.append(d)

    standalone_by_real: Dict[str, Tuple[bool, Dict[str, Any]]] = {}
    brew_cellar_intel_count = 0

    for d in bin_dirs:
        try:
            entries = sorted(d.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            mark_incomplete()
            continue
        for entry in entries:
            if entry.name.startswith("."):
                continue
            try:
                if not entry.is_file():
                    continue
                real = entry.resolve()
                real_str = str(real)
                if intel_brew_present and real_str.startswith("/usr/local/Cellar/"):
                    a = inspect_macho_archs(real)
                    if is_intel_problem(classify_archs(a)):
                        brew_cellar_intel_count += 1
                    continue
                is_link = entry.is_symlink()
                existing = standalone_by_real.get(real_str)
                if existing is not None:
                    # Prefer recording the real non-symlink file over an earlier symlink alias
                    # when both reside in scanned bin directories.
                    if not existing[0] or is_link:
                        continue
                a = inspect_macho_archs(real)
                status = classify_archs(a)
                if is_intel_problem(status):
                    standalone_by_real[real_str] = (
                        is_link,
                        {
                            "name": entry.name,
                            "path": str(entry),
                            "resolved": real_str if real_str != str(entry) else "",
                            "file_version": file_version(real),
                            "status": status,
                            "archs": sorted(a) if a else [],
                            "mtime_year": mtime_year(real),
                        },
                    )
            except (OSError, RuntimeError):
                scan_warning(entry, "Cannot inspect command")
                continue

    standalone_intel: List[Dict[str, Any]] = [rec for _, rec in standalone_by_real.values()]

    runtime_checks: List[Tuple[str, Path]] = [
        ("Anaconda 2 (~/anaconda2)", home / "anaconda2/bin/python"),
        ("Anaconda 3 (~/anaconda3)", home / "anaconda3/bin/python"),
        ("Anaconda 3 (/opt/anaconda3)", Path("/opt/anaconda3/bin/python")),
        ("Miniconda (~/miniconda3)", home / "miniconda3/bin/python"),
        ("Miniconda (/opt/miniconda3)", Path("/opt/miniconda3/bin/python")),
        ("Miniforge (~/miniforge3)", home / "miniforge3/bin/python"),
        ("pyenv", home / ".pyenv/versions"),
        ("nvm", home / ".nvm/versions/node"),
        ("fnm", home / ".local/share/fnm/node-versions"),
        ("rbenv", home / ".rbenv/versions"),
        ("rustup", home / ".rustup/toolchains"),
    ]
    intel_runtimes: List[Dict[str, Any]] = []
    for label, target in runtime_checks:
        if not target.exists():
            continue
        if target.is_file():
            a = inspect_macho_archs(target)
            if is_intel_problem(classify_archs(a)):
                # Capture the root environment directory for cleaner planning
                env_root = str(target.parent.parent)
                intel_runtimes.append({
                    "runtime": label,
                    "path": str(target),
                    "root_dir": env_root,
                    "mtime_year": mtime_year(target),
                })
        elif target.is_dir():
            try:
                for sub in sorted(target.iterdir()):
                    for rel in (
                        "bin/python", "bin/python3", "bin/node",
                        "installation/bin/node", "bin/ruby", "bin/rustc",
                    ):
                        cand = sub / rel
                        if cand.is_file():
                            a = inspect_macho_archs(cand)
                            if is_intel_problem(classify_archs(a)):
                                intel_runtimes.append({
                                    "runtime": f"{label} ({sub.name})",
                                    "path": str(cand),
                                    "root_dir": str(sub),
                                    "mtime_year": mtime_year(cand),
                                })
                                break
            except OSError:
                mark_incomplete()

    resolution = {}
    for tool in ("brew", "node", "python3", "git"):
        selected = shutil.which(tool)
        if selected:
            resolution[tool] = {"path": selected,
                                "status": classify_archs(inspect_macho_archs(Path(selected)))}
    return {
        "path_resolution": resolution,
        "standalone_intel_bins": standalone_intel,
        "brew_cellar_intel_bin_count": brew_cellar_intel_count,
        "intel_runtimes": intel_runtimes,
    }


# ---------------------------------------------------------------------------
# Lift Assessment Scoring
# ---------------------------------------------------------------------------

def embedded_helpers(report: dict) -> List[dict]:
    return [
        {"name": f"{app['name']} / {helper}", "path": f"{app['path']} / {helper}"}
        for app in report.get("applications", {}).get("primary_apps", [])
        for helper in app.get("embedded_intel_helpers", [])
    ]


def incomplete_scans(report: dict) -> List[str]:
    return [f"{name} ({state})" for name, state in report.get("coverage", {}).items()
            if state != "complete"]


def assess_lift(report: Dict[str, Any]) -> Dict[str, Any]:
    apps_block = report["applications"]
    primary_intel = [
        a for a in apps_block["primary_apps"]
        if is_intel_problem(a["status"]) and not a["is_game"]
    ]
    other_intel = [
        a for a in apps_block["other_intel_apps"]
        if is_intel_problem(a["status"]) and not a["is_game"]
    ]
    all_actionable_apps = primary_intel + other_intel
    current_year = datetime.date.today().year
    recent_years = {str(current_year - 1), str(current_year), str(current_year + 1)}
    active_intel_apps = [
        a for a in all_actionable_apps
        if a["last_used"] and a["last_used"][:4] in recent_years
    ]

    forced_universal = report["forced_rosetta"]["forced_universal"]
    running_intel_only = [
        p for p in report["running_rosetta"]
        if p["binary_status"] == "intel_only"
    ]
    brew = report["homebrew"]
    running_non_brew_intel = [
        p for p in running_intel_only
        if not (brew["intel_brew_present"] and p["path"].startswith("/usr/local/Cellar/"))
    ]
    launch_items = [x for x in report["launch_items"] if not x["disabled"]]

    active_plugins = [
        it
        for items in report["plugins_and_drivers"].values()
        for it in items
        if not it.get("likely_obsolete")
    ]
    obsolete_plugins = [
        it
        for items in report["plugins_and_drivers"].values()
        for it in items
        if it.get("likely_obsolete")
    ]

    cli = report["cli_and_runtimes"]
    stale_cutoff = current_year - 4
    stale_runtimes = [
        r for r in cli["intel_runtimes"]
        if r.get("mtime_year") is not None and r["mtime_year"] <= stale_cutoff
    ]

    score = 0
    reasons: List[str] = []
    cleanup_notes: List[str] = []

    if active_intel_apps:
        score += min(len(active_intel_apps) * 2, 10)
        reasons.append(
            f"{len(active_intel_apps)} recently used Intel-only app(s) need native updates, replacements, or rebuilds"
        )
    elif all_actionable_apps:
        score += 1
        reasons.append(
            f"{len(all_actionable_apps)} Intel-only app(s) found (recent use unconfirmed — check if still needed)"
        )

    helpers = len(embedded_helpers(report)) + len(apps_block.get("support_intel_apps", []))
    if helpers:
        score += min(helpers, 3)
        reasons.append(f"{helpers} Intel support or embedded helper(s) to review")
    if forced_universal:
        score += 1
        reasons.append(
            f"{len(forced_universal)} Universal app(s) forced to Rosetta (easy fix: uncheck 'Open using Rosetta')"
        )

    if brew["intel_brew_present"]:
        score += 4
        reasons.append(
            f"Intel Homebrew at /usr/local ({brew['intel_formula_count']} formulae, "
            f"{len(brew['intel_leaves'])} top-level leaves) should be migrated to /opt/homebrew"
        )

    if brew.get("macports_intel_present"):
        score += 3
        reasons.append("Intel MacPorts installation at /opt/local should be migrated to arm64")

    if active_plugins:
        score += min(len(active_plugins) * 2, 4)
        reasons.append(f"{len(active_plugins)} active Intel-only plugin(s)/driver(s)")

    if launch_items:
        score += min(len(launch_items), 3)
        reasons.append(f"{len(launch_items)} active Intel-only LaunchAgent/LaunchDaemon(s)")

    n_active_cli = len(cli["standalone_intel_bins"]) + len(cli["intel_runtimes"])
    if n_active_cli:
        score += min(n_active_cli, 2)
        reasons.append(f"{n_active_cli} standalone Intel CLI tool(s) / runtime(s) to update or remove")

    if running_non_brew_intel:
        score += 1
        reasons.append(f"{len(running_non_brew_intel)} non-Homebrew Intel-only binary type(s) running right now")
    elif running_intel_only:
        reasons.append(
            f"{len(running_intel_only)} Intel Homebrew binary type(s) actively running right now "
            f"(resolved by migrating Homebrew)"
        )

    if stale_runtimes:
        cleanup_notes.append(
            f"{len(stale_runtimes)} older (pre-{stale_cutoff + 1}) Intel language runtime(s) to review"
        )
    if obsolete_plugins:
        cleanup_notes.append(
            f"{len(obsolete_plugins)} old/inactive kext(s) or pre-2020 framework(s) (review individually)"
        )
    if apps_block["leftover_intel_apps"]:
        score += 1
        reasons.append(f"{len(apps_block['leftover_intel_apps'])} archived or runtime app(s) to review")
    intel_steam = [g for g in apps_block["steam_games"] if is_intel_problem(g["status"])]
    if intel_steam:
        cleanup_notes.append(
            f"{len(intel_steam)} Intel-only Steam game(s) (Apple plans limited Rosetta support for legacy games)"
        )

    if score == 0:
        level = "MINIMAL (review any remaining findings)"
    elif score <= 3:
        level = "LOW (Quick cleanup, < 30 min)"
    elif score <= 8:
        level = "MODERATE (1–2 hours — mostly scripted Homebrew migration & minor cleanup)"
    else:
        level = "SIGNIFICANT (Plan ahead — multiple active Intel apps & toolchains to migrate)"

    return {
        "level": level,
        "limited_coverage": bool(incomplete_scans(report) or report.get("scan_warnings")),
        "score": score,
        "reasons": reasons,
        "cleanup_notes": cleanup_notes,
    }


# ---------------------------------------------------------------------------
# Full Audit Orchestrator & Before/After Verification Diff
# ---------------------------------------------------------------------------

def run_full_audit(include_system_profiler: bool = True) -> Dict[str, Any]:
    """Run all read-only readiness checks and return the structured report dict."""
    t0 = time.monotonic()
    sys_info = get_system_info()
    coverage = {"system_profiler": "complete" if include_system_profiler else "skipped",
                "last_used": "complete"}

    warnings = []

    def scan(name, fn, fallback, *args):
        with track_scan(coverage, name, warnings):
            try:
                return fn(*args)
            except (OSError, ValueError, RuntimeError, UnicodeError, AttributeError, TypeError):
                coverage[name] = "failed"
                return fallback

    apps_report = scan("applications", audit_applications, {
        "primary_apps": [], "other_intel_apps": [], "support_intel_apps": [],
        "leftover_intel_apps": [], "steam_games": [], "counts": {},
    }, include_system_profiler)
    all_apps = (apps_report["primary_apps"] + apps_report["other_intel_apps"]
                + apps_report["support_intel_apps"])
    forced_report = scan("forced_rosetta", audit_forced_rosetta, {"forced_universal": []}, all_apps)
    running_report = scan("running_rosetta", audit_running_rosetta, [])
    launch_report = scan("launch_items", audit_launch_items, [])
    plugins_report = scan("plugins_and_drivers", audit_plugins_and_drivers, {})
    brew_report = scan("homebrew", audit_homebrew, {
        "intel_brew_present": False, "arm_brew_present": False, "intel_leaves": [],
    })
    cli_report = scan("cli_and_runtimes", audit_cli_and_runtimes, {
        "standalone_intel_bins": [], "intel_runtimes": [],
    }, brew_report["intel_brew_present"])

    report: Dict[str, Any] = {
        "coverage": coverage,
        "scan_warnings": warnings,
        "scan_seconds": round(time.monotonic() - t0, 2),
        "system": sys_info,
        "applications": apps_report,
        "forced_rosetta": forced_report,
        "running_rosetta": running_report,
        "launch_items": launch_report,
        "plugins_and_drivers": plugins_report,
        "homebrew": brew_report,
        "cli_and_runtimes": cli_report,
    }
    report["lift_assessment"] = assess_lift(report)
    return report


def _extract_blocker_sets(report: Dict[str, Any]) -> Dict[str, Set[str]]:
    """Extract normalized identifier sets per category for before/after comparison."""
    apps = report.get("applications", {})
    primary_intel = {
        a["path"] for a in apps.get("primary_apps", []) if is_intel_problem(a.get("status", ""))
    }
    other_intel = {a["path"] for a in apps.get("other_intel_apps", [])}
    forced = {x["path"] for x in report.get("forced_rosetta", {}).get("forced_universal", [])}
    running = {p["path"] for p in report.get("running_rosetta", [])}
    launch = {x["plist"] for x in report.get("launch_items", []) if not x.get("disabled")}
    plugins = {
        it["path"]
        for cat, items in report.get("plugins_and_drivers", {}).items()
        if cat != "Kernel Extensions (Legacy)"
        for it in items
    }
    cli_block = report.get("cli_and_runtimes", {})
    standalone_cli = {b["path"] for b in cli_block.get("standalone_intel_bins", [])}
    runtimes = {r["path"] for r in cli_block.get("intel_runtimes", [])}
    brew_set: Set[str] = set()
    if report.get("homebrew", {}).get("intel_brew_present"):
        brew_set.add("/usr/local (Intel Homebrew)")

    return {
        "Intel Homebrew": brew_set,
        "Intel MacPorts": {"/opt/local"} if report.get("homebrew", {}).get("macports_intel_present") else set(),
        "Embedded Intel Helpers": {h["path"] for h in embedded_helpers(report)},
        "Intel Support Helpers": {a["path"] for a in apps.get("support_intel_apps", [])},
        "Archived or Runtime Apps": {a["path"] for a in apps.get("leftover_intel_apps", [])},
        "Intel Apps (/Applications)": primary_intel,
        "Intel Apps (Outside /Applications)": other_intel,
        "Forced-Rosetta Universal Apps": forced,
        "Running Rosetta Processes": running,
        "Active LaunchAgents/Daemons": launch,
        "Active Plugins/Drivers": plugins,
        "Standalone Intel CLI Tools": standalone_cli,
        "Intel Language Runtimes": runtimes,
    }


CATEGORY_SCANS = {
    "Intel Homebrew": ("homebrew",),
    "Intel MacPorts": ("homebrew",),
    "Embedded Intel Helpers": ("applications",),
    "Intel Support Helpers": ("applications", "system_profiler"),
    "Archived or Runtime Apps": ("applications", "system_profiler"),
    "Intel Apps (/Applications)": ("applications",),
    "Intel Apps (Outside /Applications)": ("applications", "system_profiler"),
    "Forced-Rosetta Universal Apps": ("applications", "forced_rosetta"),
    "Running Rosetta Processes": ("running_rosetta",),
    "Active LaunchAgents/Daemons": ("launch_items",),
    "Active Plugins/Drivers": ("plugins_and_drivers",),
    "Standalone Intel CLI Tools": ("cli_and_runtimes", "homebrew"),
    "Intel Language Runtimes": ("cli_and_runtimes",),
}


def diff_reports(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """Compare a baseline audit report against a current audit report."""
    before = _extract_blocker_sets(baseline)
    after = _extract_blocker_sets(current)
    categories: Dict[str, Dict[str, List[str]]] = {}
    total_resolved = 0
    total_remaining = 0
    total_new = 0

    unknown = {}
    unknown_items = {}
    home = str(Path.home()) + "/"

    def normalize_path(path):
        return "~/" + path[len(home):] if path.startswith(home) else path

    def normalize(paths):
        return {normalize_path(path) for path in paths}

    def uncertain(cat, ids, scanned, reference):
        # A missing entry cannot prove that an earlier finding disappeared.
        affected = set()
        for warning in scanned.get("scan_warnings", []):
            if warning["scanner"] not in CATEGORY_SCANS[cat] or warning["scope"] == "metadata":
                continue
            if warning["scope"] == "pid":
                # No executable path was available. Never claim a missing
                # process group is resolved while an unidentifiable one ran.
                affected.update(ids)
                continue
            gap = Path(normalize_path(warning["path"]))
            for item in ids:
                candidates = {item.split(" / ", 1)[0]}
                if cat == "Active LaunchAgents/Daemons":
                    candidates.update(x["executable"] for x in reference.get("launch_items", [])
                                      if item == normalize_path(x["plist"]) and x.get("executable"))
                if cat == "Standalone Intel CLI Tools":
                    candidates.update(x["resolved"] for x in reference.get("cli_and_runtimes", {}).get(
                        "standalone_intel_bins", []) if item == normalize_path(x["path"]) and x.get("resolved"))
                if cat == "Forced-Rosetta Universal Apps" and gap.name == "com.apple.LaunchServices.plist":
                    affected.add(item)
                for candidate in normalize(candidates):
                    path = Path(candidate)
                    if gap == path or gap in path.parents or path in gap.parents:
                        affected.add(item)
        return affected

    def _app_fs_ids(report: Dict[str, Any]) -> Dict[str, Tuple[int, int]]:
        mapping: Dict[str, Tuple[int, int]] = {}
        apps_b = report.get("applications", {})
        for group_key in ("primary_apps", "other_intel_apps", "support_intel_apps", "leftover_intel_apps"):
            for app in apps_b.get(group_key, []):
                fid = app.get("fs_id")
                if isinstance(fid, list) and len(fid) == 2:
                    mapping[normalize_path(app["path"])] = (int(fid[0]), int(fid[1]))
        return mapping

    before_fs_ids = _app_fs_ids(baseline)
    after_fs_ids = _app_fs_ids(current)

    for cat in before:
        # Legacy snapshots did not record coverage. Never infer full coverage
        # when comparing one to a new scan.
        gaps = []
        for label, report in (("baseline", baseline), ("current", current)):
            if "coverage" in baseline or "coverage" in current:
                for scanner in CATEGORY_SCANS[cat]:
                    state = report.get("coverage", {}).get(scanner, "unknown")
                    if state != "complete":
                        gaps.append(f"{label} {scanner} {state}")
        if gaps:
            unknown[cat] = gaps
            continue
        b_set = normalize(before[cat])
        a_set = normalize(after[cat])
        # Reconcile case-only renames on case-insensitive volumes via fs_id (same device & inode).
        case_alias_matched_b: Set[str] = set()
        case_alias_matched_a: Set[str] = set()
        if cat in ("Intel Apps (/Applications)", "Intel Apps (Outside /Applications)",
                   "Intel Support Helpers", "Archived or Runtime Apps"):
            after_by_fid: Dict[Tuple[int, int], List[str]] = defaultdict(list)
            for ap in a_set - b_set:
                fid = after_fs_ids.get(ap)
                if fid is not None:
                    after_by_fid[fid].append(ap)
            for bp in b_set - a_set:
                fid = before_fs_ids.get(bp)
                if fid is None or fid not in after_by_fid:
                    continue
                bp_path = Path(bp)
                for ap in after_by_fid[fid]:
                    ap_path = Path(ap)
                    if ap_path.parent == bp_path.parent and ap_path.name.casefold() == bp_path.name.casefold():
                        case_alias_matched_b.add(bp)
                        case_alias_matched_a.add(ap)
                        break
        missed = (uncertain(cat, b_set - a_set - case_alias_matched_b, current, baseline)
                  | uncertain(cat, a_set - b_set - case_alias_matched_a, baseline, current))
        if missed:
            unknown_items[cat] = sorted(missed)
        resolved = sorted(b_set - a_set - case_alias_matched_b - missed)
        remaining = sorted((b_set & a_set) | case_alias_matched_a)
        added = sorted(a_set - b_set - case_alias_matched_a - missed)
        total_resolved += len(resolved)
        total_remaining += len(remaining)
        total_new += len(added)
        if resolved or remaining or added:
            categories[cat] = {
                "resolved": resolved,
                "remaining": remaining,
                "new": added,
            }

    baseline_brew = baseline.get("homebrew", {})
    brew_resolved = None
    if categories.get("Intel Homebrew", {}).get("resolved"):
        brew_resolved = {
            "formulae": baseline_brew.get("intel_formula_count", 0),
            "casks": baseline_brew.get("intel_cask_count", 0),
        }

    return {
        "baseline_score": baseline.get("lift_assessment", {}).get("score", 0),
        "baseline_level": baseline.get("lift_assessment", {}).get("level", ""),
        "current_score": current.get("lift_assessment", {}).get("score", 0),
        "current_level": current.get("lift_assessment", {}).get("level", ""),
        "total_resolved": total_resolved,
        "total_remaining": total_remaining,
        "total_new": total_new,
        "homebrew_resolved_counts": brew_resolved,
        "categories": categories,
        "unknown_categories": unknown,
        "unknown_items": unknown_items,
        "scan_warnings": [dict(w, report=label) for label, data in
                          (("baseline", baseline), ("current", current))
                          for w in data.get("scan_warnings", [])],
        "path_resolution": current.get("cli_and_runtimes", {}).get("path_resolution", {}),
    }
