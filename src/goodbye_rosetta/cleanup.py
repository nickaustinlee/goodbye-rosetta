"""Guided, zero-sudo cleanup for remaining manual Intel leftovers using v2 rollback quarantine."""

from __future__ import annotations

import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .macho import classify_archs, inspect_macho_archs, is_intel_problem
from .planner import VENDOR_UPDATER_HINTS, _is_vagrant_binary
from .quarantine import (
    DEFAULT_QUARANTINE_ROOT,
    QuarantineSession,
    _canonical,
    fingerprint,
    format_bytes,
)
from .report import Colors
from .utils import dirent_key, file_version

FORBIDDEN_PATHS = {
    "/", "/Applications", "/Library", "/System", "/Users", "/Users/Shared",
    "/opt", "/usr", "/usr/local", "/var", "/private", "/tmp",
}
LARGE_HASH_NOTICE_BYTES = 256 * 1024 * 1024  # Show stderr progress before hashing trees >= 256 MiB


def _is_confirmed_conda_archive(path: Path) -> bool:
    """Confirm a candidate archived Conda directory has real, non-native Conda layout markers."""
    try:
        if not path.is_dir() or path.is_symlink():
            return False
        if not (path / "conda-meta").is_dir():
            return False
        has_runtime_bin = (
            (path / "bin" / "python").exists()
            or (path / "bin" / "conda").exists()
            or (path / "condabin" / "conda").exists()
        )
        if not has_runtime_bin:
            return False
        py = path / "bin" / "python"
        if py.is_file():
            archs = inspect_macho_archs(py)
            if archs and not is_intel_problem(classify_archs(archs)):
                return False
        return True
    except OSError:
        return False


def _relocated_archive_root(path: Path) -> Optional[Path]:
    """Return an enclosing Apple Previously Relocated Items Conda root only when confirmed.

    Requires exact `/Users/Shared/Previously Relocated Items` ancestry and an independently
    confirmed Conda layout (`conda-meta` + python/conda binary, non-native). Never expands
    arbitrary user folders (e.g. `Previously Relocated Items - Notes/miniconda-project`) or
    live Conda installations.
    """
    parents = list(path.parents)
    for idx, parent in enumerate(parents):
        if parent == Path("/Users/Shared/Previously Relocated Items"):
            for child in reversed(parents[:idx]):
                if (
                    (child.name in ("anaconda2", "anaconda3")
                     or child.name.startswith(("miniconda", "miniforge", "mambaforge")))
                    and _is_confirmed_conda_archive(child)
                ):
                    return child
            return None
    return None


def _inspect_tree_for_user_quarantine(path: Path) -> Tuple[int, bool, str]:
    """Return (total_bytes, safe_for_zero_sudo_quarantine_and_purge, reason_if_not)."""
    uid = os.getuid()
    try:
        info = path.lstat()
    except OSError as exc:
        return 0, False, f"Cannot inspect ({type(exc).__name__})"
    if stat.S_ISLNK(info.st_mode):
        return 0, False, "Symlink (skipped for safety)"
    if info.st_uid != uid:
        return _safe_size(path), False, "Owned by another user (admin/shared)"
    if not os.access(path.parent, os.W_OK | os.X_OK):
        return _safe_size(path), False, f"Parent directory not writable ({path.parent})"
    if stat.S_ISREG(info.st_mode):
        if not os.access(path, os.R_OK):
            return info.st_size, False, "File is not readable"
        return info.st_size, True, ""
    if not stat.S_ISDIR(info.st_mode):
        return 0, False, "Unsupported special file"

    total = 0
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        return 0, False, "Directory not readable/writable by current user"

    blocked_reason = ""
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            blocked_reason = blocked_reason or f"Contains unreadable directory ({current})"
            continue
        for child in entries:
            try:
                st = child.lstat()
            except OSError:
                blocked_reason = blocked_reason or f"Contains inaccessible entry ({child})"
                continue
            flags = getattr(st, "st_flags", 0)
            if flags & (stat.UF_IMMUTABLE | stat.SF_IMMUTABLE | stat.UF_APPEND | stat.SF_APPEND):
                blocked_reason = blocked_reason or f"Contains protected/immutable item ({child})"
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode):
                if st.st_uid != uid or not os.access(child, os.R_OK | os.W_OK | os.X_OK):
                    blocked_reason = blocked_reason or f"Contains admin/unwritable folder ({child})"
                stack.append(child)
            elif stat.S_ISREG(st.st_mode):
                total += st.st_size
                if not os.access(child, os.R_OK):
                    blocked_reason = blocked_reason or f"Contains unreadable file ({child})"
            elif not (stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode)):
                blocked_reason = blocked_reason or f"Contains unsupported file type ({child})"

    return total, (not blocked_reason), blocked_reason


def _safe_size(path: Path) -> int:
    try:
        info = path.lstat()
    except OSError:
        return 0
    if not stat.S_ISDIR(info.st_mode):
        return info.st_size if stat.S_ISREG(info.st_mode) else 0
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                st = (Path(root) / name).lstat()
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
            except OSError:
                continue
    return total


def _is_forbidden_target(path: Path, qroot: Path) -> bool:
    home = Path.home().resolve()
    forbidden = set(FORBIDDEN_PATHS) | {
        str(home),
        str(home / "Library"),
        str(home / "Library/Application Support"),
        str(home / "Library/Frameworks"),
        str(home / "Applications"),
        str(home / "Desktop"),
        str(home / "Documents"),
        str(home / "Downloads"),
    }
    p_str = str(path)
    if p_str in forbidden or p_str.startswith("/System/"):
        return True
    if path == qroot or path in qroot.parents or qroot in path.parents:
        return True
    return False


def _same_volume(path: Path, qroot: Path) -> bool:
    anchor = qroot
    while not anchor.exists() and anchor.parent != anchor:
        anchor = anchor.parent
    try:
        return path.lstat().st_dev == anchor.stat().st_dev
    except OSError:
        return False


def build_cleanup_plan(
    report: Dict[str, Any],
    quarantine_root: Path = DEFAULT_QUARANTINE_ROOT,
) -> Dict[str, Any]:
    """Classify remaining Intel leftovers into zero-sudo quarantine, Finder reveal, or protected."""
    qroot = _canonical(quarantine_root.expanduser().absolute())
    quarantinable: List[Dict[str, Any]] = []
    finder_reveal: List[Dict[str, Any]] = []
    protected: List[Dict[str, Any]] = []
    covered_roots: List[Path] = []
    seen: Set[str] = set()
    seen_dirents: Set[Tuple[int, int, int, int, str]] = set()
    seen_dir_ids: Set[Tuple[int, int]] = set()

    def _already_covered(path: Path) -> bool:
        return any(root == path or root in path.parents for root in covered_roots)

    def _add_candidate(
        raw_path: str,
        *,
        category: str,
        name: str,
        reason: str,
        warning: str = "",
        mtime_year: Optional[int] = None,
        last_used: str = "",
    ) -> None:
        if not raw_path:
            return
        path = Path(raw_path).absolute()
        if not os.path.lexists(path):
            return
        try:
            canon = _canonical(path)
        except (OSError, RuntimeError):
            canon = None
        # Resolving the parent first would silently offer the real destination.
        if canon != path:
            protected.append({
                "category": category, "name": name, "path": str(path),
                "reason": "Path has a symlinked or unresolved ancestor.",
            })
            return
        key = str(canon)
        dkey = dirent_key(canon)
        try:
            st = canon.lstat()
        except OSError:
            return
        dir_id = (st.st_dev, st.st_ino) if stat.S_ISDIR(st.st_mode) else None
        if (
            key in seen
            or (dkey is not None and dkey in seen_dirents)
            or (dir_id is not None and dir_id in seen_dir_ids)
            or _already_covered(canon)
        ):
            return
        seen.add(key)
        if dkey is not None:
            seen_dirents.add(dkey)
        if dir_id is not None:
            seen_dir_ids.add(dir_id)

        if _is_forbidden_target(canon, qroot):
            protected.append({
                "category": category, "name": name, "path": key,
                "reason": "Protected system/user root directory — never removed automatically.",
            })
            return

        size_bytes, can_quarantine, why_not = _inspect_tree_for_user_quarantine(canon)
        if can_quarantine and not _same_volume(canon, qroot):
            can_quarantine, why_not = False, "On a different volume than quarantine directory"

        ver = sha256 = None
        if can_quarantine:
            try:
                if size_bytes >= LARGE_HASH_NOTICE_BYTES:
                    print(
                        f"  Hashing {canon} ({format_bytes(size_bytes)}) for verification...",
                        file=sys.stderr,
                        flush=True,
                    )
                ver = file_version(canon)
                sha256 = fingerprint(canon)
            except (OSError, ValueError, RuntimeError) as exc:
                can_quarantine, why_not = False, f"Cannot verify contents ({exc})"

        entry = {
            "category": category,
            "name": name,
            "path": key,
            "size_bytes": size_bytes,
            "size_human": format_bytes(size_bytes),
            "mtime_year": mtime_year,
            "last_used": last_used,
            "reason": reason,
            "warning": warning,
            "file_version": ver,
            "sha256": sha256,
        }
        if can_quarantine:
            quarantinable.append(entry)
            covered_roots.append(canon)
        else:
            entry["why_manual"] = why_not
            finder_reveal.append(entry)
            covered_roots.append(canon)

    apps_block = report.get("applications", {})
    cli_block = report.get("cli_and_runtimes", {})

    # 1. Intel language runtimes (checked first so nested runtime .app stubs deduplicate cleanly)
    for rt in cli_block.get("intel_runtimes", []):
        root_dir = rt.get("root_dir") or ""
        if not root_dir:
            continue
        _add_candidate(
            root_dir,
            category="Intel Language Runtime",
            name=rt["runtime"],
            reason=f"Intel interpreter ({rt['path']}), modified {rt.get('mtime_year') or 'unknown'}.",
            warning="Entire runtime/environment folder — confirm no active projects depend on it before quarantining.",
            mtime_year=rt.get("mtime_year"),
        )

    # 2. Archived or runtime app folders.
    #    - Bundles inside a confirmed Intel runtime (step 1) are already covered and deduplicated.
    #    - Only expand to an enclosing folder under Previously Relocated Items; never expand
    #      into a live (possibly native arm64) Conda installation or arbitrary parent directory.
    relocated_groups: Dict[Path, List[dict]] = {}
    standalone_leftovers: List[dict] = []
    for app in apps_block.get("leftover_intel_apps", []):
        app_path = Path(app["path"])
        relocated = _relocated_archive_root(app_path)
        if relocated is not None:
            relocated_groups.setdefault(relocated, []).append(app)
        else:
            standalone_leftovers.append(app)
    for root, items in sorted(relocated_groups.items()):
        years = [a.get("mtime_year") for a in items if a.get("mtime_year")]
        _add_candidate(
            str(root),
            category="Archived / Legacy Runtime Folder",
            name=f"{root.name} ({len(items)} Intel bundles)",
            reason=f"Contains {len(items)} Intel-only app bundle(s) inside an archive or legacy runtime.",
            warning="Archive folder — review contents before removing.",
            mtime_year=max(years) if years else None,
        )
    for app in standalone_leftovers:
        _add_candidate(
            app["path"],
            category="Archived / Runtime Intel App",
            name=app.get("name") or Path(app["path"]).stem,
            reason="Intel-only app bundle inside a runtime or archive (only this bundle is offered).",
            mtime_year=app.get("mtime_year"),
            last_used=app.get("last_used", ""),
        )

    # 3. Intel-only desktop apps (/Applications, ~/Applications, and outside /Applications)
    for app in apps_block.get("primary_apps", []) + apps_block.get("other_intel_apps", []):
        if not is_intel_problem(app.get("status", "")) or app.get("is_game"):
            continue
        p = app["path"]
        is_dev = "/dist/" in p or "/build/" in p
        warn = (
            "Developer build (/dist/ or /build/) — rebuild natively with Apple Silicon toolchains instead of losing your only build."
            if is_dev
            else ""
        )
        _add_candidate(
            p,
            category="Intel-Only App",
            name=app["name"],
            reason="Intel-only .app bundle (will stop opening in macOS 28).",
            warning=warn,
            mtime_year=app.get("mtime_year"),
            last_used=app.get("last_used", ""),
        )

    # 4. Intel support helpers (explicitly protect Adobe/Microsoft vendor helpers)
    vendor_seen: Dict[str, List[str]] = {}
    for app in apps_block.get("support_intel_apps", []):
        p = app["path"]
        matched_vendor = next((pref for pref in VENDOR_UPDATER_HINTS if p.startswith(pref)), None)
        if matched_vendor:
            vendor_seen.setdefault(matched_vendor, []).append(app["name"])
            continue
        _add_candidate(
            p,
            category="Intel Support Helper",
            name=app["name"],
            reason="Intel-only support helper app.",
            mtime_year=app.get("mtime_year"),
            last_used=app.get("last_used", ""),
        )
    for pref, names in sorted(vendor_seen.items()):
        protected.append({
            "category": "Vendor-Managed Support Helpers",
            "name": f"{Path(pref.rstrip('/')).name} ({len(names)} helper apps)",
            "path": pref.rstrip("/"),
            "reason": VENDOR_UPDATER_HINTS[pref] + " — do not delete manually.",
        })

    # 5. Intel plugins, frameworks, drivers (protect legacy kexts)
    for cat, entries in sorted(report.get("plugins_and_drivers", {}).items()):
        for it in entries:
            if cat == "Kernel Extensions (Legacy)":
                protected.append({
                    "category": cat, "name": it["name"], "path": it["path"],
                    "reason": "Inactive legacy kext in /Library/Extensions — safe to leave untouched.",
                })
                continue
            _add_candidate(
                it["path"],
                category=cat,
                name=it["name"],
                reason=f"Intel-only {cat.lower()} bundle.",
                mtime_year=it.get("mtime_year"),
            )

    # 6. Standalone Intel CLI tools (skip Vagrant handled by apply; protect parent-.app managed helpers)
    for b in cli_block.get("standalone_intel_bins", []):
        if _is_vagrant_binary(b):
            continue
        resolved = b.get("resolved", "")
        if ".app/Contents/" in resolved:
            protected.append({
                "category": "App-Managed CLI Helper",
                "name": b["name"],
                "path": f"{b['path']} -> {resolved}",
                "reason": "Managed by its parent .app bundle — keep that app updated instead of deleting manually.",
            })
            continue
        _add_candidate(
            b["path"],
            category="Standalone Intel CLI Binary",
            name=b["name"],
            reason="Intel-only CLI binary outside Homebrew.",
            mtime_year=b.get("mtime_year"),
        )

    # 7. Steam games (protected by Apple legacy game exception)
    for g in apps_block.get("steam_games", []):
        if is_intel_problem(g.get("status", "")):
            protected.append({
                "category": "Steam Game (Legacy Exception)",
                "name": g["name"],
                "path": g["path"],
                "reason": "Covered by Apple's legacy-game Rosetta exception — safe to keep.",
            })

    total_quarantinable_bytes = sum(i["size_bytes"] for i in quarantinable)
    return {
        "quarantine_root": str(qroot),
        "quarantinable": quarantinable,
        "quarantinable_bytes": total_quarantinable_bytes,
        "quarantinable_human": format_bytes(total_quarantinable_bytes),
        "finder_reveal": finder_reveal,
        "protected": protected,
    }


def render_cleanup_plan(plan: Dict[str, Any], use_color: bool = True) -> str:
    """Render a transparent overview of what `goodbye-rosetta cleanup` will and will not touch."""
    c = Colors(use_color)
    q_items = plan["quarantinable"]
    f_items = plan["finder_reveal"]
    p_items = plan["protected"]
    lines = [
        f"{c.BOLD}Goodbye Rosetta — Guided Leftover Cleanup{c.RESET}",
        f"  {c.DIM}Zero-sudo mode: user-owned items you approve are moved atomically to rollback quarantine.{c.RESET}",
        f"  {c.DIM}Shared/admin items are never deleted with sudo (Finder reveal only). Vendor-managed helpers are skipped.{c.RESET}",
        "",
    ]

    lines.append(
        f"{c.BOLD}{c.CYAN}=== 1. User-Owned Leftovers Eligible for Rollback Quarantine ({len(q_items)} item(s), {plan['quarantinable_human']}) ==={c.RESET}"
    )
    if not q_items:
        lines.append(f"  {c.GREEN}None found!{c.RESET}")
    else:
        for idx, it in enumerate(q_items, 1):
            meta = [it["size_human"]]
            if it.get("last_used"):
                meta.append(f"last used: {it['last_used']}")
            elif it.get("mtime_year"):
                meta.append(f"modified: {it['mtime_year']}")
            lines.append(f"  {idx}. [{it['category']}] {c.BOLD}{it['name']}{c.RESET} ({', '.join(meta)})")
            lines.append(f"     Path : {it['path']}")
            lines.append(f"     Why  : {it['reason']}")
            if it.get("warning"):
                lines.append(f"     {c.YELLOW}Note : {it['warning']}{c.RESET}")
    lines.append("")

    if f_items:
        lines.append(
            f"{c.BOLD}{c.YELLOW}=== 2. Shared / Admin-Owned Leftovers — Finder Reveal Only ({len(f_items)} item(s)) ==={c.RESET}"
        )
        lines.append(f"  {c.DIM}Not removed by CLI (no sudo escalation). Can open in Finder so you can drag to Trash safely:{c.RESET}")
        for idx, it in enumerate(f_items, 1):
            meta = [it["size_human"]]
            if it.get("mtime_year"):
                meta.append(f"modified: {it['mtime_year']}")
            lines.append(f"  {idx}. [{it['category']}] {c.BOLD}{it['name']}{c.RESET} ({', '.join(meta)})")
            lines.append(f"     Path   : {it['path']}")
            lines.append(f"     Manual : {it['why_manual']}")
        lines.append("")

    if p_items:
        lines.append(
            f"{c.BOLD}{c.DIM}=== 3. Protected / Vendor-Managed — Skipped ({len(p_items)} item(s)) ==={c.RESET}"
        )
        for it in p_items:
            lines.append(f"  • [{it['category']}] {it['name']} — {it['reason']}")
        lines.append("")

    return "\n".join(lines)


class CleanupExecutor:
    def __init__(
        self,
        dry_run: bool = False,
        quarantine_root: Path = DEFAULT_QUARANTINE_ROOT,
        use_color: bool = True,
    ) -> None:
        self.dry_run = dry_run
        self.quarantine_root = _canonical(quarantine_root.expanduser().absolute())
        self.quarantine: Optional[QuarantineSession] = None
        self.c = Colors(use_color)

    def _confirm(self, prompt: str) -> bool:
        if self.dry_run:
            print(f"  {self.c.CYAN}i{self.c.RESET}  [DRY RUN] Would ask: {prompt}")
            return True
        try:
            reply = input(f"\n{self.c.BOLD}{prompt} [y/N]: {self.c.RESET}").strip().lower()
        except EOFError:
            return False
        return reply in ("y", "yes")

    def execute(self, plan: Dict[str, Any]) -> int:
        q_items = plan["quarantinable"]
        f_items = plan["finder_reveal"]
        if not q_items and not f_items:
            print(f"  {self.c.GREEN}✓{self.c.RESET}  No cleanup candidates found.")
            return 0
        if self.dry_run:
            print(f"  {self.c.YELLOW}!{self.c.RESET}  DRY RUN. No files will be moved and Finder will not be opened.")

        selected: List[Dict[str, Any]] = []
        if q_items:
            print(f"\n--- Selecting user-owned items for rollback quarantine (default: No) ---")
            for it in q_items:
                meta = it["size_human"]
                if it.get("mtime_year"):
                    meta += f", modified {it['mtime_year']}"
                print(f"\n  [{it['category']}] {it['name']} ({meta})")
                print(f"  Path: {it['path']}")
                if it.get("warning"):
                    print(f"  {self.c.YELLOW}!{self.c.RESET}  {it['warning']}")
                if self._confirm(f"Select {it['path']} for rollback quarantine?"):
                    selected.append(it)

        quarantined = 0
        failed = False
        if selected:
            total_size = format_bytes(sum(i["size_bytes"] for i in selected))
            print(f"\n--- Confirm rollback quarantine ({len(selected)} item(s), {total_size}) ---")
            for it in selected:
                print(f"  • {it['path']} ({it['size_human']})")
            if self.dry_run:
                print(f"  {self.c.DIM}[DRY RUN] Would quarantine {len(selected)} item(s) into {self.quarantine_root} (zero sudo).{self.c.RESET}")
            elif self._confirm(f"Move these {len(selected)} item(s) into rollback quarantine at {self.quarantine_root}?"):
                session = QuarantineSession(root=self.quarantine_root, dry_run=False)
                self.quarantine = session
                try:
                    reviewed = {}
                    for it in selected:
                        path = Path(it["path"])
                        if (path.is_symlink() or path.resolve() != path
                                or path.lstat().st_uid != os.getuid()
                                or not os.access(path.parent, os.W_OK | os.X_OK)
                                or _is_forbidden_target(path, self.quarantine_root)):
                            raise ValueError(f"Refusing unsafe cleanup target: {path}")
                        if it.get("file_version") != file_version(path) or not it.get("sha256"):
                            raise RuntimeError(f"Target changed since inspection: {path}")
                        reviewed[path] = it["sha256"]
                    print(f"  {self.c.CYAN}i{self.c.RESET}  Checking {len(reviewed)} item(s) before quarantine...")
                    session.quarantine_reviewed(reviewed)
                    quarantined = len(reviewed)
                except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as exc:
                    print(f"  {self.c.RED}x{self.c.RESET}  Cleanup failed: {exc}", file=sys.stderr)
                    failed = True
                else:
                    if quarantined:
                        print(f"  {self.c.GREEN}✓{self.c.RESET}  Quarantined and verified {quarantined} item(s).")
                        print(
                            f"  {self.c.CYAN}i{self.c.RESET}  Undo anytime: goodbye-rosetta rollback --dry-run "
                            f"--quarantine-dir {shlex.quote(str(session.root))} --session {session.session_id}"
                        )
                        print(
                            f"  {self.c.CYAN}i{self.c.RESET}  Delete forever once satisfied: goodbye-rosetta rollback delete "
                            f"--quarantine-dir {shlex.quote(str(session.root))} --session {session.session_id}"
                        )
            else:
                print(f"  {self.c.CYAN}i{self.c.RESET}  Skipped quarantine — no files moved.")
        elif q_items and not self.dry_run:
            print(f"\n  {self.c.CYAN}i{self.c.RESET}  No user-owned items selected for quarantine.")

        revealed = 0
        if f_items and not failed:
            print(f"\n--- Shared / admin-owned items (Finder reveal only — no sudo deletion) ---")
            for it in f_items:
                print(f"\n  [{it['category']}] {it['name']} ({it['size_human']})")
                print(f"  Path: {it['path']}  ({it['why_manual']})")
                if self.dry_run:
                    print(f"  {self.c.DIM}[DRY RUN] Would offer: open -R {shlex.quote(it['path'])}{self.c.RESET}")
                elif self._confirm(f"Reveal {it['path']} in Finder so you can inspect / drag to Trash?"):
                    try:
                        result = subprocess.run(["/usr/bin/open", "-R", it["path"]], check=False)
                    except OSError as exc:
                        error = str(exc)
                    else:
                        if result.returncode == 0:
                            revealed += 1
                            continue
                        error = f"open exited with status {result.returncode}"
                    print(f"  Could not reveal {it['path']} in Finder: {error}", file=sys.stderr)
                    failed = True

        if self.dry_run:
            print(f"\n  {self.c.CYAN}i{self.c.RESET}  Preview only. Run without --dry-run to interactively clean up selected items.")
        elif failed:
            print(f"\n  Cleanup incomplete ({quarantined} verified in quarantine, {revealed} revealed in Finder).")
        elif quarantined or revealed:
            print(f"\n  {self.c.GREEN}✓{self.c.RESET}  Cleanup complete ({quarantined} quarantined, {revealed} revealed in Finder).")
        return 1 if failed else 0
