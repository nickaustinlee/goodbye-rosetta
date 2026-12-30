"""Durable, same-volume quarantine and conflict-aware recovery."""

from __future__ import annotations

import datetime
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .utils import dirent_key

DEFAULT_QUARANTINE_ROOT = Path.home() / ".goodbye-rosetta/quarantine"
FORMAT = "goodbye-rosetta"
ACCEPTED_FORMATS = (FORMAT, "mac-migration-buddy")
FINGERPRINT_VERSION = 2  # v1: data fork + perms + links; v2: adds macOS ..namedfork/rsrc
PURGE_FORMAT_VERSION = 2  # v1: stat tuple; v2: adds regular-file digests & symlink target
INTEL_BREW_DIRS = (
    "/usr/local/Homebrew", "/usr/local/Cellar", "/usr/local/Caskroom",
    "/usr/local/var/homebrew",
)
INTEL_BREW_SYMLINK_PARENTS = (
    "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/local/libexec",
    "/usr/local/include", "/usr/local/share", "/usr/local/etc",
    "/usr/local/Frameworks", "/usr/local/opt",
)
VAGRANT_PATHS = ("/opt/vagrant", "/usr/local/bin/vagrant")
SHELL_NAMES = (".zprofile", ".zshrc", ".bash_profile", ".zshenv", ".bashrc")


def new_session_id() -> str:
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f-") + uuid.uuid4().hex[:10]


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _present(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def _identity(path: Path) -> List[int]:
    info = path.lstat()
    return [info.st_dev, info.st_ino]


def _canonical(path: Path) -> Path:
    # Keep the final component intact, including a dangling symlink.
    return path.parent.resolve() / path.name


def _directory(path: Path, private: bool = True) -> None:
    info = path.lstat()
    _check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
           and not info.st_mode & (0o077 if private else 0o022),
           f"Unsafe directory ownership, type or permissions: {path}")


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path: Path, data: bytes, metadata: Optional[Path] = None) -> None:
    """Commit bytes by rename. Caller resolves any intentional shell symlink first."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            if metadata:
                shutil.copystat(metadata, temp)
            os.fsync(stream.fileno())
            os.replace(temp, path)
            _sync_dir(path.parent)
        finally:
            temp.unlink(missing_ok=True)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rsrc_digest(item: Path) -> str:
    """Hash a macOS resource fork (..namedfork/rsrc) when present and non-empty."""
    if sys.platform != "darwin":
        return ""
    rsrc_path = os.path.join(str(item), "..namedfork", "rsrc")
    try:
        st = os.lstat(rsrc_path)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EOPNOTSUPP, errno.EINVAL, errno.ENAMETOOLONG):
            return ""
        raise
    if st.st_size <= 0:
        return ""
    h = hashlib.sha256()
    fd = os.open(rsrc_path, os.O_RDONLY)
    try:
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest()


def _has_resource_fork(path: Path) -> bool:
    """Return True if path (or any regular file inside it, without following links) has a non-empty rsrc fork."""
    if sys.platform != "darwin":
        return False
    try:
        info = path.lstat()
    except OSError:
        return False
    if stat.S_ISREG(info.st_mode):
        return bool(_rsrc_digest(path))
    if stat.S_ISDIR(info.st_mode):
        stack = [path]
        while stack:
            cur = stack.pop()
            try:
                children = list(cur.iterdir())
            except OSError:
                continue
            for child in children:
                try:
                    st = child.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                if stat.S_ISREG(st.st_mode):
                    if _rsrc_digest(child):
                        return True
                elif stat.S_ISDIR(st.st_mode):
                    stack.append(child)
    return False


def fingerprint(path: Path, *, include_rsrc: bool = True) -> str:
    """Hash content and basic permissions, including empty directories, link text, and resource forks.

    Frame names and values unambiguously. Never traverse symlinks or read devices.
    Set `include_rsrc=False` ONLY when verifying pre-v2 legacy manifests that never hashed rsrc forks.
    """
    result = hashlib.sha256()

    def visit(item: Path) -> None:
        info = item.lstat()
        mode = info.st_mode
        result.update(f"{mode}:{info.st_uid}:{info.st_gid};".encode())
        if stat.S_ISLNK(mode):
            result.update(os.fsencode(os.readlink(item)) + b"\0")
        elif stat.S_ISDIR(mode):
            for child in sorted(item.iterdir()):
                result.update(os.fsencode(child.name) + b"\0")
                visit(child)
            result.update(b"\0")
        elif stat.S_ISREG(mode):
            content = hashlib.sha256()
            with item.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    content.update(block)
            result.update(content.digest())
            if include_rsrc:
                rsrc_hex = _rsrc_digest(item)
                if rsrc_hex:
                    result.update(b"rsrc:" + rsrc_hex.encode() + b"\0")
        elif stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
            # Never connect to a socket or open a pipe. Track its identity only.
            result.update(f"special:{info.st_dev}:{info.st_ino};".encode())
        else:
            raise ValueError(f"Unsupported file type: {item}")
        after = item.lstat()
        _check((info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) ==
               (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
               f"Changed during verification: {item}")

    visit(path)
    return result.hexdigest()


def _snapshot_source(src: Path) -> dict:
    return {"identity": _identity(src), "parent": _identity(src.parent), "sha256": fingerprint(src)}


def _verify_move(
    move: dict,
    *,
    restored: bool,
    full: bool = True,
    allow_replacement: bool = False,
    fingerprint_version: int = FINGERPRINT_VERSION,
) -> None:
    src, dest = Path(move["original_path"]), Path(move["quarantine_path"])
    if restored:
        src, dest = dest, src
    if not _present(src):
        absent = True
    elif not restored and allow_replacement:
        # A user-installed native replacement at original_path is valid for
        # verification/purge as long as it is a distinct inode from the quarantined copy.
        absent = _identity(src) != move["identity"]
    elif not restored and str(src) in VAGRANT_PATHS and move.get("replacement"):
        absent = _identity(src) == move["replacement"]
    else:
        absent = False
    include_rsrc = fingerprint_version >= FINGERPRINT_VERSION
    _check(absent and _present(dest) and _identity(dest) == move["identity"]
           and (not full or fingerprint(dest, include_rsrc=include_rsrc) == move["sha256"]),
           f"Could not verify move to {dest}")


def ensure_sudo(interactive_runner=None) -> int:
    """Return 0 if sudo already works without prompting, otherwise run `sudo -v`."""
    probe = subprocess.run(
        ["/usr/bin/sudo", "-n", "/usr/bin/true"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if probe.returncode == 0:
        return 0
    if interactive_runner is not None:
        return interactive_runner(["/usr/bin/sudo", "-v"])
    return subprocess.run(["/usr/bin/sudo", "-v"], check=False).returncode


def _allowed_sudo_paths(kind: str) -> Tuple[str, ...]:
    if kind == "quarantined_path":
        return VAGRANT_PATHS
    if kind == "intel_homebrew_quarantined":
        return INTEL_BREW_DIRS
    return ()


def shell_destination(path: Path) -> Path:
    if path.is_symlink():
        path = path.resolve(strict=True)
    path = _canonical(path)
    if _present(path):
        info = path.lstat()
        if info.st_uid != os.getuid():
            raise ValueError(
                f"Cannot safely replace shell file: {path} "
                f"(owned by uid {info.st_uid}, expected {os.getuid()}; "
                f"fix ownership with: sudo chown \"$USER\" {path})"
            )
        _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
               f"Cannot safely replace shell file: {path}")
    return path


@contextmanager
def _locked(session_dir: Path, *, private: bool = True):
    _directory(session_dir, private=private)
    fd = os.open(session_dir, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _checksum(manifest: dict) -> str:
    fields = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return digest(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode())


def _save(session_dir: Path, manifest: dict) -> None:
    manifest["manifest_sha256"] = _checksum(manifest)
    atomic_write(session_dir / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())


def _move(source: Path, dest: Path, sudo: bool) -> None:
    # Never fall back to copy-and-delete. A rename is also our per-item commit
    # record: the same inode must be at exactly one end after an interruption.
    _check(not _present(dest), f"Destination occupied: {dest}")
    _check(source.lstat().st_dev == dest.parent.stat().st_dev,
           "Quarantine must be on the same volume as the original")
    try:
        if sys.platform == "darwin":
            # Darwin renamex_np(..., RENAME_EXCL) also rejects a destination
            # created between the check above and the actual rename.
            rename = ctypes.CDLL(None, use_errno=True).renamex_np
            rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
            rename.restype = ctypes.c_int
            if rename(os.fsencode(source), os.fsencode(dest), 0x00000004):
                code = ctypes.get_errno()
                raise OSError(code, os.strerror(code), str(source))
        else:
            os.rename(source, dest)
    except PermissionError:
        if not sudo:
            raise
        subprocess.run(["/usr/bin/sudo", "/bin/mv", "-n", str(source), str(dest)], check=True)
        _check(not _present(source) and _present(dest), f"Move did not complete: {source}")
    _sync_dir(source.parent)
    _sync_dir(dest.parent)


class QuarantineSession:
    def __init__(self, root: Path = DEFAULT_QUARANTINE_ROOT,
                 session_id: Optional[str] = None, dry_run: bool = False) -> None:
        self.root = _canonical(root.expanduser().absolute())
        self.session_id = session_id or new_session_id()
        _check(bool(re.fullmatch(r"[A-Za-z0-9_-]+", self.session_id)), "Invalid session ID")
        self.session_dir = self.root / self.session_id
        self.manifest_path = self.session_dir / "manifest.json"
        self.dry_run = dry_run
        self.manifest: Dict[str, Any] = {
            "application": FORMAT, "version": 2, "fingerprint_version": FINGERPRINT_VERSION,
            "session_id": self.session_id,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "quarantine_dir": str(self.session_dir), "actions": [], "state": "active", "steps": {},
        }

    def initialize(self) -> None:
        if self.dry_run:
            return
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        _directory(self.root, private=False)
        self.session_dir.mkdir(mode=0o700)
        for name in ("shell", "deleted"):
            (self.session_dir / name).mkdir(mode=0o700)
        self.manifest["identity"] = _identity(self.session_dir)
        self.save_manifest()
        _sync_dir(self.root)

    @contextmanager
    def applying(self):
        if self.dry_run:
            yield
            return
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with _locked(self.root, private=False):
            self.manifest["state"] = "applying"
            self.initialize()
            with _locked(self.session_dir):
                yield
                statuses = self.manifest["steps"].values()
                self.manifest["state"] = "incomplete" if any(
                    status in ("failed", "blocked", "running") for status in statuses
                ) else "active"
                # A failure in an unrelated step must not skip verification of
                # completed moves. Persist "active" only after all checks pass.
                if not any(a.get("pending") for a in self.manifest["actions"]):
                    _verify_files(self.manifest, restored=False)
                    for step, status in self.manifest["steps"].items():
                        if status == "awaiting_verification":
                            self.manifest["steps"][step] = "success"
                else:
                    self.manifest["state"] = "incomplete"
                self.save_manifest()
                _check(_read_session(self.session_dir, self.root) == self.manifest,
                       "Could not verify saved session")

    def record_step(self, step: str, status: str) -> None:
        self.manifest["steps"][step] = status
        self.save_manifest()

    def discard_if_empty(self) -> bool:
        """Remove an empty session directory (0 actions, empty deleted/shell) so it never shadows rollback."""
        if self.dry_run or not self.session_dir.exists() or self.manifest.get("actions"):
            return False
        try:
            with _locked(self.root, private=False), _locked(self.session_dir):
                for name in ("deleted", "shell"):
                    sub = self.session_dir / name
                    if sub.is_dir() and any(sub.iterdir()):
                        return False
                for name in ("deleted", "shell"):
                    sub = self.session_dir / name
                    if sub.is_dir():
                        sub.rmdir()
                if self.manifest_path.exists():
                    self.manifest_path.unlink()
                self.session_dir.rmdir()
                return True
        except OSError:
            return False

    def finalize_metadata_only(self) -> None:
        """Finalize a session containing only arm_* package records (no file/shell ops) as active."""
        if self.dry_run or not self.session_dir.exists():
            return
        actions = self.manifest.get("actions", [])
        if not actions or any(
            a.get("type") in ("shell_file", "quarantined_path", "intel_homebrew_quarantined")
            for a in actions
        ):
            return
        try:
            with _locked(self.root, private=False), _locked(self.session_dir):
                for step, st in list(self.manifest["steps"].items()):
                    if st == "running":
                        self.manifest["steps"][step] = "interrupted"
                self.manifest["state"] = "active"
                self.save_manifest()
        except OSError:
            pass

    def save_manifest(self) -> None:
        if not self.dry_run:
            _save(self.session_dir, self.manifest)

    def _append(self, action: dict) -> None:
        self.manifest["actions"].append(action)
        self.save_manifest()

    def record_shell_change(self, target: Path, updated: bytes) -> None:
        """Persist both expected states before replacing the shell file."""
        if self.dry_run:
            return
        resolved = shell_destination(target)
        existed = resolved.exists()
        backup = self.session_dir / "shell" / f"{len(self.manifest['actions']):06d}"
        original = resolved.read_bytes() if existed else b""
        if existed:
            atomic_write(backup, original, resolved)
            _check(backup.read_bytes() == original, f"Shell backup failed: {backup}")
        self._append({
            "type": "shell_file", "original_path": str(target),
            "resolved": str(resolved), "existed_before": existed,
            "mode": stat.S_IMODE(resolved.stat().st_mode) if existed else 0o600,
            "backup_path": str(backup), "before": digest(original), "after": digest(updated),
        })

    def record_arm_homebrew_installed(self) -> None:
        self._append({"type": "arm_homebrew_installed", "path": "/opt/homebrew"})

    def record_arm_packages_installed(self, formulae: List[str], casks: List[str]) -> None:
        if formulae or casks:
            self._append({"type": "arm_packages_installed", "formulae": formulae, "casks": casks})

    def _quarantine(self, paths: List[Path], kind: str, reason: str, sudo: bool,
                    snapshots: Optional[Dict[Path, dict]] = None,
                    verify_before_move: bool = False) -> bool:
        if not paths or self.dry_run:
            return True
        folder = self.session_dir / "deleted"
        _directory(folder)
        action_index = len(self.manifest["actions"])
        moves = []
        seen_dirents = set()
        seen_dir_inodes = set()
        for index, path in enumerate(paths):
            src = _canonical(path)
            _check(not sudo or str(src) in _allowed_sudo_paths(kind), f"Unexpected privileged move: {src}")
            _check(src != self.root and src not in self.root.parents and self.root not in src.parents,
                   "Quarantine and source must be separate")
            dkey = dirent_key(src)
            _check(dkey is not None and dkey not in seen_dirents, f"Duplicate source path: {src}")
            seen_dirents.add(dkey)
            st = src.lstat()
            if stat.S_ISDIR(st.st_mode):
                dir_id = (st.st_dev, st.st_ino)
                _check(dir_id not in seen_dir_inodes, f"Duplicate directory source: {src}")
                seen_dir_inodes.add(dir_id)
            dest = folder / f"{action_index:06d}-{index:06d}"
            _check(not _present(dest), f"Quarantine slot occupied: {dest}")
            _check(st.st_dev == folder.stat().st_dev,
                   f"Use a quarantine on the same volume as {src}")
            if snapshots is not None:
                _check(src == path, f"Source changed: {path}")
            snapshot = snapshots[path] if snapshots is not None else _snapshot_source(src)
            moves.append({"original_path": str(src), "quarantine_path": str(dest), **snapshot})
        # One durable intent for the entire batch before the first rename. Each
        # slot's inode records progress without rewriting a large JSON file per link.
        action = {"type": kind, "moves": moves, "reason": reason, "requires_sudo": sudo,
                  "pending": True}
        self._append(action)
        for item in moves:
            src = Path(item["original_path"])
            if (_identity(src) != item["identity"] or _identity(src.parent) != item["parent"]
                    or _canonical(src) != src):
                item["skipped_changed"] = True
                self.save_manifest()
                raise ValueError(f"Source changed: {src}")
            if verify_before_move and fingerprint(src) != item["sha256"]:
                item["skipped_changed"] = True
                self.save_manifest()
                raise ValueError(f"Target changed before move: {src}")
            _move(src, Path(item["quarantine_path"]), sudo)
        for item in moves:
            # applying() hashes all payloads at commit. A standalone operation
            # has no enclosing transaction and must do that check here.
            try:
                _verify_move(item, restored=False, full=self.manifest["state"] != "applying")
            except (ValueError, OSError):
                item["verification_failed"] = True
                self.save_manifest()
                raise
        action["pending"] = False
        self.save_manifest()
        return True

    def quarantine_reviewed(self, reviewed: Dict[Path, str]) -> None:
        """Commit one cleanup batch. A stale selection must not become the latest session."""
        if not reviewed or self.dry_run:
            return
        snapshots = {}
        seen_dirents = set()
        seen_dir_inodes = set()
        for path, expected in reviewed.items():
            _check(_canonical(path) == path, f"Source changed: {path}")
            dkey = dirent_key(path)
            _check(dkey is not None and dkey not in seen_dirents, f"Duplicate source path: {path}")
            seen_dirents.add(dkey)
            st = path.lstat()
            if stat.S_ISDIR(st.st_mode):
                dir_id = (st.st_dev, st.st_ino)
                _check(dir_id not in seen_dir_inodes, f"Duplicate directory source: {path}")
                seen_dir_inodes.add(dir_id)
            snapshot = _snapshot_source(path)
            _check(snapshot["sha256"] == expected, f"Target changed since inspection: {path}")
            snapshots[path] = snapshot

        try:
            with self.applying():
                self.record_step("cleanup_manual_leftovers", "running")
                self._quarantine(list(reviewed), "quarantined_path", "Guided cleanup", False,
                                 snapshots, verify_before_move=True)
                self.record_step("cleanup_manual_leftovers", "awaiting_verification")
        except (OSError, ValueError, RuntimeError, KeyboardInterrupt):
            if self.session_dir.exists():
                self.manifest["state"] = "incomplete"
                self.manifest["steps"]["cleanup_manual_leftovers"] = "failed"
                try:
                    self.save_manifest()
                except OSError:
                    pass
            raise

    def quarantine_path(self, target: Path, requires_sudo: bool = False, reason: str = "") -> bool:
        if not _present(target):
            return True
        return self._quarantine([target], "quarantined_path", reason, requires_sudo)

    def quarantine_vagrant(self) -> bool:
        # Prepare both snapshots before moving the link. Restore the target first.
        return self._quarantine([Path(p) for p in reversed(VAGRANT_PATHS)],
                                "quarantined_path", "Intel Vagrant", True)

    def record_vagrant_replacement(self) -> None:
        for action in self.manifest["actions"]:
            if action.get("type") == "quarantined_path" and action.get("requires_sudo"):
                for move in action["moves"]:
                    path = Path(move["original_path"])
                    if str(path) in VAGRANT_PATHS and _present(path):
                        move["replacement"] = _identity(path)
        self.save_manifest()

    @staticmethod
    def _links_into_dirs(link: Path, dirs: List[Path], opt_parents: set, max_hops: int = 16) -> bool:
        """Follow a bounded symlink chain without crashing on cycles to see if it targets dirs."""
        cur = link
        visited = set()
        for _ in range(max_hops):
            key = str(cur)
            if key in visited or not cur.is_symlink():
                return False
            visited.add(key)
            try:
                raw_target = os.readlink(cur)
            except OSError:
                return False
            nxt = Path(os.path.normpath(str(cur.parent / raw_target)))
            if any(d == nxt or d in nxt.parents for d in dirs):
                return True
            if any(opt in nxt.parents for opt in opt_parents):
                try:
                    resolved = nxt.resolve()
                except (OSError, RuntimeError):
                    return False
                if any(d == resolved or d in resolved.parents for d in dirs):
                    return True
                return False
            cur = nxt
        return False

    def _intel_paths(self, brew_dirs, symlink_parents):
        dirs = [Path(p) for p in brew_dirs if _present(Path(p))]
        for directory in dirs:
            _check(directory.is_dir() and not directory.is_symlink() and _canonical(directory) == directory,
                   f"Unexpected Homebrew directory: {directory}")
        links = set()
        opt_parents = {Path(p) for p in symlink_parents if Path(p).name == "opt"}

        def onerror(exc):
            raise exc

        for parent in map(Path, symlink_parents):
            if not parent.is_dir() or parent.is_symlink():
                continue
            _check(parent.resolve() == parent, f"Unexpected linked ancestor for {parent}")
            for current, subdirs, files in os.walk(parent, followlinks=False, onerror=onerror):
                base = Path(current)
                if base in dirs or base == self.root:
                    subdirs.clear()
                    continue
                for name in subdirs + files:
                    link = base / name
                    if not link.is_symlink():
                        continue
                    if self._links_into_dirs(link, dirs, opt_parents):
                        links.add(link)
        return sorted(links), dirs

    def preflight_intel_homebrew(self, prefix: Path) -> bool:
        """Check common move failures before disrupting user services. No file data reads.

        Returns True when moving top-level Homebrew directories out of a root-owned
        /usr/local parent requires scoped sudo.
        """
        def locations(names):
            if prefix == Path("/usr/local"):
                return names
            return tuple(
                str(prefix / Path(p).relative_to("/usr/local"))
                if str(p).startswith("/usr/local/") else str(p)
                for p in names
            )

        links, dirs = self._intel_paths(locations(INTEL_BREW_DIRS), locations(INTEL_BREW_SYMLINK_PARENTS))
        _check(prefix / "bin/brew" in links, "Cannot identify the Intel brew symlink.")
        volume = self.session_dir.stat().st_dev

        def accessible(path):
            info = path.lstat()
            _check(info.st_dev == volume, f"Different volume at {path}")
            if stat.S_ISDIR(info.st_mode):
                for child in path.iterdir():
                    accessible(child)
            elif stat.S_ISREG(info.st_mode):
                _check(os.access(path, os.R_OK), f"Cannot hash unreadable file {path}. Check access first.")
            else:
                _check(stat.S_ISLNK(info.st_mode) or stat.S_ISSOCK(info.st_mode) or stat.S_ISFIFO(info.st_mode),
                       f"Unsupported file type: {path}")

        needs_sudo = False
        for path in links + dirs:
            _check(self.root != path and path not in self.root.parents and self.root not in path.parents,
                   "Quarantine and source must be separate")
            if not os.access(path.parent, os.W_OK | os.X_OK):
                if (path in dirs and str(path) in INTEL_BREW_DIRS
                        and path.parent.lstat().st_uid == 0 and os.access(path.parent, os.X_OK)):
                    needs_sudo = True
                else:
                    raise ValueError(f"Cannot move {path} from {path.parent}")
            accessible(path)
        return needs_sudo

    def quarantine_intel_homebrew(
        self, brew_dirs: Tuple[str, ...] = INTEL_BREW_DIRS,
        symlink_parents: Tuple[str, ...] = INTEL_BREW_SYMLINK_PARENTS,
    ) -> Tuple[bool, Dict[str, Any]]:
        links, dirs = self._intel_paths(brew_dirs, symlink_parents)
        privileged_dirs = [d for d in dirs if not os.access(d.parent, os.W_OK | os.X_OK)]
        unprivileged_dirs = [d for d in dirs if d not in privileged_dirs]
        if privileged_dirs:
            # Keep unprivileged symlink/directory moves separate from the hardcoded
            # root-parent Homebrew directories so requires_sudo applies strictly to INTEL_BREW_DIRS.
            if links or unprivileged_dirs:
                self._quarantine(links + unprivileged_dirs, "intel_homebrew_quarantined",
                                 "Intel Homebrew", False)
            self._quarantine(privileged_dirs, "intel_homebrew_quarantined",
                             "Intel Homebrew (root-owned /usr/local parent)", True)
            ok = True
        else:
            # Preserve symlinks themselves, including their original relative targets.
            ok = self._quarantine(links + dirs, "intel_homebrew_quarantined", "Intel Homebrew", False)
        return ok, {"moved_dirs": [str(d) for d in dirs], "symlink_count": len(links)}


def _valid_identity(value: Any) -> bool:
    return isinstance(value, list) and len(value) == 2 and all(type(i) is int for i in value)


def _read_session(folder: Path, root: Path) -> dict:
    """Use the selected directory as the authority, never a manifest-supplied root."""
    _check(folder.parent == root and bool(re.fullmatch(r"[A-Za-z0-9_-]+", folder.name)),
           "Session outside quarantine root")
    _directory(root, private=False)
    _directory(folder)
    manifest_path = folder / "manifest.json"
    info = manifest_path.lstat()
    _check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
           and info.st_nlink == 1 and not info.st_mode & 0o077, "Unsafe manifest.json")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    _check(isinstance(data, dict) and data.get("application") in ACCEPTED_FORMATS and data.get("version") == 2
           and data.get("session_id") == folder.name and data.get("quarantine_dir") == str(folder)
           and data.get("identity") == _identity(folder) and isinstance(data.get("created_at"), str)
           and isinstance(data.get("actions"), list) and isinstance(data.get("steps"), dict)
           and data.get("state") in ("active", "applying", "incomplete", "restoring", "conflict", "restored", "purging")
           and data.get("manifest_sha256") == _checksum(data),
           "Unrecognized or mismatched manifest.json")
    fp_ver = data.get("fingerprint_version", 1)
    _check(type(fp_ver) is int and fp_ver in (1, FINGERPRINT_VERSION),
           "Unsupported fingerprint_version")
    if data["state"] == "purging":
        _check(isinstance(data.get("purge_entries"), dict), "Invalid deletion journal")
        pf = data.get("purge_format", 1)
        _check(type(pf) is int and pf in (1, PURGE_FORMAT_VERSION), "Unsupported purge_format")
    for name in ("shell", "deleted"):
        if data["state"] == "purging" and not _present(folder / name):
            continue
        _directory(folder / name)
    for i, action in enumerate(data["actions"]):
        _check(isinstance(action, dict), "Invalid action")
        kind = action.get("type")
        if kind == "shell_file":
            target = Path(action["original_path"])
            _check(target.name in SHELL_NAMES and target.parent == Path.home()
                   and action["backup_path"] == str(folder / "shell" / f"{i:06d}")
                   and type(action["existed_before"]) is bool
                   and type(action["mode"]) is int
                   and Path(action["resolved"]).is_absolute()
                   and all(re.fullmatch("[0-9a-f]{64}", action[key]) for key in ("before", "after")),
                   "Invalid shell snapshot")
        elif kind in ("quarantined_path", "intel_homebrew_quarantined"):
            _check(isinstance(action["moves"], list) and bool(action["moves"])
                   and type(action["requires_sudo"]) is bool and type(action["pending"]) is bool,
                   "Invalid move journal")
            for j, move in enumerate(action["moves"]):
                orig = Path(move["original_path"])
                _check(orig.is_absolute() and ".." not in orig.parts and root not in orig.parents
                       and orig != root and orig not in root.parents
                       and move["quarantine_path"] == str(folder / "deleted" / f"{i:06d}-{j:06d}")
                       and _valid_identity(move["identity"]) and _valid_identity(move["parent"])
                       and re.fullmatch("[0-9a-f]{64}", move["sha256"])
                       and (not action["requires_sudo"] or str(orig) in _allowed_sudo_paths(kind))
                       and ("replacement" not in move or (kind == "quarantined_path"
                                                         and action["requires_sudo"]
                                                         and _valid_identity(move["replacement"])))
                       and isinstance(move.get("skipped_changed", False), bool)
                       and isinstance(move.get("verification_failed", False), bool),
                       "Invalid move paths or identity")
        elif kind == "arm_packages_installed":
            _check(all(isinstance(action[key], list) and all(isinstance(p, str) for p in action[key])
                       for key in ("formulae", "casks")), "Invalid package list")
        else:
            _check(kind == "arm_homebrew_installed" and action["path"] == "/opt/homebrew",
                   "Unknown session action")
    return data


INVALID_SESSION = (KeyError, ValueError, TypeError, OSError, RuntimeError, RecursionError)


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += (Path(root) / name).lstat().st_size
            except OSError:
                continue
    return total


def format_bytes(nbytes: int) -> str:
    value = float(nbytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{nbytes} B"


def list_quarantine_sessions(root: Path = DEFAULT_QUARANTINE_ROOT, *,
                             invalid: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    root = _canonical(root.expanduser().absolute())
    if not root.is_dir():
        return []
    _directory(root, private=False)
    sessions = []
    for entry in sorted(root.iterdir(), reverse=True):
        try:
            data = _read_session(entry, root)
        except INVALID_SESSION as exc:
            has_manifest = (entry / "manifest.json").exists()
            looks_like_session = (
                entry.is_dir() and not entry.is_symlink()
                and (
                    (entry / "deleted").is_dir()
                    or (entry / "shell").is_dir()
                    or bool(re.fullmatch(r"\d{8}-\d{6}-\d{6}-[0-9a-f]{10}", entry.name))
                )
            )
            if invalid is not None and (has_manifest or looks_like_session):
                invalid.append(f"{entry}: {exc}")
            continue
        size = _dir_size_bytes(entry)
        sessions.append({
            "session_id": entry.name, "created_at": data["created_at"], "path": str(entry),
            "action_count": len(data["actions"]), "size_bytes": size,
            "size_human": format_bytes(size), "manifest": data,
        })
    return sessions


def _restore_move(
    move: dict,
    sudo: bool,
    dry_run: bool,
    *,
    fingerprint_version: int = FINGERPRINT_VERSION,
) -> str:
    orig = Path(move["original_path"])
    saved = Path(move["quarantine_path"])
    _check(_canonical(orig) == orig and _identity(orig.parent) == move["parent"],
           f"Destination parent changed: {orig}")
    legacy_note = ""
    if not _present(saved):
        if move.get("skipped_changed") and _present(orig):
            return f"Preserved changed source (not moved): {orig}"
        # The rename either never ran or was already reversed.
        _check(_present(orig) and _identity(orig) == move["identity"],
               f"Missing original and matching quarantine item: {orig}")
        _verify_move(move, restored=True, full=dry_run, fingerprint_version=fingerprint_version)
        if fingerprint_version < FINGERPRINT_VERSION and _has_resource_fork(orig):
            legacy_note = f" [WARNING: legacy fingerprint v{fingerprint_version} — resource fork not covered by original digest]"
        return f"Already in place: {orig}{legacy_note}"
    _check(_identity(saved) == move["identity"], f"Quarantined item changed: {saved}")
    _check(not _present(orig), f"Conflict at {orig}, original kept in {saved}")
    if dry_run:
        _verify_move(move, restored=False, fingerprint_version=fingerprint_version)
        if fingerprint_version < FINGERPRINT_VERSION and _has_resource_fork(saved):
            legacy_note = f" [WARNING: legacy fingerprint v{fingerprint_version} — resource fork not covered by original digest]"
        return f"[DRY RUN] Restore {saved} -> {orig}{legacy_note}"
    _verify_move(move, restored=False, full=True, fingerprint_version=fingerprint_version)
    if fingerprint_version < FINGERPRINT_VERSION and _has_resource_fork(saved):
        legacy_note = f" [WARNING: legacy fingerprint v{fingerprint_version} — resource fork not covered by original digest]"
    _move(saved, orig, sudo)
    _verify_move(move, restored=True, full=False, fingerprint_version=fingerprint_version)
    return f"Restored {orig}{legacy_note}"


def _restore_shell(action: dict, dry_run: bool) -> str:
    target = Path(action["original_path"])
    dest = shell_destination(target)
    _check(str(dest) == action["resolved"], f"Shell symlink changed: {target}")
    existed = action["existed_before"]
    current = digest(dest.read_bytes()) if dest.exists() else None
    if current is not None:
        _check(stat.S_IMODE(dest.stat().st_mode) == action["mode"], f"Permissions changed: {target}")
    if existed:
        backup = Path(action["backup_path"])
        _check(not backup.is_symlink() and backup.is_file(), f"Missing shell snapshot: {backup}")
        content = backup.read_bytes()
        _check(digest(content) == action["before"] and stat.S_IMODE(backup.stat().st_mode) == action["mode"],
               f"Damaged shell snapshot: {backup}")
    if current == (action["before"] if existed else None):
        return f"Already in place: {target}"
    _check(current == action["after"], f"Conflict at {target}, preserving later edits")
    if existed:
        if not dry_run:
            atomic_write(dest, content, backup)
    elif not dry_run:
        dest.unlink()
        _sync_dir(dest.parent)
    if not dry_run:
        _check((digest(dest.read_bytes()) if dest.exists() else None) ==
               (action["before"] if existed else None), f"Could not verify restored file: {target}")
    return ("[DRY RUN] " if dry_run else "") + f"{'Restore' if existed else 'Remove new file'} {target}"


def _verify_files(
    manifest: dict,
    restored: bool,
    *,
    allow_replacement: bool = False,
) -> Tuple[int, int, int]:
    """Return `(verified_count, preserved_count, legacy_unverified_rsrc_count)`."""
    count = 0
    preserved = 0
    unverified_rsrc = 0
    fp_ver = manifest.get("fingerprint_version", 1)
    for action in manifest["actions"]:
        for move in action.get("moves", []):
            original = Path(move["original_path"])
            _check(_canonical(original) == original and _identity(original.parent) == move["parent"],
                   f"Parent changed: {original}")
            if restored and move.get("skipped_changed") and not _present(Path(move["quarantine_path"])) and _present(original):
                preserved += 1
                continue
            _verify_move(
                move,
                restored=restored,
                allow_replacement=allow_replacement,
                fingerprint_version=fp_ver,
            )
            if fp_ver < FINGERPRINT_VERSION:
                dest = original if restored else Path(move["quarantine_path"])
                if _has_resource_fork(dest):
                    unverified_rsrc += 1
            count += 1
        if action["type"] != "shell_file":
            continue
        target = Path(action["original_path"])
        dest = shell_destination(target)
        _check(str(dest) == action["resolved"], f"Shell symlink changed: {target}")
        expected = action["after"]
        if action["existed_before"]:
            backup = Path(action["backup_path"])
            _check(not backup.is_symlink() and backup.is_file()
                   and stat.S_IMODE(backup.stat().st_mode) == action["mode"]
                   and digest(backup.read_bytes()) == action["before"], f"Invalid shell snapshot: {backup}")
        if restored:
            expected = action["before"] if action["existed_before"] else None
        _check((digest(dest.read_bytes()) if dest.exists() else None) == expected,
               f"Unexpected shell contents: {target}")
        if expected is not None:
            _check(stat.S_IMODE(dest.stat().st_mode) == action["mode"], f"Permissions changed: {target}")
        count += 1
    return count, preserved, unverified_rsrc


def verify_quarantine_session(manifest: dict, root: Path) -> Tuple[int, str]:
    """Read-only check of an applied or restored session, including every tree."""
    try:
        folder = Path(manifest["quarantine_dir"])
        with _locked(_canonical(root.expanduser().absolute()), private=False), _locked(folder):
            _check(_read_session(folder, _canonical(root.expanduser().absolute())) == manifest,
                   "Session changed during review")
            restored = manifest["state"] == "restored"
            _check(manifest["state"] != "purging", "Deletion started. Review rollback delete --dry-run.")
            _check(restored or (manifest["state"] == "active"
                                and not any(a.get("pending") for a in manifest["actions"])),
                   "Incomplete session. Review rollback --dry-run for recovery options.")
            count, preserved, unverified_rsrc = _verify_files(
                manifest, restored, allow_replacement=not restored,
            )
            if not count and not preserved:
                return 0, "Manifest verified. No file operations were recorded."
            replaced = 0
            if not restored:
                for a in manifest["actions"]:
                    for m in a.get("moves", []):
                        if _present(Path(m["original_path"])):
                            replaced += 1
            preserved_note = (
                f"; {preserved} changed source{'s' if preserved != 1 else ''} preserved in place (never moved)"
                if preserved else ""
            )
            note = (f" ({replaced} original path(s) now hold a newer replacement; rollback will preserve them.)"
                    if replaced else "")
            fp_ver = manifest.get("fingerprint_version", 1)
            rsrc_note = (
                f" WARNING: Legacy fingerprint v{fp_ver} session; {unverified_rsrc} item(s) contain "
                "macOS resource fork(s) not covered by the original digest."
                if unverified_rsrc else ""
            )
            return 0, (f"Verified {count} {'restored' if restored else 'applied'} file or directory "
                       f"operation(s){preserved_note}. Services and installed packages are outside this check."
                       f"{note}{rsrc_note}")
    except INVALID_SESSION as exc:
        return 1, f"Verification incomplete: {exc}"


def _restore_pass(manifest: dict, preview: bool, *, continue_on_error: bool = False) -> Tuple[int, List[str]]:
    logs = []
    errors = 0
    fp_ver = manifest.get("fingerprint_version", 1)
    if any(a["type"].startswith("arm_") for a in manifest["actions"]):
        logs.append("Native Homebrew and its packages remain installed.")
    for action in reversed(manifest["actions"]):
        if action["type"].startswith("arm_"):
            continue
        for move in reversed(action.get("moves", [None])):
            try:
                if action["type"] == "shell_file":
                    logs.append(_restore_shell(action, preview))
                else:
                    logs.append(_restore_move(move, action["requires_sudo"], preview, fingerprint_version=fp_ver))
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                errors += 1
                logs.append(f"UNRESOLVED: {exc}")
                if not preview and not continue_on_error:
                    return errors, logs
    return errors, logs


def restore_quarantine_session(manifest: Dict[str, Any], dry_run: bool = False,
                               *, root: Optional[Path] = None) -> Tuple[int, List[str]]:
    logs: List[str] = []
    errors = 0
    try:
        folder = Path(manifest["quarantine_dir"])
        root = _canonical(root.expanduser().absolute()) if root is not None else folder.parent
        with _locked(root, private=False), _locked(folder):
            _check(_read_session(folder, root) == manifest, "Session changed, review it again")
            _check(manifest["state"] != "purging", "Deletion has started. Only rollback delete can resume it.")
            if manifest["state"] == "restored":
                _verify_files(manifest, restored=True)
                return 0, ["Session already restored and rechecked. No changes made."]
            partial_batch = (
                manifest["state"] in ("incomplete", "applying")
                or any(a.get("pending") for a in manifest["actions"])
            )
            # Look for conflicts across the entire session before moving any item.
            errors, logs = _restore_pass(manifest, preview=True)
            if not dry_run and (not errors or partial_batch):
                needs_sudo = any(
                    a.get("requires_sudo")
                    and any(not os.access(Path(m["original_path"]).parent, os.W_OK | os.X_OK)
                            for m in a.get("moves", []))
                    for a in manifest["actions"]
                )
                if needs_sudo and ensure_sudo() != 0:
                    raise RuntimeError("Could not acquire sudo before restoring protected directories.")
                manifest["state"] = "restoring"
                _save(folder, manifest)
                errors, logs = _restore_pass(manifest, preview=False, continue_on_error=partial_batch)
            if not dry_run and not errors:
                _verify_files(manifest, restored=True)
            if not dry_run:
                manifest["state"] = "conflict" if errors else "restored"
                _save(folder, manifest)
                _check(_read_session(folder, root) == manifest, "Could not verify rollback journal")
    except INVALID_SESSION + (subprocess.SubprocessError,) as exc:
        return 1, logs + [f"Cannot finish rollback: {exc}"]
    if errors:
        logs.append(f"Rollback incomplete. Keep this session for {errors} unresolved item(s).")
    return (1 if errors else 0), logs


def _node_state(path: Path, *, version: int = PURGE_FORMAT_VERSION) -> list:
    info = path.lstat()
    key = [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid]
    # Deleting children changes directory timestamps and link counts.
    if version < PURGE_FORMAT_VERSION:
        if not stat.S_ISDIR(info.st_mode):
            key.extend([info.st_size, info.st_mtime_ns])
        return key
    if stat.S_ISREG(info.st_mode):
        h = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                h.update(block)
        key.extend([info.st_size, info.st_mtime_ns, h.hexdigest(), _rsrc_digest(path)])
    elif stat.S_ISLNK(info.st_mode):
        key.append(os.readlink(path))
    elif not stat.S_ISDIR(info.st_mode):
        key.extend([info.st_size, info.st_mtime_ns])
    return key


def session_legacy_review_reasons(manifest: dict) -> List[str]:
    """Return human-readable reasons a legacy pre-v2 session needs explicit review before purge."""
    reasons: List[str] = []
    if manifest.get("state") == "purging" and manifest.get("purge_format", 1) < PURGE_FORMAT_VERSION:
        reasons.append(
            f"Legacy purge journal (v{manifest.get('purge_format', 1)}) recorded stat metadata only "
            "(no file content digests or symlink targets)."
        )
    fp_ver = manifest.get("fingerprint_version", 1)
    if fp_ver < FINGERPRINT_VERSION and manifest.get("state") != "restored":
        rsrc_count = 0
        for action in manifest.get("actions", []):
            for move in action.get("moves", []):
                saved = Path(move["quarantine_path"])
                if _present(saved) and _has_resource_fork(saved):
                    rsrc_count += 1
        if rsrc_count:
            reasons.append(
                f"Legacy fingerprint v{fp_ver} session: {rsrc_count} quarantined item(s) contain "
                "macOS resource fork(s) not covered by the original digest."
            )
    return reasons


def _purge_plan(folder: Path, data: dict, allow_sudo: bool) -> Tuple[dict, set, Dict[str, Any]]:
    """Enumerate the exact remaining payload in child-first order, without following links."""
    resume = data["state"] == "purging"
    fp_ver = data.get("fingerprint_version", 1)
    purge_ver = data.get("purge_format", 1) if resume else PURGE_FORMAT_VERSION
    _check(resume or data["state"] == "restored" or
           (data["state"] == "active" and not any(a.get("pending") for a in data["actions"])),
           "Incomplete operation. Resolve it with rollback before deleting this session.")
    _check({p.name for p in folder.iterdir()} <= {"manifest.json", "shell", "deleted"},
           "Unexpected files in session")
    for directory in (folder.parent, folder, folder / "deleted", folder / "shell"):
        if _present(directory):
            _check(os.access(directory, os.W_OK | os.X_OK), f"Cannot delete from {directory}")
    expected = set()
    privileged = set()
    legacy_rsrc_count = 0
    for action in data["actions"]:
        if action["type"] == "shell_file":
            if action["existed_before"]:
                path = Path(action["backup_path"])
                if not resume:
                    _check(not path.is_symlink() and path.is_file() and digest(path.read_bytes()) == action["before"],
                           f"Changed shell snapshot: {path}")
                expected.add(path)
            if not resume and data["state"] != "restored":
                target = Path(action["original_path"])
                dest = shell_destination(target)
                _check(str(dest) == action["resolved"], f"Shell symlink changed: {target}")
                current = digest(dest.read_bytes()) if dest.exists() else None
                expected_live = action["after"]
                reverted = action["before"] if action["existed_before"] else None
                _check(current in (expected_live, reverted),
                       f"Conflict at {target}, resolve with rollback before deleting this session")
                if current is not None:
                    _check(stat.S_IMODE(dest.stat().st_mode) == action["mode"],
                           f"Permissions changed: {target}")
        if data["state"] != "restored":
            for move in action.get("moves", []):
                if not resume:
                    _verify_move(
                        move,
                        restored=False,
                        allow_replacement=True,
                        fingerprint_version=fp_ver,
                    )
                saved = Path(move["quarantine_path"])
                if fp_ver < FINGERPRINT_VERSION and _present(saved) and _has_resource_fork(saved):
                    legacy_rsrc_count += 1
                expected.add(saved)
                if action["requires_sudo"] and move["original_path"] == VAGRANT_PATHS[0]:
                    privileged.add(saved)
    contents = {p for name in ("deleted", "shell") if (folder / name).exists()
                for p in (folder / name).iterdir()}
    _check(contents <= expected if resume else contents == expected, "Unexpected or missing files in session")

    entries = {}
    elevated = set()
    def visit(path: Path, vagrant: bool) -> None:
        state_v2 = _node_state(path, version=PURGE_FORMAT_VERSION)
        key = str(path.relative_to(folder))
        _check(state_v2[0] == data["identity"][0], f"Refusing mounted filesystem: {path}")
        if resume:
            recorded = data["purge_entries"].get(key)
            current = _node_state(path, version=purge_ver) if purge_ver < PURGE_FORMAT_VERSION else state_v2
            _check(recorded == current, f"Changed or new item during purge: {path}")
        flags = getattr(path.lstat(), "st_flags", 0)
        _check(not flags & (stat.UF_IMMUTABLE | stat.SF_IMMUTABLE | stat.UF_APPEND | stat.SF_APPEND),
               f"Protected item: {path}")
        if stat.S_ISDIR(state_v2[2]):
            for child in sorted(path.iterdir()):
                visit(child, vagrant)
        parent = path.parent.stat()
        sticky = parent.st_mode & stat.S_ISVTX and os.getuid() not in (parent.st_uid, state_v2[3])
        if sticky or not os.access(path.parent, os.W_OK | os.X_OK):
            if vagrant and parent.st_uid == 0:
                _check(allow_sudo, "Root-owned Vagrant contents need explicit --sudo-vagrant with --session")
                elevated.add(key)
            else:
                raise PermissionError(f"Cannot delete contents of {path.parent}. No automatic escalation.")
        entries[key] = state_v2

    for path in sorted(contents):
        visit(path, path in privileged)
    legacy_info = {
        "legacy_purge": resume and purge_ver < PURGE_FORMAT_VERSION,
        "purge_format": purge_ver,
        "fingerprint_version": fp_ver,
        "legacy_rsrc_count": legacy_rsrc_count,
    }
    return entries, elevated, legacy_info


def _delete_node(folder: Path, key: str, state: list, elevated: bool) -> None:
    path = folder / key
    _check(_canonical(path) == path and _node_state(path) == state, f"Changed during deletion: {path}")
    directory = stat.S_ISDIR(state[2])
    if elevated:
        # Only one validated child of a protected Vagrant directory per command.
        # No shell, absolute user path operand, recursive flags, or wildcard.
        _check(path.parent.stat().st_uid == 0, "Changed Vagrant directory owner")
        command = "/bin/rmdir" if directory else "/bin/rm"
        subprocess.run(["/usr/bin/sudo", "-n", command, "./" + path.name], cwd=path.parent, check=True)
    elif directory:
        path.rmdir()
    else:
        path.unlink()
    _check(not _present(path), f"Deletion did not complete: {path}")


def purge_quarantine_session(session_dir: Path, dry_run: bool = False, *,
                             root: Optional[Path] = None, expected: Optional[dict] = None,
                             allow_sudo_vagrant: bool = False,
                             allow_legacy_purge: bool = False) -> Tuple[bool, str]:
    """Preflight every node, journal irreversible intent, then remove recorded nodes only."""
    started = False
    try:
        root = _canonical(root.expanduser().absolute()) if root is not None else session_dir.parent
        with _locked(root, private=False), _locked(session_dir):
            data = _read_session(session_dir, root)
            _check(expected is None or data == expected, "Session changed, review it again")
            started = data["state"] == "purging"
            entries, elevated, legacy = _purge_plan(session_dir, data, allow_sudo_vagrant)
            legacy_notes: List[str] = []
            if legacy["legacy_purge"]:
                legacy_notes.append(
                    f"legacy purge v{legacy['purge_format']} journal lacks file content digests and symlink targets"
                )
            if legacy["legacy_rsrc_count"]:
                legacy_notes.append(
                    f"legacy fingerprint v{legacy['fingerprint_version']}: "
                    f"{legacy['legacy_rsrc_count']} item(s) have macOS resource fork(s) not covered by original digest"
                )
            if dry_run:
                note = f" [LEGACY REVIEW REQUIRED: {'; '.join(legacy_notes)}]" if legacy_notes else ""
                verb = "Resume legacy" if legacy["legacy_purge"] else ("Resume" if started else "Start")
                return True, (f"[DRY RUN] {verb} deletion of {len(entries)} "
                              f"entries ({len(elevated)} privileged): {session_dir}{note}")
            if legacy_notes and not allow_legacy_purge:
                raise ValueError(
                    f"Explicit review required before irreversible deletion ({'; '.join(legacy_notes)}). "
                    f"Preview with rollback delete --dry-run --session {session_dir.name} and confirm explicitly."
                )
            if elevated and ensure_sudo() != 0:
                raise PermissionError("Could not acquire sudo for protected Vagrant deletion.")
            if not started:
                data.update(state="purging", purge_format=PURGE_FORMAT_VERSION, purge_entries=entries)
                _save(session_dir, data)
                started = True
                _check(_read_session(session_dir, root) == data, "Could not verify deletion journal")
            for key, state in entries.items():
                _delete_node(session_dir, key, state, key in elevated)
            for name in ("deleted", "shell"):
                if _present(session_dir / name):
                    (session_dir / name).rmdir()
            _check({p.name for p in session_dir.iterdir()} == {"manifest.json"}, "Unexpected session contents")
            (session_dir / "manifest.json").unlink()
            session_dir.rmdir()
            return True, f"Permanently deleted quarantine: {session_dir}"
    except INVALID_SESSION + (subprocess.SubprocessError, KeyboardInterrupt) as exc:
        if started:
            return False, (f"Purge interrupted: {exc}. Recovery is no longer guaranteed. "
                           f"Review and retry rollback delete --session {session_dir.name} in the same root.")
        return False, f"Refusing or unable to purge {session_dir} (manifest.json): {exc}"
