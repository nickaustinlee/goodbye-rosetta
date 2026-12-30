"""Interactive migration with explicit prerequisites and verified postconditions."""

from __future__ import annotations

from contextlib import nullcontext
from enum import Enum
import shlex
import difflib
import json
import re
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .quarantine import (
    DEFAULT_QUARANTINE_ROOT, SHELL_NAMES, VAGRANT_PATHS, QuarantineSession,
    _snapshot_source, atomic_write, digest, ensure_sudo, fingerprint, new_session_id, shell_destination,
)
from .audit import intel_path_references
from .utils import run_cmd, brew_packages, qualify_leaves, valid_package, file_version

HOMEBREW_INSTALL_URL = "https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh"
HOMEBREW_UNINSTALL_URL = "https://raw.githubusercontent.com/Homebrew/install/HEAD/uninstall.sh"


INTEL_BREW = Path("/usr/local/bin/brew")
ARM_BREW = Path("/opt/homebrew/bin/brew")


class Result(Enum):
    SUCCESS = "success"
    SATISFIED = "already_satisfied"
    SKIPPED = "skipped"
    BLOCKED = "blocked"
    FAILED = "failed"


class ApplyExecutor:
    def __init__(
        self,
        dry_run: bool = False,
        preserve_rollback: bool = True,
        quarantine_root: Path = DEFAULT_QUARANTINE_ROOT,
        use_color: bool = True,
    ) -> None:
        self.dry_run = dry_run
        self.preserve_rollback = preserve_rollback
        self.quarantine_root = quarantine_root
        self.quarantine: Optional[QuarantineSession] = None

        self.c_bold = "\033[1m" if use_color else ""
        self.c_dim = "\033[2m" if use_color else ""
        self.c_red = "\033[31m" if use_color else ""
        self.c_green = "\033[32m" if use_color else ""
        self.c_yellow = "\033[33m" if use_color else ""
        self.c_cyan = "\033[36m" if use_color else ""
        self.c_reset = "\033[0m" if use_color else ""

        self.results: Dict[str, Result] = {}
        self.backups: Dict[Path, str] = {}
        self.expected_packages: Dict[str, List[str]] = {}
        self.shell_updates: Dict[Path, tuple] = {}
        self.intel_inventory = {}
        self.path_warnings = []
        self.opt_targets = {}
        self.services_touched = False
        ts = new_session_id()
        self.backup_dir = Path.home() / f"goodbye-rosetta-backup-{ts}"
        if self.preserve_rollback:
            self.quarantine = QuarantineSession(
                root=self.quarantine_root,
                session_id=ts,
                dry_run=self.dry_run,
            )

    def _info(self, msg: str) -> None:
        print(f"  {self.c_cyan}i{self.c_reset}  {msg}")

    def _ok(self, msg: str) -> None:
        print(f"  {self.c_green}✓{self.c_reset}  {msg}")

    def _warn(self, msg: str) -> None:
        print(f"  {self.c_yellow}!{self.c_reset}  {msg}")

    def _err(self, msg: str) -> None:
        print(f"  {self.c_red}x{self.c_reset}  {msg}", file=sys.stderr)

    def _confirm(self, prompt: str) -> bool:
        if self.dry_run:
            self._info(f"[DRY RUN] Would ask: {prompt}")
            return True
        try:
            reply = input(f"\n{self.c_bold}{prompt} [y/N]: {self.c_reset}").strip().lower()
        except EOFError:
            return False
        return reply in ("y", "yes")

    def _run_interactive(
        self,
        cmd: List[str],
        env: Optional[Dict[str, str]] = None,
    ) -> int:
        if self.dry_run:
            print(f"  {self.c_dim}[DRY RUN] {' '.join(cmd)}{self.c_reset}")
            return 0
        proc = subprocess.run(cmd, env=env, check=False)
        if proc.returncode in (-2, 130):
            raise KeyboardInterrupt
        return proc.returncode

    def _download_and_run_script(
        self,
        url: str,
        arch_flag: str,
        extra_args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> int:
        args_list = extra_args or []
        if self.dry_run:
            suffix = (" " + " ".join(args_list)) if args_list else ""
            print(
                f"  {self.c_dim}[DRY RUN] curl -fsSL {url} -o <tmp.sh> && "
                f"arch {arch_flag} /bin/bash <tmp.sh>{suffix}{self.c_reset}"
            )
            return 0

        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(prefix="goodbye-rosetta-", suffix=".sh", delete=False) as tf:
                tmp_path = Path(tf.name)
            dl = subprocess.run(["curl", "-fsSL", url, "-o", str(tmp_path)], check=False)
            if dl.returncode != 0:
                self._err(f"Failed to download {url} (exit code {dl.returncode}).")
                return dl.returncode
            return subprocess.run(
                ["arch", arch_flag, "/bin/bash", str(tmp_path)] + args_list,
                env=env,
                check=False,
            ).returncode
        finally:
            if tmp_path and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def _move_to_trash(self, target: Path) -> bool:
        if not target.exists() and not target.is_symlink():
            self._info(f"Already absent: {target}")
            return True
        if self.dry_run:
            print(f"  {self.c_dim}[DRY RUN] Move to macOS Trash: {target}{self.c_reset}")
            return True
        rc, _, err = run_cmd(
            [
                "osascript",
                "-e", "on run argv",
                "-e", 'tell application "Finder" to delete POSIX file (item 1 of argv)',
                "-e", "end run",
                str(target),
            ],
            timeout=30,
        )
        if rc == 0 and not target.exists() and not target.is_symlink():
            self._ok(f"Moved to Trash: {target}")
            return True
        self._err(f"Could not move to Trash ({target}): {err}")
        return False

    def _remove_or_quarantine(self, target: Path, requires_sudo: bool, reason: str) -> bool:
        if self.quarantine is not None:
            if self.dry_run:
                print(
                    f"  {self.c_dim}[DRY RUN] Quarantine ({target}) -> "
                    f"{self.quarantine.session_dir / 'deleted'}{self.c_reset}"
                )
                return True
            ok = self.quarantine.quarantine_path(target, requires_sudo=requires_sudo, reason=reason)
            if ok:
                self._ok(f"Quarantined for rollback: {target}")
            else:
                self._err(f"Failed to quarantine: {target}")
            return ok

        if requires_sudo:
            if str(target) not in VAGRANT_PATHS:
                raise ValueError(f"Refusing privileged removal: {target}")
            rc = self._run_interactive(["/usr/bin/sudo", "/bin/rm", "-rf", str(target)])
            return rc == 0 and (self.dry_run or not (target.exists() or target.is_symlink()))
        return self._move_to_trash(target)

    def preflight_arm64(self) -> bool:
        """Refuse to run Homebrew installation under Rosetta (would reinstall into /usr/local)."""
        arch = platform.machine()
        _, translated, _ = run_cmd(["sysctl", "-n", "sysctl.proc_translated"])
        if arch == "arm64" and translated != "1":
            return True
        rc, arm, _ = run_cmd(["sysctl", "-n", "hw.optional.arm64"])
        if translated == "1" or (not rc and arm == "1"):
            self._err("This shell is translated. Restart in a native Apple Silicon terminal, "
                      "then run goodbye-rosetta apply.")
        else:
            self._err("Apply requires Apple Silicon hardware. On an Intel Mac use plan only.")
        return False

    def execute(self, plan: Dict[str, Any]) -> int:
        steps = plan.get("automated_steps", [])
        if not steps:
            self._ok("No automated work requested.")
            return 0
        if not self.dry_run and not self.preflight_arm64():
            return 1
        if self.dry_run:
            self._warn("DRY RUN. No changes or external commands will be executed.")
        self.results.clear()
        handlers = {
            "backup": self._step_backup,
            "install_arm_homebrew": self._step_install_arm_homebrew,
            "reinstall_homebrew_packages": self._step_reinstall_homebrew_packages,
            "update_shell_configs": self._step_update_shell_configs,
            "migrate_vagrant": self._step_migrate_vagrant,
            "uninstall_intel_homebrew": self._step_uninstall_intel_homebrew,
            "cleanup_leftovers": self._step_cleanup_leftovers,
        }
        brew_chain = ("backup", "install_arm_homebrew", "reinstall_homebrew_packages",
                      "update_shell_configs", "uninstall_intel_homebrew")
        planned = {s["id"] for s in steps}
        try:
            with self.quarantine.applying() if self.quarantine else nullcontext():
                if self.quarantine:
                    self._info(f"Quarantine: {self.quarantine.session_dir}")
                for step in steps:
                    sid = step["id"]
                    print(f"\n--- {step['title']} ---")
                    if self.quarantine:
                        actions_before = len(self.quarantine.manifest["actions"])
                        self.quarantine.record_step(sid, "running")
                    deps = set()
                    if sid in brew_chain and sid != "backup":
                        deps = (set(brew_chain[:brew_chain.index(sid)]) & planned) | {"backup"}
                    if sid == "uninstall_intel_homebrew":
                        deps.add("update_shell_configs")
                    pending = self.quarantine and any(
                        action.get("pending") for action in self.quarantine.manifest["actions"])
                    if pending or any(self.results.get(d) not in (Result.SUCCESS, Result.SATISFIED)
                                      for d in deps):
                        self._warn("Blocked by an unfinished move or unsuccessful prerequisite.")
                        result = Result.BLOCKED
                    elif sid not in handlers:
                        self._err(f"Unknown step: {sid}")
                        result = Result.FAILED
                    else:
                        try:
                            result = handlers[sid](step)
                        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
                            self._err(f"{sid}: {exc}")
                            result = Result.FAILED
                    self.results[sid] = result
                    status = result.value
                    if self.quarantine:
                        if result == Result.SUCCESS and any(
                                a.get("moves") or a["type"] == "shell_file"
                                for a in self.quarantine.manifest["actions"][actions_before:]):
                            status = "awaiting_verification"
                        self.quarantine.record_step(sid, status)
                    self._info(f"{sid}: {'preview' if self.dry_run else status}")
        except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as exc:
            if self.quarantine and not self.dry_run:
                self._cleanup_empty_or_metadata_session(interrupted=True)
            if self.services_touched:
                self._warn(f"Check stopped services manually against {self.backup_dir / 'intel_services.txt'}.")
            self._err(f"Apply interrupted: {exc}. Review any recorded session before retrying.")
            return 1

        failed = any(r in (Result.FAILED, Result.BLOCKED) for r in self.results.values())
        if self.quarantine and not self.dry_run:
            self._cleanup_empty_or_metadata_session(interrupted=failed)
        if self.dry_run:
            self._info("Preview only. No results were verified.")
        elif failed:
            if self.services_touched:
                self._warn(f"Check stopped services manually against {self.backup_dir / 'intel_services.txt'}.")
            self._err("Apply incomplete. Review failed and blocked steps above.")
        else:
            if self.quarantine and any(a.get("moves") or a["type"] == "shell_file"
                                       for a in self.quarantine.manifest["actions"]):
                self._ok("Verified the recorded files and saved the recovery journal.")
            self._ok("Finished selected steps. Review any skipped or manual items.")
        if self.quarantine and not self.dry_run and self.quarantine.manifest["actions"] and self.quarantine.session_dir.exists():
            self._info("Review recovery with: goodbye-rosetta rollback --dry-run "
                       f"--quarantine-dir {shlex.quote(str(self.quarantine.root))} "
                       f"--session {self.quarantine.session_id}")
        return int(failed)

    def _cleanup_empty_or_metadata_session(self, *, interrupted: bool) -> None:
        """Avoid leaving an empty or package-only session that masks rollback or blocks purge."""
        if not self.quarantine or not self.quarantine.session_dir.exists():
            return
        actions = self.quarantine.manifest.get("actions", [])
        has_file_ops = any(
            a.get("type") in ("shell_file", "quarantined_path", "intel_homebrew_quarantined")
            for a in actions
        )
        if not actions:
            # Fully skipped/declined run (or interrupted before recording any action)
            self.quarantine.discard_if_empty()
        elif not has_file_ops and interrupted:
            # Package-only history (arm_packages_installed / arm_homebrew_installed) has zero
            # file moves or shell edits; finalize as active so rollback delete --all isn't wedged.
            self.quarantine.finalize_metadata_only()

    def _command(self, cmd: List[str]) -> str:
        rc, out, err = run_cmd(cmd, timeout=90)
        if rc:
            raise RuntimeError(f"{' '.join(cmd)} failed ({rc}): {err or 'timeout or unavailable'}")
        return out

    def _check_native(self) -> None:
        if self.dry_run:
            return
        if not ARM_BREW.is_file() or self._command([str(ARM_BREW), "--prefix"]) != str(ARM_BREW.parent.parent):
            raise RuntimeError("Native Homebrew is missing or returned an unexpected prefix.")

    def _installed(self, brew: Path) -> dict:
        return brew_packages(self._command([str(brew), "info", "--json=v2", "--installed"]))

    def _missing_packages(self) -> dict:
        self._check_native()
        if self.dry_run:
            return self.expected_packages
        if not any(self.expected_packages.values()):
            return {}
        installed = self._installed(ARM_BREW)
        return {kind: sorted(set(names) - set(installed[kind]))
                for kind, names in self.expected_packages.items()}

    def _verify_packages(self) -> None:
        if not self.dry_run:
            missing = [p for names in self._missing_packages().values() for p in names]
            if missing:
                raise RuntimeError(f"Missing native packages: {', '.join(missing)}")

    def _intel_inventory(self):
        installed = self._installed(INTEL_BREW)
        leaves = self._command([str(INTEL_BREW), "leaves"]).splitlines()
        return {
            "intel_leaves": qualify_leaves(leaves, installed),
            "intel_casks": installed["--cask"],
            "intel_installed": installed,
            "intel_taps": sorted(self._command([str(INTEL_BREW), "tap"]).splitlines()),
        }

    def _verify_backups(self) -> None:
        if self.dry_run:
            return
        if not self.backups or any(p.is_symlink() or fingerprint(p) != value
                                   for p, value in self.backups.items()):
            raise RuntimeError("Backup missing or changed. Keeping Intel Homebrew.")

    def _step_backup(self, step: dict) -> Result:
        self._info(f"Backup folder: {self.backup_dir}")
        if self.dry_run:
            self._info("[DRY RUN] Save and verify Homebrew inventories, npm and shell files.")
            return Result.SUCCESS
        if not INTEL_BREW.is_file() or self._command([str(INTEL_BREW), "--prefix"]) != str(INTEL_BREW.parent.parent):
            raise RuntimeError("Intel Homebrew missing or unexpected prefix.")
        self.backup_dir.mkdir(mode=0o700)
        brewfile = self.backup_dir / "Brewfile.intel"
        self._command([str(INTEL_BREW), "bundle", "dump", f"--file={brewfile}"])
        if not brewfile.is_file() or brewfile.is_symlink() or not brewfile.read_bytes().strip():
            raise RuntimeError("No usable Brewfile was produced.")
        details = step["details"]
        self.intel_inventory = self._intel_inventory()
        for key, items in self.intel_inventory.items():
            if details.get(key) is not None and details[key] != items:
                raise RuntimeError(f"{key} inventory changed or incomplete. Review a new plan.")
            if isinstance(items, list):
                atomic_write(self.backup_dir / f"{key}.txt", ("\n".join(items) + "\n").encode())
        for name, data in (("intel_installed", self.intel_inventory["intel_installed"]),
                           ("exclusions", {k: details[k] for k in ("skip_formulae", "skip_casks")})):
            atomic_write(self.backup_dir / f"{name}.json", (json.dumps(data, indent=2) + "\n").encode())
        services = self._command([str(INTEL_BREW), "services", "list", "--json"])
        self._services(services)
        atomic_write(self.backup_dir / "intel_services.txt", (services + "\n").encode())
        if shutil.which("npm"):
            rc, npm, err = run_cmd(["npm", "list", "-g", "--depth=0"], timeout=90)
            atomic_write(self.backup_dir / "npm_globals.txt", (npm + "\n").encode())
            if rc:
                self._warn(f"Optional npm inventory incomplete (exit {rc}). Review npm_globals.status.txt.")
                diagnostic = f"Exit {rc}\n{err or 'npm unavailable or timed out'}\n"
                atomic_write(self.backup_dir / "npm_globals.status.txt", diagnostic.encode())
        for name in SHELL_NAMES:
            src = Path.home() / name
            if src.is_file():
                backup = self.backup_dir / (name + ".bak")
                original = src.read_bytes()
                atomic_write(backup, original, src)
                if backup.read_bytes() != original:
                    raise RuntimeError(f"Backup verification failed for {src}")
        self.backups = {p: fingerprint(p) for p in self.backup_dir.iterdir()}
        atomic_write(self.backup_dir / "SHA256SUMS", "".join(
            f"{digest(p.read_bytes())}  {p.name}\n" for p in self.backups).encode())
        sums = self.backup_dir / "SHA256SUMS"
        self.backups[sums] = fingerprint(sums)
        self._verify_backups()
        self._ok("Verified backup files. Local databases require separate backups.")
        return Result.SUCCESS

    def _step_install_arm_homebrew(self, step: dict) -> Result:
        if not ARM_BREW.is_file():
            if not self._confirm("Install native Apple Silicon Homebrew at /opt/homebrew?"):
                return Result.SKIPPED
            rc = self._download_and_run_script(HOMEBREW_INSTALL_URL, arch_flag="-arm64")
            if rc:
                raise RuntimeError(f"Homebrew installer exited with code {rc}.")
            self._check_native()
            if self.quarantine:
                self.quarantine.record_arm_homebrew_installed()
        self._check_native()
        return Result.SUCCESS

    def _step_reinstall_homebrew_packages(self, step: dict) -> Result:
        details = step["details"]
        self.expected_packages = {"--formula": details.get("install_formulae", []),
                                  "--cask": details.get("install_casks", [])}
        if not all(valid_package(p) for group in self.expected_packages.values() for p in group):
            raise ValueError("Invalid Homebrew package identifier")
        missing = self._missing_packages()
        if not any(missing.values()):
            self._info("All requested packages are already installed in native Homebrew.")
            return Result.SATISFIED
        for kind, names in missing.items():
            if names:
                label = "Planned" if self.dry_run else "Missing"
                self._info(f"{label} {kind[2:]} packages: {', '.join(names)}")
        if not self._confirm("Install only the missing packages into native Homebrew?"):
            return Result.SKIPPED
        env = os.environ.copy()
        env["PATH"] = f"/opt/homebrew/bin:/opt/homebrew/sbin:{env.get('PATH', '')}"
        # User already confirmed the batch install above; suppress Homebrew 5.x's
        # per-formula interactive ask prompt and redundant auto-updates mid-batch.
        env.setdefault("HOMEBREW_NO_ASK", "1")
        env.setdefault("HOMEBREW_NO_AUTO_UPDATE", "1")
        required = {p.rsplit("/", 1)[0] for group in missing.values() for p in group if "/" in p}
        if required:
            present = set() if self.dry_run else set(self._command([str(ARM_BREW), "tap"]).splitlines())
            for tap in sorted(required - present):
                if not self._confirm(f"Trust and add the default source for tap {tap}? "
                                     "For custom remotes decline and configure it manually."):
                    return Result.SKIPPED
                if self._run_interactive([str(ARM_BREW), "tap", tap], env=env):
                    raise RuntimeError(f"Could not add {tap}. Check the source in Brewfile.intel.")
            if not self.dry_run and not required.issubset(self._command([str(ARM_BREW), "tap"]).splitlines()):
                raise RuntimeError("A required tap is missing after setup.")
        failed = []
        for kind, packages in missing.items():
            for package in packages:
                rc = self._run_interactive([str(ARM_BREW), "install", kind, package], env=env)
                if rc:
                    failed.append(package)
        if not self.dry_run:
            remaining = self._missing_packages()
            for kind, names in missing.items():
                failed.extend(p for p in remaining[kind] if p not in failed)
                confirmed = sorted(set(names) - set(remaining[kind]) - set(failed))
                if confirmed and self.quarantine:
                    self.quarantine.record_arm_packages_installed(
                        confirmed if kind == "--formula" else [], confirmed if kind == "--cask" else [])
        if failed:
            if not self.dry_run:
                atomic_write(self.backup_dir / "failed_installs.txt", ("\n".join(failed) + "\n").encode())
            raise RuntimeError(f"Failed or missing installs: {', '.join(failed)}. Retry to install only "
                               "missing packages, or explicitly review --skip-formula / --skip-cask.")
        return Result.SUCCESS

    _INTEL_SHELLENV_RE = re.compile(
        r'^(?P<indent>[ \t]*)eval[ \t]+(?P<q>"?)\$\(/usr/local/bin/brew[ \t]+shellenv'
        r'(?P<sh>[ \t]+(?:zsh|bash|sh))?\)(?P=q)(?P<tail>[ \t]*(?:#.*)?)$',
        re.ASCII,
    )
    _NATIVE_SHELLENV_RE = re.compile(
        r'^[ \t]*eval[ \t]+(?P<q>"?)\$\(/opt/homebrew/bin/brew[ \t]+shellenv'
        r'(?:[ \t]+(?:zsh|bash|sh))?\)(?P=q)[ \t]*(?:#.*)?$',
        re.ASCII,
    )

    @staticmethod
    def _strip_shell_comment(line: str) -> str:
        in_sq = in_dq = escaped = False
        for idx, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and not in_sq:
                escaped = True
            elif ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq:
                return line[:idx]
        return line

    @classmethod
    def _update_shell_depth(cls, line: str, depth: int) -> Tuple[int, int]:
        """Return (depth_for_this_line, depth_after_this_line) for simple shell blocks."""
        code = cls._strip_shell_comment(line).strip()
        if not code:
            return depth, depth
        tokens = re.findall(r"(?:^|[;&|() \t])(if|case|for|while|until|elif|else|fi|esac|done)(?=$|[;&|() \t])", code)
        opens = sum(1 for t in tokens if t in ("if", "case", "for", "while", "until"))
        closes = sum(1 for t in tokens if t in ("fi", "esac", "done"))
        if re.search(r"(?:^|[ \t;])\{[ \t]*$", code):
            opens += 1
        if re.search(r"^[ \t]*\}(?:[ \t;]|$)", code):
            closes += 1
        # Single-line guarded statements like `if ...; then ...; fi` or `[ -x ... ] && eval ...`
        is_inline_guard = (
            opens > 0
            or bool(re.search(r"(&&|\|\|)", code))
            or code.startswith(("elif ", "else", "then"))
        )
        effective_depth = depth + (1 if is_inline_guard and depth == 0 else 0)
        new_depth = max(0, depth + opens - closes)
        return effective_depth, new_depth

    def _shell_line(self, line: str, file: Path, number: int, depth: int = 0) -> str:
        m_env = self._INTEL_SHELLENV_RE.match(line.rstrip("\r\n"))
        if m_env:
            if depth == 0:
                return line.replace("/usr/local/bin/brew", "/opt/homebrew/bin/brew", 1)
            warning = f"Review {file}:{number} manually. Conditional Intel Homebrew guard references /usr/local/bin/brew shellenv."
            self.path_warnings.append(warning)
            self._warn(warning)
            return line
        refs = intel_path_references(line)
        if not refs:
            return line
        match = re.fullmatch(
            r'(?:export[ \t]+)?PATH=(?P<quote>"?)(?P<old>/usr/local/opt/'
            r'(?P<name>[A-Za-z0-9_][\w@.+-]*)/(?P<bin>s?bin)):\$(?:PATH|\{PATH\})(?P=quote)',
            line.strip(), re.ASCII)
        planned = {p.split("/")[-1] for p in self.expected_packages.get("--formula", [])}
        if match and match["name"] in planned and depth == 0:
            prefix = ARM_BREW.parent.parent
            dest = prefix / "opt" / match["name"] / match["bin"]
            cellar = prefix / "Cellar" / match["name"]
            if dest.is_dir() and cellar in dest.resolve().parents:
                self.opt_targets[dest] = dest.resolve()
                return line.replace(match["old"], "/opt/homebrew" + match["old"][len("/usr/local"):])
        warning = f"Review {file}:{number} manually. PATH references {', '.join(refs)}."
        self.path_warnings.append(warning)
        self._warn(warning)
        return line

    @classmethod
    def _extract_heredocs(cls, line: str) -> Tuple[List[Tuple[str, bool, bool]], bool]:
        """Extract POSIX here-document specs `(delimiter, strip_tabs, quoted)` from one line.

        Skips comments, quoted strings, escapes, here-strings (`<<<`), and arithmetic
        `((...))`. Returns `(specs, ambiguous)`.
        """
        specs: List[Tuple[str, bool, bool]] = []
        n = len(line)
        i = 0
        in_sq = in_dq = escaped = False
        arith_depth = 0
        while i < n:
            ch = line[i]
            if escaped:
                escaped = False
                i += 1
                continue
            if ch == "\\" and not in_sq:
                escaped = True
                i += 1
                continue
            if ch == "'" and not in_dq:
                in_sq = not in_sq
                i += 1
                continue
            if ch == '"' and not in_sq:
                in_dq = not in_dq
                i += 1
                continue
            if in_sq or in_dq:
                i += 1
                continue
            if ch == "#" and (i == 0 or line[i - 1] in " \t;|&()<>"):
                break
            if line[i:i + 2] == "((":
                arith_depth += 1
                i += 2
                continue
            if line[i:i + 2] == "))" and arith_depth > 0:
                arith_depth -= 1
                i += 2
                continue
            if arith_depth == 0 and line[i:i + 2] == "<<":
                if line[i:i + 3] == "<<<":
                    i += 3
                    continue
                i += 2
                strip_tabs = False
                if i < n and line[i] == "-":
                    strip_tabs = True
                    i += 1
                while i < n and line[i] in " \t":
                    i += 1
                delim_chars: List[str] = []
                quoted = False
                while i < n and line[i] not in " \t\r\n;|&<>()#":
                    c = line[i]
                    if c == "'":
                        quoted = True
                        i += 1
                        start = i
                        while i < n and line[i] != "'":
                            i += 1
                        if i >= n:
                            return specs, True
                        delim_chars.append(line[start:i])
                        i += 1
                    elif c == '"':
                        quoted = True
                        i += 1
                        closed = False
                        while i < n:
                            if line[i] == "\\" and i + 1 < n and line[i + 1] in ('"', "\\", "$", "`"):
                                delim_chars.append(line[i + 1])
                                i += 2
                                continue
                            if line[i] == '"':
                                closed = True
                                i += 1
                                break
                            delim_chars.append(line[i])
                            i += 1
                        if not closed:
                            return specs, True
                    elif c == "\\":
                        quoted = True
                        if i + 1 >= n or line[i + 1] in "\r\n":
                            return specs, True
                        delim_chars.append(line[i + 1])
                        i += 2
                    else:
                        delim_chars.append(c)
                        i += 1
                delim = "".join(delim_chars)
                if not delim:
                    return specs, True
                specs.append((delim, strip_tabs, quoted))
                continue
            i += 1
        return specs, False

    def _shell_state(self, path: Path) -> tuple:
        if path.is_symlink() and not path.exists():
            return ("dangling_symlink", os.readlink(path))
        dest = shell_destination(path)
        return dest, digest(dest.read_bytes()) if dest.exists() else None

    def _step_update_shell_configs(self, step: dict) -> Result:
        self._verify_backups()
        self._verify_packages()
        native = 'eval "$(/opt/homebrew/bin/brew shellenv)"'
        result = Result.SUCCESS
        for name in SHELL_NAMES:
            target = Path.home() / name
            if target.is_symlink() and not target.exists():
                link_target = os.readlink(target)
                if name == ".zprofile":
                    raise ValueError(
                        f"Required shell profile {target} is a broken symlink (-> {link_target}). "
                        f"Fix or replace {target} before retrying."
                    )
                self.shell_updates[target] = ("dangling_symlink", link_target)
                self._warn(f"Skipping broken shell symlink: {target}")
                continue
            try:
                state = self._shell_state(target)
            except (OSError, ValueError) as exc:
                if name not in (".zprofile", ".bash_profile") and target.is_file():
                    try:
                        raw_check = target.read_bytes()
                    except OSError:
                        raise exc
                    if b"/usr/local" not in raw_check:
                        self.shell_updates[target] = ("unmodified_protected", digest(raw_check))
                        self._warn(f"Skipping unmodified shell file ({exc}): {target}")
                        continue
                raise
            if state[0] == "dangling_symlink":
                if name == ".zprofile":
                    raise ValueError(
                        f"Required shell profile {target} is a broken symlink (-> {state[1]}). "
                        f"Fix or replace {target} before retrying."
                    )
                self.shell_updates[target] = state
                self._warn(f"Skipping broken shell symlink: {target}")
                continue
            self.shell_updates[target] = state
            dest, before = state
            if name != ".zprofile" and before is None:
                continue
            original = dest.read_bytes() if dest.exists() else b""
            decoded = original.decode("utf-8", errors="surrogateescape")
            lines = decoded.splitlines(keepends=True)
            out_lines = []
            has_top_level_native = False
            depth = 0
            heredocs: List[Tuple[str, bool, bool]] = []
            for n, line in enumerate(lines, 1):
                if heredocs:
                    out_lines.append(line)
                    delim, strip_tabs, quoted = heredocs[0]
                    candidate = line.rstrip("\r\n")
                    if strip_tabs:
                        candidate = candidate.lstrip("\t")
                    if candidate == delim:
                        heredocs.pop(0)
                    elif not quoted and ("/usr/local/bin/brew" in line or "/usr/local/opt/" in line) and (
                        "$(" in line or "`" in line
                    ):
                        warning = (
                            f"Review {target}:{n} manually. Unquoted here-document references "
                            "/usr/local inside command substitution."
                        )
                        self.path_warnings.append(warning)
                        self._warn(warning)
                    continue
                line_heredocs, ambiguous = self._extract_heredocs(line)
                if ambiguous:
                    warning = f"Review {target}:{n} manually. Ambiguous here-document syntax."
                    self.path_warnings.append(warning)
                    self._warn(warning)
                    out_lines.append(line)
                    continue
                eff_depth, next_depth = self._update_shell_depth(line, depth)
                new_line = self._shell_line(line, target, n, eff_depth)
                if eff_depth == 0 and self._NATIVE_SHELLENV_RE.match(new_line.rstrip("\r\n")):
                    has_top_level_native = True
                out_lines.append(new_line)
                depth = next_depth
                if line_heredocs:
                    heredocs.extend(line_heredocs)
            if heredocs:
                warning = f"Review {target} manually. Unclosed here-document ({heredocs[0][0]})."
                self.path_warnings.append(warning)
                self._warn(warning)
                if name in (".zprofile", ".bash_profile") and not has_top_level_native:
                    raise ValueError(
                        f"Unclosed here-document ({heredocs[0][0]}) in {target}. "
                        "Fix manually before updating shell config."
                    )
            updated = "".join(out_lines)
            if name in (".zprofile", ".bash_profile") and not has_top_level_native:
                updated += f"\n# Apple Silicon Homebrew\n{native}\n"
            content = updated.encode("utf-8", errors="surrogateescape")
            if content == original:
                continue
            safe_old = [l.encode("utf-8", "surrogateescape").decode("utf-8", "replace") for l in lines]
            safe_new = [l.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
                        for l in updated.splitlines(keepends=True)]
            for line in difflib.unified_diff(safe_old, safe_new,
                                             fromfile=f"~/{name}", tofile=f"~/{name} (proposed)", n=0):
                print(line.rstrip("\n"))
            if not self._confirm(f"Apply this change to ~/{name}?"):
                result = Result.SKIPPED
                continue
            if self.dry_run:
                self._info(f"[DRY RUN] Update {target}")
                continue
            if self._shell_state(target) != (dest, before):
                raise RuntimeError(f"{target} changed during review.")
            if self.quarantine:
                self.quarantine.record_shell_change(target, content)
            if self._shell_state(target) != (dest, before):
                raise RuntimeError(f"{target} changed during backup.")
            atomic_write(dest, content, dest if dest.exists() else None)
            self.shell_updates[target] = (dest, digest(content))
            if self._shell_state(target) != self.shell_updates[target]:
                raise RuntimeError(f"Shell update verification failed: {target}")
        return result

    def _step_migrate_vagrant(self, step: dict) -> Result:
        root, link = map(Path, VAGRANT_PATHS)
        if not root.exists() and not link.is_symlink():
            return Result.SKIPPED

        def check_original():
            exe = link.resolve(strict=True)
            if (root.is_symlink() or not link.is_symlink() or root not in exe.parents
                    or not exe.is_file() or not any(
                        Path(b.get("resolved") or b["path"]) == exe and b.get("file_version") == file_version(exe)
                        for b in step["details"]["binaries"])):
                raise RuntimeError("Vagrant changed since inspection. Review manually.")
            return file_version(root), file_version(link)

        original = check_original()
        print("1) Replace Intel Vagrant with native Vagrant   2) Remove only   3) Skip")
        try:
            choice = "1" if self.dry_run else input("Choose [1/2/3] (default 3): ").strip()
        except EOFError:
            choice = "3"
        if choice not in ("1", "2"):
            return Result.SKIPPED
        if choice == "1":
            self._check_native()
        verb = "Quarantine" if self.quarantine else "Permanently remove"
        if not self._confirm(f"{verb} {root} and {link} with sudo if required?"):
            return Result.SKIPPED
        if check_original() != original:
            raise RuntimeError("Vagrant changed during confirmation. Review manually.")
        if self.quarantine:
            if not self.dry_run and any(
                not os.access(p.parent, os.W_OK | os.X_OK) for p in (root, link)
            ):
                if ensure_sudo(self._run_interactive):
                    raise RuntimeError("Could not acquire sudo before quarantining Intel Vagrant.")
            self.quarantine.quarantine_vagrant()
        else:
            for path in (link, root):
                if not self._remove_or_quarantine(path, True, "Intel Vagrant"):
                    return Result.FAILED
        if not self.quarantine and self._run_interactive(["/usr/bin/sudo", "/usr/sbin/pkgutil",
                                                           "--forget", "com.vagrant.vagrant"]):
            return Result.FAILED
        if choice == "1":
            env = os.environ.copy()
            env["PATH"] = f"/opt/homebrew/bin:/opt/homebrew/sbin:{env.get('PATH', '')}"
            env.setdefault("HOMEBREW_NO_ASK", "1")
            env.setdefault("HOMEBREW_NO_AUTO_UPDATE", "1")
            for args in (["tap", "hashicorp/tap"], ["install", "hashicorp/tap/hashicorp-vagrant"]):
                if self._run_interactive([str(ARM_BREW)] + args, env=env):
                    return Result.FAILED
            if not self.dry_run:
                installed = self._installed(ARM_BREW)
                if not any("hashicorp/tap/hashicorp-vagrant" in names for names in installed.values()):
                    raise RuntimeError("Could not verify the Vagrant installation.")
                if self.quarantine:
                    self.quarantine.record_vagrant_replacement()
                    self._warn("Rollback will preserve a replacement at the same path. "
                               "Remove the replacement separately before restoring the old files.")
        return Result.SUCCESS

    @staticmethod
    def _services(raw: str) -> list:
        rows = json.loads(raw)
        if not isinstance(rows, list) or not all(
                isinstance(row, dict) and isinstance(row.get("name"), str)
                and isinstance(row.get("status"), str) for row in rows):
            raise RuntimeError("Unrecognized Homebrew service inventory.")
        return [row["name"] for row in rows if row.get("running") or row.get("loaded")
                or row["status"] not in ("none", "stopped")]

    def _step_uninstall_intel_homebrew(self, step: dict) -> Result:
        self._warn("Test your tools in a new terminal first. You can safely decline this step.")
        for path in step["details"].get("data_dirs", []):
            self._warn(f"Back up local data separately before continuing: {path}")
        verb = "quarantine" if self.quarantine else "permanently uninstall"
        for kind in ("skip_formulae", "skip_casks"):
            skipped = step["details"].get(kind, {})
            if skipped and not self._confirm(f"Retire Intel Homebrew without verifying replacements for "
                                             f"{', '.join(skipped)}?"):
                return Result.SKIPPED
        if self.path_warnings and not self._confirm("Have you checked the remaining Intel PATH references?"):
            return Result.SKIPPED
        if not self._confirm("Have you tested your replacement tools and backed up local data?"):
            return Result.SKIPPED
        if not self._confirm(f"Stop Intel services and {verb} Intel Homebrew? Services need manual restart."):
            return Result.SKIPPED
        self._verify_backups()
        self._verify_packages()
        if not self.dry_run:
            if any(self._shell_state(p) != value for p, value in self.shell_updates.items()
                   if value[0] != "unmodified_protected") or any(
                p.is_file() and digest(p.read_bytes()) != value[1]
                for p, value in self.shell_updates.items() if value[0] == "unmodified_protected"
            ) or not INTEL_BREW.is_file():
                raise RuntimeError("Intel Homebrew or shell state changed. Review before removal.")
            if any(not path.is_dir() or path.resolve() != expected for path, expected in self.opt_targets.items()):
                raise RuntimeError("A native opt directory changed after shell review.")
            needs_sudo = False
            if self.quarantine:
                self._info("Checking access to Homebrew files before stopping services.")
                needs_sudo = self.quarantine.preflight_intel_homebrew(INTEL_BREW.parent.parent)
                repo = INTEL_BREW.parent.parent / "Homebrew"
                if (not INTEL_BREW.is_symlink() or repo.is_symlink()
                        or repo.resolve() not in INTEL_BREW.resolve().parents
                        or repo.stat().st_dev != self.quarantine.session_dir.stat().st_dev):
                    raise RuntimeError("Expected a Homebrew-managed link and same-volume quarantine.")
            if self._intel_inventory() != self.intel_inventory:
                raise RuntimeError("Package inventory or taps changed since backup.")
            if needs_sudo:
                self._info("Checking sudo access to move Homebrew directories out of root-owned /usr/local.")
                if ensure_sudo(self._run_interactive):
                    raise RuntimeError("Could not acquire sudo before moving Intel Homebrew. Keeping Intel Homebrew.")
            self.services_touched = True
        if self._run_interactive([str(INTEL_BREW), "services", "stop", "--all"]):
            raise RuntimeError("Service stop failed. Keeping Intel Homebrew.")
        if not self.dry_run:
            pending = self._services(self._command([str(INTEL_BREW), "services", "list", "--json"]))
            if pending:
                raise RuntimeError(f"Could not verify stopped services: {', '.join(pending)}. Keeping Intel Homebrew.")
        if self.quarantine:
            if self.dry_run:
                self._info("[DRY RUN] Quarantine Intel Homebrew directories and managed symlinks.")
                return Result.SUCCESS
            self._info("Hashing and verifying Intel Homebrew. Large installations can take time.")
            ok, summary = self.quarantine.quarantine_intel_homebrew()
            if not ok:
                return Result.FAILED
            self._info(f"Moved {len(summary['moved_dirs'])} directories and {summary['symlink_count']} links.")
        else:
            env = os.environ.copy()
            env["PATH"] = f"/usr/local/bin:{env.get('PATH', '')}"
            if self._download_and_run_script(HOMEBREW_UNINSTALL_URL, "-arm64", ["--path=/usr/local"], env):
                return Result.FAILED
        if not self.dry_run and (INTEL_BREW.exists() or INTEL_BREW.is_symlink()):
            raise RuntimeError("Intel Homebrew entry point remains. Check the session.")
        return Result.SUCCESS

    def _step_cleanup_leftovers(self, step: dict) -> Result:
        result = Result.SKIPPED
        for item in step["details"]["items"]:
            path = Path(item["path"])
            if not path.exists():
                continue
            if item["requires_sudo"] or path.is_symlink() or (Path.home() / "Library") not in path.resolve().parents:
                raise ValueError(f"Review unexpected cleanup target manually: {path}")
            self._info(item["reason"])
            if self._confirm(f"{item['action']}: {path} including its contents?"):
                if (path.is_symlink() or path.resolve() != path
                        or item.get("file_version") != file_version(path)):
                    raise RuntimeError(f"Cleanup target changed since inspection: {path}")
                expected_sha = item.get("sha256")
                if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
                    raise RuntimeError(
                        f"Missing content fingerprint from inspection for {path}; "
                        "re-run inspection for a fresh review before removing it."
                    )
                snapshot = None
                if not self.dry_run:
                    snapshot = _snapshot_source(path)
                    if snapshot["sha256"] != expected_sha:
                        raise RuntimeError(f"Cleanup target contents changed since inspection: {path}")
                if self.quarantine is not None and not self.dry_run:
                    ok = self.quarantine._quarantine(
                        [path], "quarantined_path", item["reason"], False,
                        snapshots={path: snapshot}, verify_before_move=True,
                    )
                    if ok:
                        self._ok(f"Quarantined for rollback: {path}")
                    else:
                        self._err(f"Failed to quarantine: {path}")
                        return Result.FAILED
                elif not self._remove_or_quarantine(path, False, item["reason"]):
                    return Result.FAILED
                result = Result.SUCCESS
        return result
