# Changelog

All notable changes and bugfixes for `mac-migration-buddy` (including findings from live macOS 26.7.4 EC2 Mac testing).

## [Unreleased]

### Core Tool (`src/mac_migration_buddy/`)
- **Rollback preservation by default:** `migration-buddy apply` now quarantines deleted items, shell snapshots, and Intel Homebrew by default; opt out explicitly with `--no-rollback` / `-no-rollback`. Added `migration-buddy rollback`, `migration-buddy rollback verify`, `migration-buddy rollback list`, and `migration-buddy rollback delete [--all]`.
- **v2 recovery journal & prerequisite gating:** Atomic checksummed `manifest.json` (`~/.migration-buddy/quarantine`, mode `0700`), `flock` session locks, Darwin `renamex_np(..., RENAME_EXCL)` same-volume renames, SHA-256 tree fingerprinting, conflict-preserving rollback, and explicit `Result` (`SUCCESS` / `SATISFIED` / `SKIPPED` / `BLOCKED` / `FAILED`) step enforcement.
- **Fixed renamed & untapped Homebrew Cellar handling (`audit.py`, `utils.py`, `planner.py`):** Older Intel Homebrew installs frequently contain renamed formulae (e.g., `sdl2` on disk matching `sdl2-compat` via `aliases` / `oldnames` / `old_tokens`) and orphaned directories from removed taps. Previously this marked `homebrew` coverage as `partial` and blocked `apply`. Now aliases/oldnames resolve cleanly, and orphaned Cellar/Caskroom directories surface as narrow warnings + Manual Review steps.
- **Fixed macOS `/var` symlink handling in `tests/test_quarantine.py`:** Resolved `Path(self.tmp.name).resolve()` so tests pass cleanly under macOS's default `/var/folders/...` `TMPDIR` (where `/var` symlinks to `/private/var`).
- **Scoped scan warnings & coverage tracking:** Expected per-path `PermissionError`s (e.g., TCC-protected folders in `/Library/Application Support`) and vanished PIDs record narrow warnings without poisoning unrelated categories during `verify --baseline`.
- **Unified Bash export (`--save-script`):** Exported scripts now bundle the Python engine in a quoted heredoc so they share the exact same re-scan, confirmation, and rollback rules as the CLI.

### Disposable AWS Mac Integration Lab (`infrastructure/aws-mac/`, `integration-tests/`)
- **Configurable EC2 Mac model (default `mac2` / Apple M1, ~$16.26/24h):** Parameterized `HostModel` (`mac2`, `mac2-m2`, `mac-m4`, `mac2-m2pro`, `mac-m4pro`) across CDK stack, `ModelBudget` alert mapping, Watchdog Lambda, `lab.py`, and guest runner.
- **Expanded 13-stage `battery` suite & hands-off `lab.py auto`:** Added real-macOS tests for Universal `.app` + embedded Intel `LoginItem`, forced-Rosetta `LSArchitecturePriority`, User `LaunchAgent`, live `P_TRANSLATED` + parent-chain inheritance, untapped Cellar dir, `--save-script --dry-run` + `--skip-formula`, full `~/Library/Frameworks` plugin `apply` → `rollback` → `rollback delete` lifecycle, post-migration `~/.zshrc` edit conflict preservation, and `brew services list --json`.
- **Live Cloud Mac Run 1 fix (`integration-tests/run.py`):** Modern Homebrew `install.sh` now blocks fresh `x86_64` installations (*"Homebrew on macOS is only supported on Apple Silicon processors!"*). Switched fixture bootstrap to Homebrew's manual `git clone` layout under `/usr/local/Homebrew` to reproduce a migrated Intel prefix.
- **Live Cloud Mac Run 2 fix (`integration-tests/run.py`):** After Intel Homebrew successfully poured `portable-ruby-4.0.10` and fetched `packages.tahoe.jws.json`, `brew install` failed because `/usr/local/libexec` wasn't writable by `ec2-user`. Updated fixture setup to pre-create and `chown` the full standard Homebrew prefix directory set (`libexec`, `Frameworks`, `share/man`, `share/zsh/site-functions`, `lib/pkgconfig`, etc.) idempotently.
