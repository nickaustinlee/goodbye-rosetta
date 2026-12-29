# Mac Migration Buddy (`migration-buddy`)

[![macOS Apple Silicon](https://img.shields.io/badge/macOS-Apple%20Silicon%20(arm64)-000000?logo=apple&logoColor=white)](#requirements)
[![Python 3.9+ Zero Dependencies](https://img.shields.io/badge/python-3.9%2B%20(zero%20dependencies)-3776AB?logo=python&logoColor=white)](#quick-start)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-90%20unit%20%2B%2016%20live%20macOS%20stages-brightgreen)](#validation--testing)

**Assess your Apple Silicon Mac for Intel (`x86_64`) / Rosetta 2 dependencies and safely migrate to native ARM64 software with a Terraform-style `plan` → `apply` → `rollback` → `verify` workflow.**

Apple is phasing out general-purpose **Rosetta 2** support in **macOS 28** (following macOS 26 warnings and macOS 27 as the final full Rosetta 2 grace period). While macOS's built-in *System Information* view lists basic Intel GUI apps, it misses the biggest hidden Intel traps — especially **Intel Homebrew (`/usr/local`)**, Universal apps forced into Rosetta or inheriting Rosetta from an Intel parent process, embedded Intel `LoginItems`/helpers, `LaunchAgents`/`LaunchDaemons`, printer/audio plugins, standalone CLI binaries, and legacy Python/Node/Ruby runtimes.

`migration-buddy` runs with **zero third-party dependencies** using Apple's built-in `/usr/bin/python3` (so it keeps working even while you replace Intel Homebrew Python), keeps **file-level rollback quarantine enabled by default**, and separates what can be automated safely from what needs manual review.

---

## Contents

- [Requirements](#requirements)
- [Quick Start](#quick-start)
- [Recommended Migration Playbook](#recommended-migration-playbook)
- [What It Inspects](#what-it-inspects)
- [Command Reference](#command-reference)
  - [`plan`](#migration-buddy-plan)
  - [`apply`](#migration-buddy-apply)
  - [`rollback`](#migration-buddy-rollback)
  - [`verify`](#migration-buddy-verify)
- [Safety & Recovery Architecture](#safety--recovery-architecture)
- [FAQ & Troubleshooting](#faq--troubleshooting)
- [Validation & Testing](#validation--testing)
- [Project Layout](#project-layout)
- [License](#license)

---

## Requirements

- **macOS on Apple Silicon (`arm64`)** for `apply` (`plan` also runs read-only on Intel Macs for pre-migration assessment)
- **Python 3.9+** — Apple's built-in `/usr/bin/python3` works out of the box with **zero external packages**
- A **native Apple Silicon Terminal** (not launched with *"Open using Rosetta"*) when running `apply`

---

## Quick Start

### Option 1: Zero-install (recommended)

The `./migration-buddy` launcher runs directly via `/usr/bin/python3`, so it has no dependency on Homebrew Python:

```bash
git clone https://github.com/nickaustinlee/mac-migration-buddy.git
cd mac-migration-buddy

# 1. Read-only inspection + migration plan (makes ZERO changes)
./migration-buddy plan
```

### Option 2: Install as a CLI command

```bash
git clone https://github.com/nickaustinlee/mac-migration-buddy.git
cd mac-migration-buddy
/usr/bin/python3 -m pip install --user -e .
migration-buddy plan
```

*(Using `/usr/bin/python3` ensures the installed command doesn't break when `/usr/local` Intel Homebrew is quarantined later.)*

---

## Recommended Migration Playbook

The safest way to migrate a real Mac is a **two-pass staged workflow** so you can verify native tools in a fresh terminal before retiring Intel Homebrew:

```bash
# Step 0: If `plan` warns about local databases (e.g. /usr/local/var/mysql or postgres),
#         back them up separately before starting:
#         mysqldump --all-databases > ~/mysql-backup.sql

# Step 1: Review the full read-only plan & save a baseline snapshot
./migration-buddy plan
./migration-buddy plan --json ~/mb-before.json

# Step 2: Dry-run preview (makes ZERO changes and runs ZERO external commands)
./migration-buddy apply --dry-run

# Step 3 (Pass 1): Install native /opt/homebrew, reinstall packages, and update shell configs
#   -> When prompted "Have you tested your replacement tools..." / "Stop Intel services and
#      quarantine Intel Homebrew?", answer N to keep /usr/local intact for now.
./migration-buddy apply

# Step 4: Open a BRAND-NEW Terminal window and verify your native environment
which brew node python3
file "$(which node)" "$(which python3)"

# Step 5 (Pass 2): Once your tools work natively, re-run apply to quarantine /usr/local
#   -> Already-installed packages are automatically marked `already_satisfied`.
#   -> Answer y to quarantine /usr/local (reversible via `rollback`!).
./migration-buddy apply

# Step 6: Restart your IDEs/apps, then compare against your baseline
./migration-buddy verify --baseline ~/mb-before.json

# Step 7 (Days/weeks later, once you're completely satisfied): reclaim disk space
./migration-buddy rollback list
./migration-buddy rollback delete --dry-run
./migration-buddy rollback delete
```

---

## What It Inspects

Every binary is parsed with a pure-Python **Mach-O header parser** (thin & Universal 32/64-bit, distinguishing Mach-O fat headers from Java `.class` files — no Xcode Command Line Tools required):

| Category | What `migration-buddy` Checks |
| :--- | :--- |
| **Desktop & Disk-Wide Apps** | `/Applications`, `~/Applications`, iOS/iPadOS `Wrapper/*.app`, Steam shortcuts & games, `/Library/Application Support`, and disk-wide `.app` bundles via `system_profiler` (with Spotlight last-used dates) |
| **Embedded Intel Helpers** | `Contents/Library/LoginItems` and `Contents/Helpers` inside Universal & Apple Silicon `.app` bundles |
| **Forced-Rosetta Universal Apps** | Universal apps set to *"Open using Rosetta"* in Finder (`LaunchServices`) or `Info.plist` `LSArchitecturePriority` |
| **Live Rosetta Processes** | Running processes with Darwin's `P_TRANSLATED` flag via `libproc.proc_pidpath` (**never reads CLI arguments or secrets**), including tracing the Intel ancestor when a Universal app inherits Rosetta |
| **Background Services** | `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons` |
| **Plugins, Drivers & Frameworks** | Audio plugins (AU/VST/VST3/HAL), printer & scanner drivers, PreferencePanes, QuickLook, Spotlight, Screen Savers, Input Methods, Frameworks, JVMs, and legacy kexts |
| **Homebrew & CLI Toolchains** | Intel Homebrew (`/usr/local`) vs Apple Silicon (`/opt/homebrew`), top-level `brew leaves` (handling renamed aliases & orphaned untapped Cellar dirs), casks, keg-only `/usr/local/opt/*` PATH entries, local DB data dirs (`/usr/local/var/mysql`, `postgres`, etc.), MacPorts, Anaconda/Miniconda/pyenv/nvm/fnm/rbenv/rustup, Vagrant, and standalone CLI binaries |

---

## Command Reference

### `migration-buddy plan`

Runs a read-only inspection and prints an effort estimate plus three clear sections:
1. **Programmatic Migration Steps** — what `migration-buddy apply` can execute interactively with confirmations and rollback quarantine.
2. **User-Only Migration Steps** — items requiring vendor updates, app rebuilds, database migrations, or manual decisions.
3. **Non-Blocking / Safe-to-Ignore Items** — legacy Steam games covered by Apple's legacy-game Rosetta exception and inactive factory kexts (such as `HighPointIOP.kext` / `HighPointRR.kext`).

```bash
./migration-buddy plan                                       # Terminal summary + plan
./migration-buddy plan --verbose                             # Show all safe apps, brew leaves & archive bundles
./migration-buddy plan --fast                                # Skip slower disk-wide system_profiler scan
./migration-buddy plan --json ~/mb-before.json               # Save baseline JSON for `verify --baseline`
./migration-buddy plan --markdown report.md --redact-home    # Privacy-safe Markdown report (~ instead of /Users/<you>)
./migration-buddy plan --skip-formula foo --skip-cask bar    # Preview plan excluding specific packages
./migration-buddy plan --save-script migrate.sh              # Export a standalone Bash launcher with bundled Python
```

> **About `--save-script`:** The exported script embeds a review copy of your plan and the full Python engine inside a quoted heredoc. Running `bash migrate.sh` (or `bash migrate.sh --dry-run`) re-scans your Mac via `/usr/bin/python3` and applies the exact same confirmations, prerequisites, and rollback rules as the CLI. Keep exported scripts private since they include local paths and package names.

---

### `migration-buddy apply`

Runs `plan`, asks `[y/N]` to begin, and then confirms each sensitive step interactively. **Rollback quarantine is enabled by default** in `~/.migration-buddy/quarantine/`.

```bash
./migration-buddy apply --dry-run                            # Preview every command & shell diff with zero side effects
./migration-buddy apply                                      # Interactive migration with rollback quarantine ON (default)
./migration-buddy apply --skip-formula foo --skip-cask bar   # Explicitly omit packages you don't want reinstalled
./migration-buddy apply --quarantine-dir /path/on/same/vol   # Custom quarantine directory (must be on the same volume)
./migration-buddy apply --no-rollback                        # Permanent mode (USE AT YOUR OWN RISK; also accepts -no-rollback)
```

**What `apply` does safely behind the scenes:**
- **Verified backup first:** Saves `Brewfile.intel`, leaves, casks, taps, service list, exclusions, optional `npm list -g`, shell `.bak` snapshots, and `SHA256SUMS` to `~/migration-buddy-backup-<session>/`, and re-verifies those hashes before editing shells or retiring Intel Homebrew.
- **Prerequisite gating:** Each step returns an explicit state (`success`, `already_satisfied`, `skipped`, `blocked`, `failed`). A failed backup, missing native Homebrew, failed package install, or active Intel service that fails to stop **blocks** Intel Homebrew removal and exits nonzero (`1`).
- **Targeted shell diffs:** Adds `eval "$(/opt/homebrew/bin/brew shellenv)"` to `~/.zprofile` (and `~/.bash_profile` if present), replaces exact `/usr/local/bin/brew shellenv` calls, and only rewrites simple `PATH="/usr/local/opt/<formula>/[s]bin:$PATH"` lines when `<formula>` is verified in `/opt/homebrew/Cellar`. Complex PATH expressions are flagged with file and line numbers for manual review.
- **Scoped `sudo` only where macOS requires it:** On modern macOS, `/usr/local` itself is `root:wheel 0755` while its Homebrew subdirectories are user-owned. `apply` verifies `sudo` *before* stopping Intel services, keeps all symlink moves and `/usr/local/var/homebrew` unprivileged, and scopes `sudo /bin/mv -n` strictly to the hardcoded top-level Intel Homebrew directories (`/usr/local/Homebrew`, `/usr/local/Cellar`, `/usr/local/Caskroom`) or `/opt/vagrant`.
- **Non-Homebrew data preserved:** Files outside Homebrew's managed directories and symlinks — including `/usr/local/var/mysql`, `/usr/local/var/postgres`, and third-party tools in `/usr/local/bin` — are never moved or deleted.

---

### `migration-buddy rollback`

Inspect, verify, restore, or permanently delete quarantine sessions saved in `~/.migration-buddy/quarantine/`.

```bash
./migration-buddy rollback list                              # List sessions, states, action counts & disk usage
./migration-buddy rollback verify                            # Read-only SHA-256 integrity check of latest session
./migration-buddy rollback --dry-run                         # Preview exact files & directories that would be restored
./migration-buddy rollback                                   # Restore latest session (prompts [y/N])
./migration-buddy rollback --session SESSION_ID              # Restore a specific session (for multi-pass migrations, restore newest first)
./migration-buddy rollback delete --dry-run                  # Preview permanent deletion of latest session
./migration-buddy rollback delete                            # Permanently delete latest quarantine session (prompts [y/N])
./migration-buddy rollback delete --all                      # Permanently delete all verified sessions (prompts [y/N])
```

**Conflict protection:** If you edited `~/.zshrc` after migrating or a new file now occupies a restored path, `rollback` **refuses to overwrite your new work**, keeps the original safely in quarantine, exits nonzero, and blocks `rollback delete` until the conflict is resolved.

**Vagrant root-owned purge:** Deleting an active quarantine containing root-owned `/opt/vagrant` contents requires naming the session explicitly with `--sudo-vagrant`:
```bash
./migration-buddy rollback delete --session SESSION_ID --sudo-vagrant --dry-run
./migration-buddy rollback delete --session SESSION_ID --sudo-vagrant
```

---

### `migration-buddy verify`

Re-scans your Mac and diffs resolved, remaining, new, and unknown items against a baseline JSON snapshot:

```bash
./migration-buddy verify --baseline ~/mb-before.json
./migration-buddy verify --baseline ~/mb-before.json --json ~/mb-diff.json
```

- Exit `0`: complete comparison (check remaining/new items in output).
- Exit `2`: incomplete coverage (for example, comparing a full baseline with `--fast` or a scanner error).
- Exit `1`: operational error (invalid or unreadable baseline).

---

## Safety & Recovery Architecture

1. **Atomic checksummed journals (v2):** Every session lives under a private `0700` directory in `~/.migration-buddy/quarantine/<session_id>/` protected by `flock` locks and a SHA-256-checksummed `manifest.json` written via atomic rename (`os.replace` + `fsync`).
2. **Same-volume atomic moves:** Moves use Darwin's `renamex_np(..., RENAME_EXCL)` (no copy-and-delete fallback), preserving exact inodes (`st_dev`, `st_ino`) and refusing cross-volume moves.
3. **Two-pass SHA-256 verification:** Trees (including relative symlinks, empty directories, permissions, ownership, and special-file metadata for FIFOs/sockets without opening them) are fingerprinted before the move and re-verified at session commit before any step transitions from `awaiting_verification` to `success`.
4. **Honest boundaries:** Rollback covers recorded files and shell configs. It intentionally leaves native `/opt/homebrew` packages installed, does not restart stopped background services, and does not dump/migrate database contents — always keep independent backups of local databases and important files.

---

## FAQ & Troubleshooting

<details>
<summary><strong>A formula or cask failed to install during <code>apply</code> — what should I do?</strong></summary>

`apply` writes the failed names to `~/migration-buddy-backup-<session>/failed_installs.txt` and automatically blocks Intel Homebrew removal so nothing breaks. You can:
- Fix the issue (e.g., move aside a conflicting app or install a tap manually) and re-run `./migration-buddy apply` — it will install **only the missing packages**, or
- Explicitly omit a deprecated/unneeded package on both `plan` and `apply`:
  ```bash
  ./migration-buddy apply --skip-formula old-tool --skip-cask old-app
  ```
</details>

<details>
<summary><strong><code>apply</code> refused because my terminal is running under Rosetta</strong></summary>

Installing Homebrew inside a translated (`x86_64`) terminal would reinstall Intel Homebrew into `/usr/local`. Open Terminal (or iTerm2/Warp), press `Cmd+I` in Finder to make sure **"Open using Rosetta"** is unchecked, restart the terminal, confirm `uname -m` prints `arm64`, and re-run `./migration-buddy apply`.
</details>

<details>
<summary><strong>Why did <code>apply</code> ask for my password (<code>sudo</code>) before quarantining <code>/usr/local</code>?</strong></summary>

On modern macOS (SIP), `/usr/local` itself is owned by `root:wheel` (`0755`), even though `/usr/local/Homebrew`, `/usr/local/Cellar`, and `/usr/local/Caskroom` are owned by your user. Moving those three directories out of `/usr/local` (and moving them back during `rollback`) requires `sudo /bin/mv -n`. Symlinks, `/usr/local/var/homebrew`, and later `rollback delete` run completely unprivileged.
</details>

<details>
<summary><strong>Will quarantining Intel Homebrew touch my local MySQL or PostgreSQL databases?</strong></summary>

No. Local data directories such as `/usr/local/var/mysql`, `/usr/local/var/postgres`, `/usr/local/var/mongodb`, and `/usr/local/var/db/redis` are explicitly flagged with a backup warning and are **never** moved or deleted by Homebrew quarantine. Still, always run `mysqldump` / `pg_dumpall` before migrating databases to `/opt/homebrew/var/...`.
</details>

<details>
<summary><strong>Why do <code>HighPointIOP.kext</code> and <code>HighPointRR.kext</code> show up in my scan?</strong></summary>

Those are factory-shipped legacy Intel kernel extensions included in macOS `/Library/Extensions` (confirmed even on fresh Apple Silicon macOS 26 images). They are inactive on Apple Silicon and listed under **Non-Blocking / Safe-to-Ignore Items**.
</details>

<details>
<summary><strong>How do I undo a staged (multi-pass) migration?</strong></summary>

Run `./migration-buddy rollback list`, then restore sessions **newest first** (for example, restore the Intel Homebrew quarantine session first, then restore the earlier shell-config session):
```bash
./migration-buddy rollback --dry-run --session <NEWEST_ID>
./migration-buddy rollback --session <NEWEST_ID>
./migration-buddy rollback --session <EARLIER_ID>
```
</details>

---

## Validation & Testing

`mac-migration-buddy` is verified at two levels:

1. **Isolated regression suite (90 unit tests + 16 lab tests):** Runs locally in <1s using temporary directories, synthetic Mach-O binaries, and fault-injection mocks (interrupted moves, corrupt trees, shell conflicts, lock contention, root-owned parents, Bash syntax validation):
   ```bash
   /usr/bin/python3 -B -m unittest discover -s tests -v
   ```
2. **Live Apple Silicon hardware battery (16/16 PASS on macOS 26.7.4 / Apple M1):** Executed on a disposable AWS EC2 Mac (`mac2.metal`, Build `25G429`) exercising real Rosetta 2, Intel Homebrew under `root:wheel 0755 /usr/local`, side-by-side `/opt/homebrew` installation, fresh login-shell checks, staged quarantine, `verify --baseline`, reverse-order byte-identical SHA-256 rollback, live kernel `P_TRANSLATED` + parent-chain tracing, Universal apps with Intel `LoginItems`, forced-Rosetta `LSArchitecturePriority`, User `LaunchAgents`, untapped Cellar dirs, `--save-script --dry-run`, user framework cleanup, `~/.zshrc` conflict refusal, root-owned `/opt/vagrant` quarantine/rollback/`--sudo-vagrant` purge, active `0444` git-pack `rollback delete`, and `/usr/local/var/mysql` exclusion.

See [CHANGELOG.md](CHANGELOG.md) for bugs caught and fixed during live hardware validation, [FINDINGS.md](FINDINGS.md) for the security/recovery review history, and [infrastructure/aws-mac/README.md](infrastructure/aws-mac/README.md) for the optional disposable AWS Mac test lab.

---

## Project Layout

```text
mac-migration-buddy/
├── migration-buddy              # Zero-install launcher (uses Apple's /usr/bin/python3)
├── pyproject.toml               # Package metadata (zero dependencies)
├── src/mac_migration_buddy/
│   ├── macho.py                 # Pure-Python Mach-O thin & Universal header parser
│   ├── audit.py                 # Read-only scanner, P_TRANSLATED tracker & before/after diff engine
│   ├── planner.py               # Programmatic vs. manual planner & bundled-Python Bash exporter
│   ├── quarantine.py            # v2 checksummed quarantine, atomic moves, conflict-safe rollback & purge
│   ├── executor.py              # Interactive `apply` orchestrator with prerequisite gating
│   ├── report.py                # Terminal & Markdown renderers
│   ├── cli.py                   # CLI entrypoint (`plan`, `apply`, `rollback`, `verify`)
│   └── utils.py                 # Subprocess, plist, Homebrew inventory & home-redaction helpers
├── tests/                       # 90 isolated unit & recovery fault-injection tests
├── integration-tests/           # 16-stage live macOS integration battery (disposable guest only)
└── infrastructure/aws-mac/      # Optional CDK watchdog & disposable EC2 Mac test harness
```

---

## License

MIT — see [LICENSE](LICENSE).
