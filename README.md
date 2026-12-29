# Mac Migration Buddy (`migration-buddy`)

[![macOS Apple Silicon](https://img.shields.io/badge/macOS-Apple%20Silicon%20(arm64)-000000?logo=apple&logoColor=white)](#requirements)
[![Python 3.9+ Zero Dependencies](https://img.shields.io/badge/python-3.9%2B%20(zero%20dependencies)-3776AB?logo=python&logoColor=white)](#quick-start)
[![Live Tested on AWS M1 Mac](https://img.shields.io/badge/live%20tested-AWS%20M1%20Mac%20mini%20(17%2F17%20PASS)-brightgreen)](TESTING.md)
[![Unit Tests](https://img.shields.io/badge/unit%20tests-99%20core%20%2B%2016%20lab%20PASS-brightgreen)](TESTING.md)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**The developer-friendly migration buddy for Apple's upcoming Rosetta 2 deprecation — turning an error-prone, hours-long developer migration on Mac into a few safe, reversible CLI commands.**

Apple is phasing out general-purpose **Rosetta 2** support in **macOS 28** (with macOS 27 as the final full grace period). While Apple's built-in *Intel-based Apps* list only surfaces basic GUI `.app` bundles, developers usually have a much deeper Intel footprint hiding underneath — **Intel Homebrew (`/usr/local`)**, shell `PATH` overrides, `node`/`python`/Vagrant/Conda/`pyenv` toolchains, Universal apps inheriting Rosetta from an Intel parent process, `LaunchAgents`, and legacy plugins.

`migration-buddy` gives you a Terraform-style **`plan` → `apply` → `cleanup` → `rollback` → `verify`** workflow with **zero third-party dependencies** (runs on Apple's built-in `/usr/bin/python3`) and **rollback quarantine enabled by default**.

> **Tested on real Apple Silicon hardware:** In addition to **99 isolated unit/fault-injection tests** and **16 offline lab tests**, `migration-buddy` passed a **17-stage live hardware integration suite on a cloud-hosted Apple M1 Mac mini (AWS EC2 `mac2.metal`, macOS 26.7.4)** — verifying real `root:wheel` `/usr/local` Intel Homebrew migration, byte-identical SHA-256 rollback, guided zero-sudo leftover cleanup, live kernel Rosetta process tracking, root-owned `/opt/vagrant` recovery, and local database protection.
> See **[TESTING.md](TESTING.md)** for full test methods, live results, and the real-world bugs caught during cloud testing.

---

## Requirements

- **macOS on Apple Silicon (`arm64`)** for `apply` (`plan` also works read-only on Intel Macs)
- **Python 3.9+** — uses Apple's built-in `/usr/bin/python3` (zero `pip` packages required, and won't break when Intel Homebrew Python is removed)
- A **native Apple Silicon Terminal** (not opened with *"Open using Rosetta"*) when running `apply`

---

## Quick Start

### Zero-install (recommended)

```bash
git clone https://github.com/nickaustinlee/mac-migration-buddy.git
cd mac-migration-buddy

# Read-only inspection + migration plan (makes ZERO changes to your Mac)
./migration-buddy plan
```

### Or install as a CLI command

```bash
git clone https://github.com/nickaustinlee/mac-migration-buddy.git
cd mac-migration-buddy
/usr/bin/python3 -m pip install --user -e .
migration-buddy plan
```

---

## Recommended Two-Pass Migration Playbook

Every step prompts `[y/N]` and keeps a verified rollback quarantine in `~/.migration-buddy/quarantine/` by default:

```bash
# 0. If `plan` warns about local databases (e.g. /usr/local/var/mysql or postgresql@*),
#    back them up separately first (quarantine never deletes them, but always keep a dump):
#    mysqldump --all-databases > ~/mysql-backup.sql

# 1. Inspect your Mac and save a before-migration baseline
./migration-buddy plan
./migration-buddy plan --json ~/mb-before.json

# 2. Preview every step & shell diff with zero side effects
./migration-buddy apply --dry-run

# 3. Pass 1: Install /opt/homebrew, reinstall leaves/casks natively, and update shell configs.
#    -> Answer N when asked to quarantine/retire /usr/local so Intel stays intact while you test.
./migration-buddy apply

# 4. Open a BRAND-NEW Terminal window and confirm native tools work
which brew node python3
file "$(which node)" "$(which python3)"

# 5. Pass 2: Re-run apply once you're happy with native tools.
#    -> Already-installed packages are automatically marked `already_satisfied`.
#    -> Answer y to quarantine /usr/local (fully reversible via `rollback`).
./migration-buddy apply

# 6. Optional: sweep up remaining user-owned Intel leftovers (old Conda/pyenv, Intel apps/helpers)
./migration-buddy cleanup --dry-run
./migration-buddy cleanup

# 7. Restart IDEs/apps, then verify what was resolved against your baseline
./migration-buddy verify --baseline ~/mb-before.json

# 8. Days or weeks later, reclaim disk space once you no longer need rollback
./migration-buddy rollback list
./migration-buddy rollback delete --dry-run
./migration-buddy rollback delete
```

---

## What It Checks

Every binary is inspected with a pure-Python **Mach-O header parser** (thin & Universal 32/64-bit, no Xcode CLT required):

| Area | What `migration-buddy` Inspects |
| :--- | :--- |
| **Homebrew & CLI Toolchains** | Intel (`/usr/local`) vs. native (`/opt/homebrew`), top-level `brew leaves` (handling renamed aliases & orphaned untapped Cellar dirs), casks, keg-only `/usr/local/opt/*` PATH refs, local DB dirs (`/usr/local/var/mysql*`, `postgres*`, `mariadb*`, `mongodb*`, `redis*`), MacPorts, Vagrant, Anaconda/Miniconda/`pyenv`/`nvm`/`fnm`/`rbenv`/`rustup`, and standalone CLI binaries |
| **Live Rosetta Processes** | Running processes with Darwin's `P_TRANSLATED` flag via `libproc.proc_pidpath` (**never reads CLI args or secrets**), including tracing the Intel ancestor when a Universal app inherits Rosetta |
| **Apps & Embedded Helpers** | `/Applications`, `~/Applications`, disk-wide `.app` bundles (`system_profiler` + Spotlight last-used dates), iOS/iPadOS wrappers, Steam games, and embedded Intel `LoginItems`/`Helpers` inside native apps |
| **Forced-Rosetta Apps** | Universal apps set to *"Open using Rosetta"* in Finder (`LaunchServices`) or `Info.plist` `LSArchitecturePriority` |
| **Services, Plugins & Drivers** | `LaunchAgents`, `LaunchDaemons`, AU/VST/VST3/HAL audio plugins, printer/scanner drivers, PreferencePanes, QuickLook/Spotlight plugins, Frameworks, JVMs, and legacy kexts |

---

## Commands

### `plan` — Read-only audit & migration plan
Separates **Programmatic Steps** (`apply`), **User-Only Steps** (vendor updates, app rebuilds, DB migration), and **Non-Blocking Items** (legacy Steam games, Apple's factory `HighPoint*.kext`).

```bash
./migration-buddy plan                                       # Full terminal report + plan
./migration-buddy plan --verbose                             # Show all safe apps, brew leaves & archive bundles
./migration-buddy plan --fast                                # Skip slower disk-wide system_profiler scan
./migration-buddy plan --json ~/mb-before.json               # Save baseline snapshot for `verify --baseline`
./migration-buddy plan --markdown report.md --redact-home    # Shareable Markdown report (~ instead of /Users/<you>)
./migration-buddy plan --skip-formula foo --skip-cask bar    # Exclude specific packages from the plan
./migration-buddy plan --save-script migrate.sh              # Export standalone Bash launcher with bundled Python
```

### `apply` — Interactive migration (rollback ON by default)
Saves a SHA-256-verified backup to `~/migration-buddy-backup-<session>/`, gates every step on its prerequisites (a failed backup, package install, or service stop blocks `/usr/local` removal), previews unified shell diffs, and quarantines removed items using atomic same-volume moves.

```bash
./migration-buddy apply --dry-run                            # Preview with zero disk or command side effects
./migration-buddy apply                                      # Interactive migration with rollback quarantine ON
./migration-buddy apply --skip-formula foo --skip-cask bar   # Omit specific formulae/casks intentionally
./migration-buddy apply --quarantine-dir /path/on/same/vol   # Custom quarantine root (same volume)
./migration-buddy apply --no-rollback                        # Permanent mode (USE AT YOUR OWN RISK; also -no-rollback)
```

### `cleanup` — Guided zero-sudo leftover cleanup
Works anytime (before or after `apply`, even without Intel Homebrew). Shows disk size, modified/last-used date, and exact path for every remaining Intel leftover across three buckets:
1. **User-owned leftovers** (unused Intel `.app` bundles, `~/Library/Application Support` helpers, user-owned runtimes like `~/anaconda2` or `~/.pyenv/versions/...`) — individually confirmed (`[y/N]`, default **No**), verified for drift, and moved into the same v2 SHA-256 rollback quarantine with **zero `sudo`**.
2. **Shared / admin-owned leftovers** (`/Users/Shared/...`, `/opt/...`) — never removed with `sudo`; optionally revealed in Finder (`open -R`) so you can safely drag to Trash yourself.
3. **Vendor-managed & non-blocking items** (Adobe/Microsoft helpers, Parallels helpers, Steam legacy games, Apple kexts) — explicitly skipped so you don't accidentally break working software.

```bash
./migration-buddy cleanup --dry-run                          # Preview all leftovers, sizes, warnings & Finder reveals
./migration-buddy cleanup                                    # Interactive walkthrough (quarantine ON, zero sudo)
./migration-buddy cleanup --fast                             # Skip disk-wide system_profiler scan
```

### `rollback` — Verify, restore, or delete quarantines
Uses v2 checksummed manifests (`~/.migration-buddy/quarantine/`), refuses to overwrite post-migration shell edits or new files, and verifies SHA-256 hashes before and after restore.

```bash
./migration-buddy rollback list                              # List sessions, state & disk usage
./migration-buddy rollback verify                            # Read-only SHA-256 check of latest session
./migration-buddy rollback --dry-run                         # Preview exact files/dirs to restore
./migration-buddy rollback                                   # Restore latest session (prompts [y/N])
./migration-buddy rollback --session SESSION_ID              # Restore a specific session (multi-pass: newest first)
./migration-buddy rollback delete --dry-run                  # Preview permanent deletion
./migration-buddy rollback delete                            # Permanently delete latest quarantine
./migration-buddy rollback delete --all                      # Permanently delete all verified sessions
./migration-buddy rollback delete --session ID --sudo-vagrant  # Delete root-owned /opt/vagrant quarantine
```

### `verify` — Track before/after progress
Compares Intel blockers against your baseline while flagging any scanner coverage gaps as `unknown` (exit `2`) instead of falsely marking them resolved.

```bash
./migration-buddy verify --baseline ~/mb-before.json
./migration-buddy verify --baseline ~/mb-before.json --verbose
./migration-buddy verify --baseline ~/mb-before.json --json ~/mb-diff.json
```

---

## Tested on Real Apple Silicon Hardware

We didn't want to trust mocked unit tests with people's `/usr/local` or shell configs, so we built a disposable AWS EC2 Mac testing harness and tested the full lifecycle on a real **Apple M1 Mac mini (`mac2.metal`, macOS 26.7.4)**:

- **99 / 99** local unit & fault-injection tests passing (also automated on `macos-latest` via GitHub Actions)
- **17 / 17** live hardware integration stages passing on AWS EC2 Apple M1 Mac mini (126s end-to-end)
- **4 real-world production bugs** caught and fixed across live cloud testing & real-Mac dogfooding (root-owned `/usr/local` quarantine/rollback, Homebrew 5.x `--describe` removal, `NOPASSWD` sudo preflight, and Homebrew 5.x interactive Ask mode / `Ctrl+C` handling)

Read the full breakdown, stage-by-stage results, safety boundaries, and reproduction steps in **[TESTING.md](TESTING.md)** (and see **[CHANGELOG.md](CHANGELOG.md)** & **[FINDINGS.md](FINDINGS.md)** for full history).

---

## FAQ & Troubleshooting

<details>
<summary><strong>A formula or cask failed to install during <code>apply</code> — what now?</strong></summary>

`apply` logs failed names to `~/migration-buddy-backup-<session>/failed_installs.txt` and automatically blocks `/usr/local` removal. Fix the issue and re-run `./migration-buddy apply` (it installs only missing items), or exclude unneeded packages explicitly with `--skip-formula <name>` / `--skip-cask <name>`.
</details>

<details>
<summary><strong><code>apply</code> refused because my terminal is running under Rosetta</strong></summary>

Installing Homebrew under Rosetta would reinstall Intel Homebrew into `/usr/local`. Select your Terminal app in Finder → `Cmd+I` → uncheck **"Open using Rosetta"**, reopen Terminal, verify `uname -m` prints `arm64`, and re-run `./migration-buddy apply`.
</details>

<details>
<summary><strong>Why does <code>apply</code> ask for <code>sudo</code> before quarantining <code>/usr/local</code>?</strong></summary>

On modern macOS (SIP), `/usr/local` itself is owned by `root:wheel` (`0755`), while its Homebrew subdirectories are user-owned. Moving `/usr/local/Homebrew`, `/usr/local/Cellar`, and `/usr/local/Caskroom` out of `/usr/local` (and restoring them on rollback) uses scoped `sudo /bin/mv -n`. Symlinks, `/usr/local/var/homebrew`, and later `rollback delete` run completely unprivileged.
</details>

<details>
<summary><strong>Will this delete my local MySQL or PostgreSQL databases?</strong></summary>

No. Local data directories under `/usr/local/var` (`mysql*`, `mariadb*`, `postgres*`, `mongodb*`, `redis*`) are flagged with backup warnings and are never moved or deleted by Homebrew quarantine. Still, always take a database dump before migrating data to `/opt/homebrew/var/`.
</details>

<details>
<summary><strong>Why do <code>HighPointIOP.kext</code> and <code>HighPointRR.kext</code> appear in my scan?</strong></summary>

They are factory-shipped Apple legacy kernel extensions in `/Library/Extensions` (present even on fresh Apple Silicon macOS 26 installs), inactive on Apple Silicon, and listed under **Non-Blocking / Safe-to-Ignore Items**.
</details>

<details>
<summary><strong>How do I undo a two-pass migration?</strong></summary>

Run `./migration-buddy rollback list` and restore sessions **newest first** (first the Intel Homebrew quarantine session, then the earlier shell-config session):
```bash
./migration-buddy rollback --dry-run --session <NEWEST_ID>
./migration-buddy rollback --session <NEWEST_ID>
./migration-buddy rollback --session <EARLIER_ID>
```
</details>

---

## Project Layout

```text
mac-migration-buddy/
├── migration-buddy              # Zero-install launcher (Apple /usr/bin/python3)
├── src/mac_migration_buddy/     # Zero-dependency Python package (Mach-O, audit, plan, apply, cleanup, rollback)
├── tests/                       # 99 isolated unit & fault-injection tests
├── integration-tests/           # 17-stage live macOS battery (disposable EC2 Mac guest)
├── infrastructure/aws-mac/      # Optional CDK watchdog & disposable AWS EC2 Mac harness
├── TESTING.md                   # Test methodology, live M1 Mac mini results & safety limits
├── CHANGELOG.md                 # Bugfixes & live hardware findings
├── FINDINGS.md                  # Historical security & recovery review
└── CONTRIBUTING.md              # Local testing & PR guidelines
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
