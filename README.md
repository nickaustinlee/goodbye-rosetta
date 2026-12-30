![Goodbye Rosetta — Apple Silicon Migration Buddy](assets/social-preview.png)

# Goodbye Rosetta — Apple Silicon Migration Buddy (`goodbye-rosetta`)

[![CI Tests](https://github.com/nickaustinlee/goodbye-rosetta/actions/workflows/tests.yml/badge.svg)](https://github.com/nickaustinlee/goodbye-rosetta/actions/workflows/tests.yml)
[![macOS Apple Silicon](https://img.shields.io/badge/macOS-Apple%20Silicon%20(arm64)-000000?logo=apple&logoColor=white)](#requirements)
[![Python 3.9+ Zero Dependencies](https://img.shields.io/badge/python-3.9%2B%20(zero%20dependencies)-3776AB?logo=python&logoColor=white)](#quick-start)
[![Live Tested on AWS M1 Mac](https://img.shields.io/badge/live%20tested-AWS%20M1%20Mac%20mini%20(17%2F17%20PASS)-brightgreen)](TESTING.md)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**The developer-friendly Apple Silicon Migration Buddy for Apple's upcoming Rosetta 2 deprecation — turning an error-prone, hours-long developer migration on Mac into a few safe, reversible CLI commands.**

Apple is phasing out general-purpose **Rosetta 2** support in **macOS 28** (with macOS 27 as the final full grace period). While Apple's built-in *Intel-based Apps* list only surfaces basic GUI `.app` bundles, developers usually have a much deeper Intel footprint hiding underneath — **Intel Homebrew (`/usr/local`)**, shell `PATH` overrides, `node`/`python`/Vagrant/Conda/`pyenv` toolchains, Universal apps inheriting Rosetta from an Intel parent process, `LaunchAgents`, and legacy plugins.

**Goodbye Rosetta** gives you a Terraform-style **`plan` → `apply` → `cleanup` → `rollback` → `verify`** workflow with **zero third-party dependencies** (runs on Apple's built-in `/usr/bin/python3`) and **rollback quarantine enabled by default**.

---

## Development & Testing Disclosure

In the interest of upfront transparency: **Goodbye Rosetta was built using adversarial AI development under human direction and review.** Because a migration tool touches `/usr/local`, shell startup files, and developer toolchains, we didn't ship first-draft AI code or rely solely on mocked unit tests — we spent hours aggressively testing, breaking, and revising it on real hardware:

- **Adversarial multi-AI red-teaming:** Multiple AI models independently reviewed, red-teamed, and tried to break each other's patches — filing, reproducing, and fixing **34+ edge cases and security/recovery bugs** across quarantine integrity, rollback conflict handling, shell parsing, and bundle inspection, with automated regression tests for every fix.
- **Hours of live Cloud Mac testing:** The tool was iterated and verified over hours of live runs on a disposable **Apple M1 Mac mini (AWS EC2 `mac2.metal`, macOS 26.7.4)** via a **17-stage hardware integration battery** (real Rosetta 2, Intel & ARM64 Homebrew, root-owned `/usr/local`, `sudo`, Vagrant, Git packfiles, conflict recovery, and guided cleanup), alongside **139 isolated unit/fault-injection tests** and **16 offline lab tests**.
- **Production Mac migration:** The finished build was validated interactively by a human to **successfully migrate a real production MacBook Pro (Apple M4 Pro)** off Rosetta-dependent software — migrating 137 Intel Homebrew formulae, 20,911 symlinks, and 21+ GB of legacy runtimes and Intel leftovers.

See **[TESTING.md](TESTING.md)** for full test methods, live results, and the real-world bugs caught during testing. As with any system-level tool, always preview with `./goodbye-rosetta plan` and `--dry-run`, keep independent backups of important databases and projects, and leave rollback quarantine enabled (the default) until you've verified your setup.

---

## Requirements

- **macOS on Apple Silicon (`arm64`)** for `apply` (`plan` also works read-only on Intel Macs)
- **Python 3.9+** — uses Apple's built-in `/usr/bin/python3` (zero `pip` packages required, and won't break when Intel Homebrew Python is removed)
- A **native Apple Silicon Terminal** (not opened with *"Open using Rosetta"*) when running `apply`

---

## Quick Start

### Zero-install (recommended)

```bash
git clone https://github.com/nickaustinlee/goodbye-rosetta.git
cd goodbye-rosetta

# Read-only inspection + migration plan (makes ZERO changes to your Mac)
./goodbye-rosetta plan
```

### Or install as a CLI command

```bash
git clone https://github.com/nickaustinlee/goodbye-rosetta.git
cd goodbye-rosetta
/usr/bin/python3 -m pip install --user -e .
goodbye-rosetta plan
```

*(Runs directly on Apple's built-in `/usr/bin/python3` — zero third-party packages required.)*

---

## What It Looks Like

```text
$ ./goodbye-rosetta plan
Goodbye Rosetta — Readiness Inspection & Migration Plan
Read-only scan completed in 4.12s

=== 1. System Overview ===
  Chip / Model : Apple M4 Pro (arm64)
  macOS        : 26.6.2
  Rosetta 2    : Installed

=== 2. Inspection Findings ===
  Native main binaries (/Applications & ~/Applications) : 24 Apple Silicon + 51 Universal = 75 apps
  Intel-Only in /Applications                : 0 app(s)
  Running Under Rosetta Right Now            : 5 binary group(s)
  Intel Homebrew (/usr/local)                : DETECTED (137 formulae, 30 leaves, 3 casks)
  Native Homebrew (/opt/homebrew)            : Not installed

=== 4. Programmatic Migration Plan (Automated by `apply`) ===
  1. Back up Intel Homebrew state, global npm list & shell configs
  2. Install native Apple Silicon Homebrew (/opt/homebrew)
  3. Install 30 formulae & 2 cask(s) natively in /opt/homebrew
  4. Update shell startup files to prefer /opt/homebrew over /usr/local
  5. Quarantine legacy Intel Homebrew (/usr/local) for rollback [extra confirmation]

$ ./goodbye-rosetta verify --baseline ~/mb-before.json
Goodbye Rosetta — Before vs. After Verification
  Baseline Lift : SIGNIFICANT (score: 12)
  Current Lift  : LOW (score: 2)
  Resolved      : Intel Homebrew (137 formulae, 3 cask(s)), Intel Support Helpers (3),
                  Archived or Runtime Apps (19), Standalone Intel CLI Tools (1),
                  Intel Language Runtimes (3)
```

---

## Recommended Two-Pass Migration Playbook

Every step prompts `[y/N]` and keeps a verified rollback quarantine in `~/.goodbye-rosetta/quarantine/` by default:

```bash
# 0. If `plan` warns about local databases (e.g. /usr/local/var/mysql or postgresql@*),
#    back them up separately first (quarantine never deletes them, but always keep a dump):
#    mysqldump --all-databases > ~/mysql-backup.sql

# 1. Inspect your Mac and save a before-migration baseline
./goodbye-rosetta plan
./goodbye-rosetta plan --json ~/mb-before.json

# 2. Preview every step & shell diff with zero side effects
./goodbye-rosetta apply --dry-run

# 3. Pass 1: Install /opt/homebrew, reinstall leaves/casks natively, and update shell configs.
#    -> Answer N when asked to quarantine/retire /usr/local so Intel stays intact while you test.
./goodbye-rosetta apply

# 4. Open a BRAND-NEW Terminal window and confirm native tools work
which brew node python3
file "$(which node)" "$(which python3)"

# 5. Pass 2: Re-run apply once you're happy with native tools.
#    -> Already-installed packages are automatically marked `already_satisfied`.
#    -> Answer y to quarantine /usr/local (fully reversible via `rollback`).
./goodbye-rosetta apply

# 6. Optional: sweep up remaining user-owned Intel leftovers (old Conda/pyenv, Intel apps/helpers)
./goodbye-rosetta cleanup --dry-run
./goodbye-rosetta cleanup

# 7. Restart IDEs/apps (or reboot), then verify what was resolved against your baseline
./goodbye-rosetta verify --baseline ~/mb-before.json

# 8. Days or weeks later, reclaim disk space once you no longer need rollback
./goodbye-rosetta rollback list
./goodbye-rosetta rollback delete --dry-run
./goodbye-rosetta rollback delete
```

---

## What It Checks

Every binary is inspected with a pure-Python **Mach-O header parser** (thin & Universal 32/64-bit, no Xcode CLT required):

| Area | What Goodbye Rosetta Inspects |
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
./goodbye-rosetta plan                                       # Full terminal report + plan
./goodbye-rosetta plan --verbose                             # Show all safe apps, brew leaves & archive bundles
./goodbye-rosetta plan --fast                                # Skip slower disk-wide system_profiler scan
./goodbye-rosetta plan --json ~/mb-before.json               # Save baseline snapshot for `verify --baseline`
./goodbye-rosetta plan --markdown report.md --redact-home    # Shareable Markdown report (~ instead of /Users/<you>)
./goodbye-rosetta plan --skip-formula foo --skip-cask bar    # Exclude specific packages from the plan
./goodbye-rosetta plan --save-script migrate.sh              # Export standalone Bash launcher with bundled Python
```

### `apply` — Interactive migration (rollback ON by default)
Saves a SHA-256-verified backup to `~/goodbye-rosetta-backup-<session>/`, gates every step on its prerequisites (a failed backup, package install, or service stop blocks `/usr/local` removal), previews unified shell diffs, and quarantines removed items using atomic same-volume moves.

```bash
./goodbye-rosetta apply --dry-run                            # Preview with zero disk or command side effects
./goodbye-rosetta apply                                      # Interactive migration with rollback quarantine ON
./goodbye-rosetta apply --skip-formula foo --skip-cask bar   # Omit specific formulae/casks intentionally
./goodbye-rosetta apply --quarantine-dir /path/on/same/vol   # Custom quarantine root (same volume)
./goodbye-rosetta apply --no-rollback                        # Permanent mode (USE AT YOUR OWN RISK; also -no-rollback)
```

### `cleanup` — Guided zero-sudo leftover cleanup
Works anytime (before or after `apply`, even without Intel Homebrew). Shows disk size, modified/last-used date, and exact path for every remaining Intel leftover across three buckets:
1. **User-owned leftovers** (unused Intel `.app` bundles, `~/Library/Application Support` helpers, user-owned runtimes like `~/anaconda2` or `~/.pyenv/versions/...`) — individually confirmed (`[y/N]`, default **No**), verified for drift, and moved into the same v2 SHA-256 rollback quarantine with **zero `sudo`**.
2. **Shared / admin-owned leftovers** (`/Users/Shared/...`, `/opt/...`) — never removed with `sudo`; optionally revealed in Finder (`open -R`) so you can safely drag to Trash yourself.
3. **Vendor-managed & non-blocking items** (Adobe/Microsoft helpers, Parallels helpers, Steam legacy games, Apple kexts) — explicitly skipped so you don't accidentally break working software.

```bash
./goodbye-rosetta cleanup --dry-run                          # Preview all leftovers, sizes, warnings & Finder reveals
./goodbye-rosetta cleanup                                    # Interactive walkthrough (quarantine ON, zero sudo)
./goodbye-rosetta cleanup --fast                             # Skip disk-wide system_profiler scan
```

Cleanup hashes eligible files and directories during review, including in dry runs. Large runtimes can take time to read. If a selected item changes before confirmation, cleanup stops before moving the batch. Run cleanup again to review the new contents. A failed Finder request returns a nonzero exit code and leaves any verified quarantine available for rollback.

### `rollback` — Verify, restore, or delete quarantines
Uses v2 checksummed manifests (`~/.goodbye-rosetta/quarantine/`), refuses to overwrite post-migration shell edits or new files, and verifies SHA-256 hashes before and after restore.

```bash
./goodbye-rosetta rollback list                              # List sessions, state & disk usage
./goodbye-rosetta rollback verify                            # Read-only SHA-256 check of latest session
./goodbye-rosetta rollback --dry-run                         # Preview exact files/dirs to restore
./goodbye-rosetta rollback                                   # Restore latest session (prompts [y/N])
./goodbye-rosetta rollback --session SESSION_ID              # Restore a specific session (multi-pass: newest first)
./goodbye-rosetta rollback delete --dry-run                  # Preview permanent deletion
./goodbye-rosetta rollback delete                            # Permanently delete latest quarantine
./goodbye-rosetta rollback delete --all                      # Permanently delete all verified sessions
./goodbye-rosetta rollback delete --session ID --sudo-vagrant  # Delete root-owned /opt/vagrant quarantine
```

### `verify` — Track before/after progress
Compares Intel blockers against your baseline while flagging any scanner coverage gaps as `unknown` (exit `2`) instead of falsely marking them resolved.

```bash
./goodbye-rosetta verify --baseline ~/mb-before.json
./goodbye-rosetta verify --baseline ~/mb-before.json --verbose
./goodbye-rosetta verify --baseline ~/mb-before.json --json ~/mb-diff.json
```

---

## Tested on Real Apple Silicon Hardware

We didn't want to trust mocked unit tests with people's `/usr/local` or shell configs, so we built a disposable AWS EC2 Mac testing harness and tested the full lifecycle on a real **Apple M1 Mac mini (`mac2.metal`, macOS 26.7.4)**:

- **139 / 139** local unit & fault-injection tests passing (also automated on `macos-latest` via GitHub Actions)
- **17 / 17** live hardware integration stages passing on AWS EC2 Apple M1 Mac mini (127s end-to-end)
- **4 real-world production bugs** caught and fixed across live cloud testing & real-Mac dogfooding (root-owned `/usr/local` quarantine/rollback, Homebrew 5.x `--describe` removal, `NOPASSWD` sudo preflight, and Homebrew 5.x interactive Ask mode / `Ctrl+C` handling)
- **34+ edge cases & hardening fixes** resolved through multi-AI adversarial red-teaming and code review

Read the full breakdown, stage-by-stage results, safety boundaries, and reproduction steps in **[TESTING.md](TESTING.md)** (and see **[SECURITY.md](SECURITY.md)**, **[CHANGELOG.md](CHANGELOG.md)**, and **[FINDINGS.md](FINDINGS.md)**).

---

## Disclaimer

Goodbye Rosetta is free, open-source software licensed under the [Apache License 2.0](LICENSE) and is provided **"AS IS"**, without warranty of any kind, express or implied. **You use this software at your own risk.**

Although the author verified this tool across automated regression tests, a live AWS EC2 Mac mini (M1), and a real-world MacBook Pro (M4 Pro) migration, every macOS environment is unique (custom Homebrew taps, shell configurations, permissions, local databases, and third-party software). Before making any changes to your machine, you are strongly encouraged to:

- **Audit the source code** (`src/goodbye_rosetta/` — zero third-party dependencies, plain Python standard library).
- **Back up your Mac independently** (Time Machine, database dumps, and important projects) before running destructive steps or deleting rollback quarantines.
- **Preview first** with `./goodbye-rosetta plan`, `./goodbye-rosetta apply --dry-run`, and `./goodbye-rosetta cleanup --dry-run`, and keep rollback quarantine enabled until you've confirmed everything works.

---

## FAQ & Troubleshooting

<details>
<summary><strong>A formula or cask failed to install during <code>apply</code> — what now?</strong></summary>

`apply` logs failed names to `~/goodbye-rosetta-backup-<session>/failed_installs.txt` and automatically blocks `/usr/local` removal. Fix the issue and re-run `./goodbye-rosetta apply` (it installs only missing items), or exclude unneeded packages explicitly with `--skip-formula <name>` / `--skip-cask <name>`.
</details>

<details>
<summary><strong><code>apply</code> refused because my terminal is running under Rosetta</strong></summary>

Installing Homebrew under Rosetta would reinstall Intel Homebrew into `/usr/local`. Select your Terminal app in Finder → `Cmd+I` → uncheck **"Open using Rosetta"**, reopen Terminal, verify `uname -m` prints `arm64`, and re-run `./goodbye-rosetta apply`.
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

Run `./goodbye-rosetta rollback list` and restore sessions **newest first** (first the Intel Homebrew quarantine session, then the earlier shell-config session):
```bash
./goodbye-rosetta rollback --dry-run --session <NEWEST_ID>
./goodbye-rosetta rollback --session <NEWEST_ID>
./goodbye-rosetta rollback --session <EARLIER_ID>
```
</details>

---

## Project Layout

```text
goodbye-rosetta/
├── goodbye-rosetta              # Zero-install launcher (Apple /usr/bin/python3)
├── src/goodbye_rosetta/         # Zero-dependency Python package (Mach-O, audit, plan, apply, cleanup, rollback)
├── tests/                       # 139 isolated unit & fault-injection tests
├── integration-tests/           # 17-stage live macOS battery (disposable EC2 Mac guest)
├── infrastructure/aws-mac/      # Optional CDK watchdog & disposable AWS EC2 Mac harness
├── TESTING.md                   # Test methodology, live M1 Mac mini results & safety limits
├── SECURITY.md                  # Safety invariants, privacy guarantees & vulnerability reporting
├── CHANGELOG.md                 # Release notes & live hardware findings
├── FINDINGS.md                  # Historical security & recovery review
└── CONTRIBUTING.md              # Local testing & PR guidelines
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
