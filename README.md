# Mac Migration Buddy (`migration-buddy`)

**Find Intel dependencies and plan a migration to native Apple Silicon software.**

Apple is phasing out general-purpose **Rosetta 2** support in **macOS 28** (after macOS 26 warnings and macOS 27 as the final full Rosetta 2 grace period). While macOS's built-in *Intel-Based Apps* list checks basic GUI apps, it misses the biggest hidden Intel traps — especially **Intel Homebrew (`/usr/local`)**, background processes inheriting Rosetta, LaunchAgents/LaunchDaemons, printer/audio plugins, standalone CLI tools, and legacy language runtimes.

`migration-buddy` follows a Terraform-style **`plan` → `apply` → `verify`** workflow with **file-level recovery** using **zero third-party dependencies** — just Apple's native Python 3.9+ standard library.

---

**Validation status** — The automated suite uses disposable directories and simulated commands. Validate live installation, service handling and recovery on a disposable Apple Silicon Mac before using `apply` on a primary machine.

## Quick Start (Zero Install)

```bash
git clone https://github.com/<your-username>/mac-migration-buddy.git
cd mac-migration-buddy

# 1. Read-only inspection + migration plan (makes ZERO changes)
./migration-buddy plan

# 2. Optional: save a baseline snapshot to track before/after progress
./migration-buddy plan --json before.json

# 3. Preview what apply would do (dry run; rollback quarantine is ON by default)
./migration-buddy apply --dry-run

# 4. Run interactively (quarantines removed items & Intel Homebrew for rollback by default)
./migration-buddy apply

# 5. Open a new Terminal window, then verify what was resolved
./migration-buddy verify --baseline before.json

# 6. Check file integrity and preview recovery without changing files
./migration-buddy rollback list
./migration-buddy rollback verify
./migration-buddy rollback --dry-run
```

Or install it as a global CLI command (using `pipx`, `uv`, or `pip`):

```bash
pip install -e .
migration-buddy plan
```

---

## What It Checks

Every binary is inspected using a pure-Python **Mach-O header parser** (thin & Universal 32/64-bit, no Xcode CLT required):

| Category | What `migration-buddy` Inspects |
| :--- | :--- |
| **Desktop & Disk-Wide Apps** | `/Applications`, `~/Applications`, iOS/iPadOS `Wrapper/*.app`, Steam shortcuts & games, `/Library/Application Support`, and disk-wide `.app` bundles via `system_profiler` (with Spotlight last-used dates) |
| **Forced-Rosetta Universal Apps** | Universal apps checked with Finder's *"Open using Rosetta"* (`LaunchServices`) or `Info.plist` `LSArchitecturePriority` |
| **Live Rosetta Processes** | Processes currently running under Rosetta 2 (`P_TRANSLATED`) via `libproc.proc_pidpath` (**never reads CLI arguments or secrets**) — including tracing Rosetta parent processes when a Universal app inherits Rosetta |
| **Background Services** | `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons` |
| **Plugins, Drivers & Frameworks** | Audio plugins (AU/VST/VST3/HAL), printer & scanner drivers, PreferencePanes, QuickLook, Spotlight, Screen Savers, Input Methods, Frameworks, JVMs, and legacy kexts |
| **Homebrew & CLI Toolchains** | Intel Homebrew (`/usr/local`) vs Apple Silicon (`/opt/homebrew`), top-level `brew leaves`, casks, keg-only `/usr/local/opt/*` PATH entries, local DB data dirs (`/usr/local/var/mysql`, `postgres`, etc.), MacPorts, Anaconda/Miniconda/pyenv/nvm/fnm/rbenv/rustup, and standalone CLI binaries |

> A native main executable can still depend on Intel helpers. Review embedded login items and helpers separately.

---

## Commands

### `migration-buddy plan`
Inspects your Mac and estimates migration effort. The plan separates three kinds of findings.
* **Programmatic Migration Steps** — what `migration-buddy apply` can automate safely for you (backups, installing `/opt/homebrew`, reinstalling leaves/casks natively, diff-previewed shell config updates, Vagrant migration, Intel Homebrew removal, optional leftover cleanup).
* **User-Only Migration Steps** — what requires human/vendor action (updating Intel desktop apps, unchecking *"Open using Rosetta"*, rebuilding custom apps, updating vendor drivers/plugins, restarting IDEs & recreating Python virtualenvs).
* **Non-Blocking / Safe-to-Ignore Items** — e.g., legacy Steam games covered by Apple's legacy-game Rosetta retention and inactive legacy kexts.

Useful flags:
```bash
migration-buddy plan --verbose                    # Include full safe app lists & all brew leaves
migration-buddy plan --json before.json           # Save structured JSON snapshot
migration-buddy plan --markdown report.md --redact-home  # Privacy-safe Markdown report (~ instead of /Users/<you>)
migration-buddy plan --save-script migrate.sh     # Export a standalone reviewable Bash script
```

Archive and Conda bundles are grouped by folder. Use `--verbose` to see the individual paths. Estimates use observed findings, with separate warnings for skipped entries and unavailable scanners. Check the reported PATH locations in a fresh terminal. The scanner reads the current process environment and does not run your startup files.

The exported script contains a review copy of the plan and a plain-text copy of the Python engine. It runs a fresh scan using `/usr/bin/python3`, shows the current plan, and uses the same confirmations and recovery rules as the CLI. The script accepts `--dry-run` and preserves the plan’s fast-scan and package exclusion options. Only exporting with `plan --no-rollback` selects permanent mode. Export requires a new filename. Keep the file private because the plan can contain local paths and package names.

### `migration-buddy apply`
The default is interactive and keeps a recovery journal. Previewing runs the inspection and prints proposed changes without executing migration commands.

```bash
migration-buddy apply --dry-run
migration-buddy apply
```

- The backup in `~/migration-buddy-backup-<session>/` includes the Brewfile, packages, taps, services, exclusions and shell snapshots. The executor creates `SHA256SUMS` and checks the backup before shell edits and removal. If npm returns an error, inspect `npm_globals.txt` and `npm_globals.status.txt` for partial output and diagnostics. Optional npm errors do not block Homebrew.
- The executor compares installed packages and their taps using [Homebrew’s JSON inventory](https://docs.brew.sh/Manpage#info-abv-options-formulacask-). It asks before adding a missing tap from its default source. For a private mirror, decline and configure the correct source separately. The check establishes reported package identity. Test the actual tools and casks separately.
- Failed prerequisites block dependent steps. Independent work can continue unless a move is unfinished. Failed or blocked work returns `1`. Before quarantine, the executor checks file access, asks to stop services and checks [Homebrew’s service list](https://docs.brew.sh/Manpage#services-subcommand) again. A failed stop or a service still reported active blocks removal.
- Review the diff for each shell change. Eligible edits include exact Homebrew initialization commands and simple PATH prepends such as `export PATH="/usr/local/opt/node@22/bin:$PATH"` when the corresponding native directory resolves into that formula’s Cellar. More complex assignments get file and line references for manual review.
- Old interpreter dates and isolated Intel apps inside archives trigger manual review. Optional cleanup is limited to individual older user plug-ins. Review the entire bundle before agreeing.
- **Test your tools in a new terminal and back up databases separately.** You can decline Intel removal. The tool records service inventory but does not restart stopped services or migrate database contents.
- `--no-rollback` disables the recovery journal and can permanently uninstall Intel Homebrew or delete Vagrant. It does not disable prerequisite checks.

### Staging a migration and retrying failures

1. Run the installation steps and decline Intel removal. Open a fresh terminal and test your tools.
2. Run `apply` again when ready. It takes a fresh backup, marks verified packages `already_satisfied` and offers to install only missing ones. If any required package fails, review `failed_installs.txt` and retry. The previous installation stays in place.
3. To deliberately leave out a package, pass the same exclusions to `plan` and `apply`. Each flag is repeatable. Unknown and ambiguous names are rejected. Excluded packages are recorded and require a separate confirmation before Intel retirement.

```bash
migration-buddy plan --skip-formula old-tool --skip-cask old-app
migration-buddy apply --dry-run --skip-formula old-tool --skip-cask old-app
```

Each run has a separate session. For staged recovery, use `rollback list` and review the affected sessions newest first. Select each by ID. An empty latest session does not cover earlier changes.

### File recovery and integrity

The default quarantine is `~/.migration-buddy/quarantine/`. Sessions are private and persistent. To select another root, pass the same `--quarantine-dir DIR` to apply and rollback commands. Use a dedicated directory on the same filesystem as the original files. Cross-volume moves are refused to avoid partial copies.

```bash
# List session IDs, disk usage and recorded state
migration-buddy rollback list

# Read-only checks against the latest session
migration-buddy rollback verify
migration-buddy rollback --dry-run

# Choose a specific session, review the prompt and then recheck the restored files
migration-buddy rollback --session SESSION_ID
migration-buddy rollback verify --session SESSION_ID
```

**How verification works**

1. Before changing a file or moving a batch of items, the tool saves a checksummed journal by atomic replacement. Steps are marked running before execution. Moved items retain their filesystem identities. This lets recovery identify which moves completed even after an interruption.
2. Shell snapshots and expected contents use SHA-256. Moved directory trees include names, contents, basic permissions, ownership and symlink targets. Homebrew quarantine moves core directories and individual managed symlinks, including nested links under `lib`, `share` and `opt`. It does not follow linked directories during traversal. Pipes and sockets are checked by metadata and identity without reading their contents. Unreadable regular files stop the operation.
3. Moves use a full hash before the rename, immediate identity checks and a second full hash at commit. File steps remain `awaiting_verification` until that final check passes. Verifying a large installation can require reading many gigabytes. `rollback verify` checks the journal and file state again without changing anything. A mismatch, incomplete operation, or unresolved conflict returns a nonzero status.
4. Rollback preserves conflicting files and reports unresolved paths. Keep the quarantine, review the differences, and save later edits separately before retrying. After an interruption use `rollback list` and `rollback --dry-run --session SESSION_ID` to review the recovery plan.

**Limits.** Recovery covers recorded files. It leaves native packages installed and cannot undo external installer effects, recover database contents, or guarantee that services work. Hashes detect differences from the recorded state. They do not authenticate a journal against deliberate rewriting or check every macOS attribute, ACL or resource fork. Keep independent backups.

Use `rollback delete --session SESSION_ID` only when you intend to permanently discard the saved originals. `rollback delete --all` requests deletion of all recognized sessions. Purge rechecks the session and refuses unexpected contents, pending operations and unresolved conflicts. Use `--dry-run` to preflight the entire session. Once deletion starts, the journal marks it `purging` and restore is disabled. An interrupted purge can be resumed by selecting the same session after another preview. New or changed entries can block the retry.

Root-owned Vagrant contents may require `rollback delete --session SESSION_ID --sudo-vagrant --dry-run`. For actual deletion, omitting `--dry-run` triggers a separate confirmation. This option applies only to individual entries in the recorded Vagrant tree. It cannot be combined with `--all`. If a new Vagrant installation occupies the old paths, recovery preserves it and reports a conflict until the replacement is moved aside.

**Older sessions.** Version 1 manifests, including those created under `/tmp/migration-buddy-quarantine/`, lack the new integrity records. These commands leave them untouched and cannot automatically recover them. Preserve the old directory and its manifest separately before rebooting if you need those files.

### `migration-buddy verify`

```bash
migration-buddy verify --baseline before.json
```

This compares Intel dependencies across scans. For file integrity use `rollback verify`. A failed or skipped scanner marks affected categories unknown. Individual unreadable files, inaccessible subdirectories, and transient process lookups produce warnings. When a warning could explain a missing baseline finding, that item becomes unknown and is excluded from resolved counts. Other findings in the same category remain comparable. A missing last-used date alone leaves comparisons usable. A `--fast` scan omits disk-wide discovery, and older baselines may lack coverage data. Run comparable full scans when possible. Home paths are normalized for redacted baselines.

Verification returns `2` for incomplete comparison coverage and `1` on operational errors. A completed comparison can still contain remaining and new findings.

---

## Development & Tests

The tests use temporary directories, fake package trees, mocked commands and synthetic reports. They parse exported scripts with `bash -n`. They do not require a live migration.

```bash
/usr/bin/python3 -B -m unittest discover -s tests -v
```

See [FINDINGS.md](FINDINGS.md) for the original review and follow-up status.

## License

MIT — see [LICENSE](LICENSE).
