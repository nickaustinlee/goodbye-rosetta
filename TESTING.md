# Testing Methodology & Live Hardware Results

Moving `/usr/local` Homebrew, editing shell startup files, and touching root-owned directories on a developer's primary Mac is high-stakes work. Mocked unit tests alone are not enough — macOS permissions, SIP-protected parent directories, Darwin kernel APIs, and live Homebrew behavior regularly diverge from mocked temp directories.

To earn high confidence before running `goodbye-rosetta apply` on any personal Mac, **Goodbye Rosetta** (`goodbye-rosetta`) is verified across **three testing layers**, culminating in a **17-stage end-to-end integration battery on a real Apple Silicon Mac mini (M1) rented in AWS EC2**.

---

## Summary at a Glance

| Test Layer | Environment | Scope | Result |
| :--- | :--- | :--- | :--- |
| **1. Core Unit & Fault-Injection Suite** | Local macOS + GitHub Actions (`macos-latest`) | 131 tests across `tests/` (Mach-O, planner, executor, cleanup, recovery, reporting, red-team regressions) | **131 / 131 PASS** (~1s) |
| **2. Lab Safety & Watchdog Suite** | Offline local + CDK synthesis | 16 tests + CloudFormation template assertions (`infrastructure/aws-mac/`) | **16 / 16 PASS** (<1s) |
| **3. Live Apple Silicon Hardware Battery** | Disposable **AWS EC2 Mac mini (`mac2.metal`, Apple M1, macOS 26.7.4 / Build `25G429`)** | 17 end-to-end stages exercising real Rosetta 2, Intel & ARM64 Homebrew, `sudo`, rollback, `P_TRANSLATED`, Vagrant, Git packfiles, DB warnings & guided `cleanup` | **17 / 17 PASS** |

---

## Real-World Bugs Caught on Live Hardware & Dogfooding

Running on an actual cloud-hosted M1 Mac mini — followed by a full live dogfood migration of a real developer's Apple M4 Pro Mac (137 Intel Homebrew formulae, 20,911 symlinks, 3 legacy Python runtimes, and 21+ GB of Intel leftovers) — caught **four genuine production bugs** that passed every mocked unit test:

1. **Root-owned `/usr/local` parent directory (`drwxr-xr-x root:wheel`):**
   Temp-directory unit tests ran inside user-owned folders, hiding the fact that modern macOS (SIP) keeps `/usr/local` itself owned by `root:wheel` (`0755`) even when `/usr/local/Homebrew`, `/usr/local/Cellar`, and `/usr/local/Caskroom` are owned by the user. We updated `preflight_intel_homebrew()`, `quarantine_intel_homebrew()`, and `restore_quarantine_session()` to split unprivileged symlink & `/usr/local/var/homebrew` moves from the hardcoded top-level `INTEL_BREW_DIRS` requiring scoped `sudo /bin/mv -n` (while keeping `rollback delete` completely unprivileged), and added a dedicated regression test.
2. **Homebrew 5.x disabling `brew bundle dump --describe`:**
   Modern Homebrew enables Brewfile descriptions by default and exits with code `1` if `--describe` is passed (`Calling the --describe switch is disabled`). Live testing caught this at Step 1 (`backup`); we removed `--describe` and added a test guard so it can't regress.
3. **macOS `sudo -v` failing on `NOPASSWD` sudoers hosts:**
   On macOS hosts where `/etc/sudoers.d/` grants `NOPASSWD: ALL` alongside `/etc/sudoers`'s `%admin` rule, `sudo -v` still demands a TTY password even though `sudo -n /usr/bin/true` and `sudo /bin/mv` succeed without one. Added `ensure_sudo()` to probe `sudo -n /usr/bin/true` silently first before falling back to interactive `sudo -v`.
4. **Homebrew 5.x interactive Ask mode & `Ctrl+C` (`SIGINT`) handling:**
   Caught during interactive dogfooding in a real Terminal (non-TTY SSM runs never trigger Ask mode): Homebrew 5.x prompts `[y/n]` on every formula with dependencies and swallows `Ctrl+C` as exit code `1`. We now set `HOMEBREW_NO_ASK=1` and `HOMEBREW_NO_AUTO_UPDATE=1` after the user approves the batch install, and treat child exit codes `-2`/`130` as `KeyboardInterrupt` so `Ctrl+C` stops the batch immediately.

---

## Layer 1: Core Unit & Fault-Injection Suite (131 Tests)

Run locally anytime in under a second (uses isolated temporary directories and never touches your Mac):

```bash
/usr/bin/python3 -B -m unittest discover -s tests -v
```

| Test Module | What It Verifies |
| :--- | :--- |
| [`tests/test_macho.py`](tests/test_macho.py) | Thin (`arm64`, `x86_64`, big-endian `ppc`) and Universal (`FAT_MAGIC`, `FAT_MAGIC_64`) Mach-O parsing, shell scripts, and rejecting Java `.class` files that share `0xCAFEBABE` |
| [`tests/test_planner_and_audit.py`](tests/test_planner_and_audit.py) | Universal apps with forced Rosetta & embedded Intel helpers, malformed Steam shortcut plists, clean-Mac zero-step plans, automated vs. manual plan separation, valid Bash export, `--redact-home`, and before/after `diff_reports` |
| [`tests/test_quarantine.py`](tests/test_quarantine.py) | Default rollback preservation, `-no-rollback` / `--no-rollback` opt-out, non-Homebrew preservation in `/usr/local`, symlink round-trip restore, and `rollback delete` safety guards |
| [`tests/test_executor.py`](tests/test_executor.py) | Prerequisite gating (failed backups, failed/declined ARM install, failed/missing packages, active services refusing to stop, altered backups/shells mid-run), dry-run invariance, qualified tap retries, `--skip-formula` / `--skip-cask`, verified `/opt/homebrew/opt/...` PATH rewrites, hardware/Rosetta preflight, and stale Vagrant protection |
| [`tests/test_recovery.py`](tests/test_recovery.py) | Atomic v2 checksummed manifests, interruption recovery before/after each move, post-move tampering detection, corrupt-tree detection before restore, shell & path conflict preservation, lock contention (`flock`), interrupted purge resume, root-owned `/usr/local` scoped-sudo quarantine/rollback, and `--sudo-vagrant` child-only deletion |
| [`tests/test_cleanup.py`](tests/test_cleanup.py) | Guided `cleanup` classification, nested archive deduplication, vendor protection (Adobe/Parallels/Steam/kexts), `--dry-run` invariance, zero-sudo quarantine → `rollback` → `rollback delete`, Finder-reveal routing for root-owned items, drift refusal, and forbidden-root/symlink guards |
| [`tests/test_reporting.py`](tests/test_reporting.py) | Coverage-aware `verify` (`unknown` vs. `resolved`), narrow per-path permission warnings, vanished PIDs, renamed Homebrew aliases & orphaned untapped Cellar dirs, dynamic future DB dir discovery (`mysql@8.4`, `mariadb`, `postgresql@18+`), grouped archive views, and bundled-Python Bash launcher syntax/round-trip |
| [`tests/test_redteam_regressions.py`](tests/test_redteam_regressions.py) | 27 adversarial red-team regression tests covering issues #2–#30 (archive scoping, case-insensitive aliases, resource forks, change-between-moves recovery, interrupted purge digests, shell guards & `shellenv` variants, LaunchAgent `env`/`arch`, `Frameworks`/`XPCServices` helpers, Homebrew remnants & symlink loops, and post-replacement `rollback delete`) |

---

## Layer 2: Live Hardware Battery on AWS EC2 Mac mini (17 / 17 PASS)

To test real macOS behaviors without risking a personal machine, we run [`integration-tests/run.py`](integration-tests/run.py) on a disposable **Apple M1 Mac mini (`mac2.metal`)** in AWS EC2 running **macOS 26.7.4 (Build `25G429`)** via SSM, with an independent AWS CDK watchdog stack ([`infrastructure/aws-mac/README.md`](infrastructure/aws-mac/README.md)) that collects SHA-256-verified logs to S3 and automatically terminates and releases the Dedicated Host.

### Stage-by-Stage Live Hardware Results (17 / 17 PASS)

| # | Stage | What Is Tested Live on macOS 26.7.4 (Apple M1) | Outcome | Elapsed |
|---:|---|---|---|---:|
| 1 | **Isolated regression suite** | All unit & fault-injection tests executed on the live Apple Silicon guest + clean redacted `plan` | **PASS** | 2s |
| 2 | **Large tree & conflict recovery drill** | Quarantine & restore of 1,000 files + 128 MiB binary + relative symlink + FIFO pipe; deliberate conflict refusal preserving new edits; retry & idempotent repeated restore | **PASS** | 7s |
| 3 | **Intel Homebrew & `x86_64` app baseline** | Installs Rosetta 2, bootstraps an authentic `/usr/local` Intel Homebrew prefix (`jq`, `tree`, `oniguruma` `x86_64` bottles) under real `drwxr-xr-x root:wheel /usr/local`, compiles & runs an `x86_64` `.app`, creates a nested symlink, non-Homebrew sentinel file, and `~/.zshrc` PATH override | **PASS** | 18s |
| 4 | **Dry-run invariants** | Runs `goodbye-rosetta apply --dry-run` and proves zero filesystem changes via SHA-256 snapshots | **PASS** | 23s |
| 5 | **Side-by-side ARM64 install & login shell** | Pass 1 `apply`: creates verified backup, installs native `arm64` `jq`/`tree` into `/opt/homebrew`, updates `~/.zprofile` and rewrites `~/.zshrc`, declines `/usr/local` retirement, verifies native `arm64` tools directly and inside a fresh `/bin/zsh -lic` login shell | **PASS** | 31s |
| 6 | **Staged quarantine & verification** | Pass 2 `apply`: confirms packages are `already_satisfied`, stops Intel services, quarantines 23 symlinks + `/usr/local/var/homebrew` unprivileged and `/usr/local/{Homebrew,Cellar,Caskroom}` via scoped `sudo`, preserves the non-Homebrew sentinel file, and verifies `verify --baseline` reports Intel Homebrew resolved with `0` unknowns | **PASS** | 45s |
| 7 | **Reverse-order byte-identical rollback** | Runs `rollback verify` → `rollback --dry-run` → `rollback` → `rollback verify` newest-first across both sessions; confirms **100% SHA-256 match** between before/after snapshots across all 14 tracked trees, symlinks & shell files, and executes restored Intel `arch -x86_64 /usr/local/bin/jq` | **PASS** | 52s |
| 8 | **Live detection matrix & `P_TRANSLATED`** | Compiles real `lipo -create` Universal `.app` with embedded `x86_64` `LoginItem`, forced-Rosetta `LSArchitecturePriority` app, User `LaunchAgent`, and spawns a live `x86_64` process that forks Universal `/bin/sleep` — verifying Darwin `P_TRANSLATED` detection and Rosetta parent-chain tracing via `libproc.proc_pidpath` | **PASS** | 59s |
| 9 | **Aged Homebrew untapped Cellar dir** | Injects an orphaned `/usr/local/Cellar/mb-untapped-legacy` `x86_64` binary; verifies `homebrew` coverage stays `complete` and surfaces as a Manual Review item | **PASS** | 65s |
| 10 | **Bash export & `--skip-formula`** | Exports standalone bundled-Python launcher via `plan --skip-formula tree --save-script`, checks `bash -n`, executes `bash exported-migrate.sh --dry-run`, and confirms zero fixture mutations | **PASS** | 72s |
| 11 | **User plugin full lifecycle** | Creates backdated 2015 `~/Library/Frameworks/*.framework` (`x86_64`) → `apply` quarantine → `rollback list` → `rollback verify` → `rollback --dry-run` → `rollback` (hash verified) → `rollback verify` → `rollback delete` | **PASS** | 79s |
| 12 | **Shell conflict preservation & purge refusal** | Modifies `~/.zshrc` after migration → verifies `rollback` exits `1` while keeping later edits intact, `rollback delete` refuses the conflicted session, and resolving the conflict allows clean restore & delete | **PASS** | 85s |
| 13 | **Intel `brew services` JSON compatibility** | Verifies live `brew services list --json` parses cleanly with `ApplyExecutor._services()` on modern Homebrew | **PASS** | 91s |
| 14 | **Root-owned `/opt/vagrant` lifecycle** | Creates root-owned `root:wheel` `/opt/vagrant/bin/vagrant` (`x86_64`) + `/usr/local/bin/vagrant` symlink → quarantines → `rollback verify` → restores byte-identically → re-quarantines → confirms `rollback delete` refuses without `--sudo-vagrant` and succeeds cleanly with `--sudo-vagrant` | **PASS** | 99s |
| 15 | **Active `0444` Git-pack & session purge** | Permanently deletes restored Homebrew sessions AND an active quarantine containing a packed Git repo (`git gc --aggressive`, read-only `0444` packfiles) with zero `sudo` | **PASS** | 105s |
| 16 | **Local DB backup warning & exclusion** | Creates `/usr/local/var/mysql` and `/usr/local/var/postgresql@18`; confirms both trigger backup warnings in `plan`/`apply` and are excluded from Intel Homebrew quarantine paths | **PASS** | 112s |
| 17 | **Guided zero-sudo `cleanup` lifecycle** | Creates user-owned `~/anaconda2` (with nested `Assistant.app`) + root-owned `/opt/anaconda3`; verifies `cleanup --dry-run` invariance, deduplication, zero-sudo quarantine of selected user items, Finder-reveal-only routing for root-owned items, byte-identical `rollback`, and `rollback delete` | **PASS** | 120s |

*(Total end-to-end live battery runtime: **126s**.)*

---

## Recovery & Integrity Guarantees (and Honest Limits)

**How recovery works:**
- **v2 checksummed journals:** Sessions live under a private `0700` directory in `~/.goodbye-rosetta/quarantine/<session_id>/`, guarded by `flock` locks and an atomically written (`os.replace` + `fsync`) SHA-256-checksummed `manifest.json`.
- **Same-volume atomic renames:** Uses Darwin's `renamex_np(..., RENAME_EXCL)` with no copy-and-delete fallback, preserving exact inodes (`st_dev`, `st_ino`) and refusing cross-volume moves.
- **Two-pass SHA-256 verification:** Trees (file contents, names, relative symlinks, permissions, ownership, and FIFO/socket metadata without opening special files) are hashed before moving and re-verified at session commit before any step is marked `success`.
- **Conflict-safe restore:** Rollback never overwrites post-migration shell edits or new files occupying a restored path; it leaves the original safely in quarantine, exits nonzero, and blocks `rollback delete` until resolved.

**Honest boundaries:**
- Recovery covers recorded files, directories, symlinks, and shell startup configs. It intentionally keeps newly installed native `/opt/homebrew` packages, does not automatically restart stopped background services, and does not dump or migrate database contents (e.g., MySQL/Postgres data directories).
- Hashes verify integrity against accidental corruption or drift; they do not protect against deliberate tampering or track every macOS extended attribute/ACL/resource fork. Always keep independent backups of important databases and projects.
- On the live EC2 Mac AMI, `/opt/homebrew` comes pre-installed by AWS, so the official Homebrew `install.sh` download path itself is covered by offline unit tests rather than freshly installed on the AMI.

---

## Reproducing Tests Yourself

- **Core suite (free, local, read-only to your Mac):**
  ```bash
  /usr/bin/python3 -B -m unittest discover -s tests -v
  ```
- **Offline AWS lab & CDK safety checks (free, zero cloud calls):**
  ```bash
  cd infrastructure/aws-mac
  /usr/bin/python3 -B -m unittest discover -s . -p "test_*.py" -v
  ```
- **Optional disposable AWS Mac run:** See [`infrastructure/aws-mac/README.md`](infrastructure/aws-mac/README.md) for the opt-in CDK watchdog stack and Dedicated Host test harness.
