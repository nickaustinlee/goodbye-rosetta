# Historical Review Findings (Pre-Rename: Mac Migration Buddy → Goodbye Rosetta)

> **Historical note:** This security & recovery review was performed prior to renaming the project to **Goodbye Rosetta** (`goodbye-rosetta` / `src/goodbye_rosetta/`).

> **Live hardware validation update (Dec 29, 2026):** The *"Remaining validation"* below has since been executed on a disposable Apple Silicon Mac (`mac2.metal`, macOS 26.7.4 / Build `25G429`) via the 17-stage integration battery in [`integration-tests/run.py`](integration-tests/run.py) (**17/17 PASS**, plus **104/104** unit tests). Four real-world issues discovered on live hardware and dogfooding (root-owned `/usr/local` quarantine/rollback, Homebrew 5.x disabled `brew bundle dump --describe`, `NOPASSWD` sudo preflight, and Homebrew 5.x interactive Ask mode / `Ctrl+C` handling) were fixed and covered by regression tests — see [`CHANGELOG.md`](CHANGELOG.md) for details.

**Version reviewed** 0.1.0, before the fixes described below.

## Implementation update

The eight findings below document the original review. The recommendations, ratings and failure reproductions describe that earlier implementation. Source links now point to the corresponding revised code.

| Area | Change in this workspace |
| --- | --- |
| Execution | Explicit step outcomes and prerequisite checks block dependent edits or removal after failed backups, unavailable native Homebrew or missing packages. |
| Recovery | A checksummed journal records intent before mutation. Same-volume renames preserve item identity. SHA-256 checks cover shell contents and moved trees. Conflicts keep the original in quarantine and return a nonzero exit code. |
| Independent verification | [`rollback verify`](src/mac_migration_buddy/quarantine.py#L607) checks an applied or restored session without changes. [The README](README.md) describes the scope and limits. |
| Export and cleanup | Exported launchers use the same Python executor. Archives, runtimes and support helpers receive manual review. Only individual older user plug-ins are offered for optional cleanup. |
| Scans and shell files | Coverage gaps produce unknown comparisons. Embedded helpers and Intel MacPorts appear in verification. Shell edits target specific initialization commands and preserve unrelated paths. |

## Follow-up stability review

| Failure scenario | Current behavior |
| --- | --- |
| A protected subdirectory, unreadable plist or vanished PID | Warnings retain the estimated lift. Uncertain findings are excluded from progress totals. Scanner-wide failures still make dependent categories unknown. |
| npm returns partial results and exits nonzero | The backup preserves available output, saves diagnostics and warns. Required backups still gate later steps. |
| A root-owned Vagrant tree blocks deletion | The entire payload is checked before deletion. Only a named session with explicit confirmation can request privileged deletion of individual Vagrant entries. An interrupted purge can resume against its recorded inventory. |
| A large Cellar contains nested links, FIFOs or sockets | The executor hashes regular files before moving and again at commit. It checks pipe and socket identities, discovers nested managed links and refuses unreadable files. |
| A second run, deprecated package or custom tap | Installed package identities include their tap. Retries request missing packages only. Explicit exclusions survive script export and require separate acknowledgement before removal. |
| A later shell startup file overrides PATH | Review locations and proposed edits. A simple opt prepend is eligible only when its planned formula has a verified native directory. |
| Archived bundles crowd the plan or the machine is Intel | Archives are grouped with verbose details. Apply distinguishes an Intel Mac from a translated shell. |

**Additional findings from the second pass** — The executor now checks access before stopping services and rechecks reported service state afterward. File-changing steps await final verification. A failed independent step cannot suppress validation of completed moves. Recovery checks even an already-restored shell file’s snapshot before touching other paths. Replacement plug-ins and changed Vagrant binaries need a fresh review.

**Validation** — 88 isolated tests passed, including [executor simulations](tests/test_executor.py), [interrupted moves and conflict recovery](tests/test_recovery.py), and [synthetic reporting and Bash syntax checks](tests/test_reporting.py). Live migration, package installation and service behavior were deliberately excluded. The original release recommendation remains conservative pending validation on a disposable machine.

**Remaining validation** — On a disposable Apple Silicon host, exercise a real Intel prefix with a third-party tap, a keg-only tool, a user service and protected Vagrant files. Compare a fresh-shell scan against the baseline. Verify the journal, restore, verify again and check service behavior separately. Use a different disposable session for irreversible purge testing. No live host behavior is inferred from mocked command output.

## Original assessment

**Recommendation** — Use `plan` for assessment and review cleanup suggestions individually. Defer running `apply` or an exported migration script on a primary Mac until the recovery and deletion safeguards below are in place.

The main risk is that a failed migration can leave the original installation partially moved while the tool reports success. In one simulation, the backup directory was empty, the native Homebrew installation failed, and the executor still edited the shell profile and attempted to quarantine Intel Homebrew after confirmation. It exited with code `0`.

## Scope and evidence

The review covered 4,323 lines of Python source and tests, the [launcher](migration-buddy), [README](README.md), and [package configuration](pyproject.toml).

All **17 existing tests passed** using the system Python interpreter.

```bash
/usr/bin/python3 -B -m unittest discover -s tests -v
```

Additional checks used temporary directories, synthetic audit reports, and mocked subprocesses. Those checks were run separately from the test suite. No live migration, Homebrew installation, or system cleanup was performed. Real-world recovery on an Apple Silicon Mac remains unverified.

## Overall assessment

| Area | Reviewer rating |
| --- | ---: |
| Architecture | 9/10 |
| Mach-O detection | 8/10 |
| Migration planning | 7/10 |
| Execution safety | 5/10 |
| Rollback reliability | 4/10 |
| Test coverage | 5/10 |
| **Overall** | **7/10** |

These ratings reflect engineering judgment. The test coverage rating describes the range of scenarios exercised. Line coverage was not measured.

### What works well

- The separation of auditing, planning, execution, reporting, and recovery makes it practical to test each stage independently.
- The standard-library implementation and system Python launcher reduce reliance on the Homebrew installation being migrated.
- The Mach-O parser handles thin and Universal binaries and distinguishes Java class files that share a magic number with Universal binaries.
- The scanner covers developer runtimes, background services, keg-only formulae, database directories, and translated processes.
- The `plan` → `apply` → `verify` workflow, shell diffs, interactive prompts, and structured snapshots give users useful opportunities to review changes.

## Critical findings

### 1. Failed prerequisites allow later migration steps to run

[Executor dispatch](src/mac_migration_buddy/executor.py#L209) · [Backup](src/mac_migration_buddy/executor.py#L342) · [Homebrew installation](src/mac_migration_buddy/executor.py#L391)

**Reproduced.** With backup commands and the native installer mocked to fail, the executor reported a successful backup despite an empty backup directory. It skipped package installation, updated a temporary `.zprofile` to reference the missing native installation, and attempted Intel quarantine after confirmation. Even when quarantine failed, the executor printed `Apply finished.` and returned `0`.

**Recommended fix.** Return an explicit result from each step, such as `SUCCESS`, `FAILED`, `SKIPPED`, or `BLOCKED`. Check backup artifacts and confirm that native Homebrew works before changing shell startup files. Block removal of Intel Homebrew when required backups or replacements are missing. Exit with a nonzero status for failed or blocked work and summarize what remains.

### 2. Interrupted quarantine can lose the recovery record

[Homebrew quarantine](src/mac_migration_buddy/quarantine.py#L407) · [Manifest writes](src/mac_migration_buddy/quarantine.py#L170)

The implementation unlinks Homebrew symlinks and moves core directories before saving a single summary to the manifest.

**Reproduced.** A simulated failure on the second directory move left the following state.

| Observation | Result |
| --- | --- |
| First directory moved into quarantine | Yes |
| Original Homebrew symlink removed | Yes |
| Quarantine reported success | No |
| Recovery actions recorded on disk | **0** |

The moved files remained available for manual recovery. The rollback command had no record of the move or the removed symlink.

**Recommended fix.** Record each intended operation and its original state before modifying the filesystem. Persist completion after each successful operation. Write manifests through a temporary file and atomic replacement. On restart, reconcile unfinished entries against the filesystem before resuming or restoring.

### 3. Rollback can report success while originals remain in quarantine

[Restore logic](src/mac_migration_buddy/quarantine.py#L650) · [CLI completion message](src/mac_migration_buddy/cli.py#L293)

**Reproduced.** When a replacement file occupied the original destination, rollback skipped the restore, returned `0`, and described the session folder as empty. It suggested deleting the session even though the original file was still inside. In a separate test, restoring a shell file silently discarded edits made after migration.

**Recommended fix.** Track restored, missing, failed, and conflicting items separately. Record the post-migration state of shell files so later user edits can be detected and preserved. Return a nonzero status for incomplete recovery, list unresolved items, and suppress deletion guidance until recovery is verified.

### 4. Exported Bash scripts bypass the selected rollback policy

[Bash generator](src/mac_migration_buddy/planner.py#L505) · [Removal and cleanup commands](src/mac_migration_buddy/executor.py#L586)

**Confirmed by inspecting generated output.** A default plan describes quarantine, while its exported script offers permanent removal after confirmation.

| Operation | Default Python `apply` | Exported Bash |
| --- | --- | --- |
| Intel Homebrew | Quarantine | Official uninstaller |
| Vagrant | Quarantine | `sudo rm -rf` |
| System leftovers | Quarantine | `sudo rm -rf` |
| Rollback manifest | Created | Absent |

A synthetic helper path containing a double quote also caused the generated script to fail `bash -n`. The generator quotes the command argument but embeds the raw path in the confirmation prompt.

**Recommended fix.** Preserve the selected rollback policy in generated scripts. Until the exporter supports quarantine, refuse to export destructive operations unless the user explicitly selects `--no-rollback`. Quote dynamic values consistently in prompts and commands, and ensure multiline metadata stays inside comments.

## Other important findings

### 5. Cleanup recommendations can encompass unrelated or active files

[Cleanup candidate selection](src/mac_migration_buddy/planner.py#L106)

- The modification date of one interpreter can make an entire Anaconda installation eligible for cleanup, including environments with newer work.
- One Intel app inside `/Users/Shared/Previously Relocated Items/Security` makes the entire archive a cleanup candidate.
- A synthetic Application Support helper with a recent usage date was labeled unused.

**Recommended fix.** Route uncertain cases to manual review. Show the evidence behind each recommendation, limit cleanup to the inspected item, and disclose any additional contents before offering to move a parent directory.

### 6. Session discovery and permanent deletion need stronger safeguards

[Session initialization](src/mac_migration_buddy/quarantine.py#L217) · [Discovery](src/mac_migration_buddy/quarantine.py#L504) · [Purge](src/mac_migration_buddy/quarantine.py#L769)

**Reproduced.** Discovery accepted an unrelated project containing a valid JSON object named `manifest.json` as a rollback session. With a broad custom quarantine root, that project could be included in a confirmed `rollback delete --all` operation. The test stopped at discovery.

**Recommended fix.** Validate an application-specific manifest marker, schema, session identity, directory ownership, and path containment during discovery and again immediately before deletion. Reject symlinked session directories. Use a persistent private default such as `~/.migration-buddy/quarantine/`, permissions of `0700`, and collision-resistant session identifiers. Check available space before cross-volume moves.

### 7. Verification can mistake incomplete observations for progress

[Audit scoring](src/mac_migration_buddy/audit.py#L1095) · [Blocker extraction and comparison](src/mac_migration_buddy/audit.py#L1293) · [Verification output](src/mac_migration_buddy/report.py#L300)

| Scenario | Observed or inferred behavior | Evidence |
| --- | --- | --- |
| Universal app with an Intel-only embedded helper | Can receive a ready assessment with no manual step | Synthetic report |
| Intel MacPorts remains installed | Planner recommends migration while verification reports zero blockers | Synthetic report |
| Redacted baseline compared with an unchanged, unredacted scan | Same path appears once as resolved and once as new | Synthetic report |
| Full baseline compared with a `--fast` scan | Findings outside the smaller scan can appear resolved | Code review |
| Scanner subprocess fails | Several checks return empty results, obscuring gaps in coverage | Code review |

**Recommended fix.** Record whether each scanner completed, failed, or was skipped. Compare only categories with equivalent coverage and report the rest as unknown. Normalize home paths before comparison. Share finding definitions across scoring, planning, and verification so actionable items remain visible throughout the workflow.

### 8. Shell replacements can redirect unrelated tools

[Python shell edits](src/mac_migration_buddy/executor.py#L479) · [Shared Bash launcher](src/mac_migration_buddy/planner.py#L489)

The executor and Bash exporter replace path fragments globally. For example, an independently installed utility at `/usr/local/bin/my-company-tool` would be rewritten to `/opt/homebrew/bin/my-company-tool` even if no replacement exists.

**Recommended fix.** Prefer native Homebrew through PATH ordering while retaining access to other local tools. Rewrite specific references only when Homebrew ownership and the destination have been verified. Keep the diff preview and preserve shell file permissions and symlinks.

## Regression test checklist

The following cases now have automated coverage using temporary files, synthetic data and simulated commands.

### P0 — Before enabling destructive migration

- [x] A failed backup blocks dependent removal steps and returns a nonzero exit code.
- [x] A failed or declined ARM installation preserves the working Intel setup and shell configuration.
- [x] An interruption before or after each move in the simulated batch leaves enough on-disk information for recovery.
- [x] Restore conflicts preserve both versions, report incomplete recovery, and suppress deletion guidance.
- [x] Purge rejects unrelated manifests, invalid sessions, and paths outside the quarantine root.
- [x] Bash export honors rollback policy and handles quoted or multiline paths safely.

### P1 — Before wider distribution

- [x] Dry runs leave no persistent changes.
- [x] Shell edits preserve unrelated paths, permissions, symlinks, and later user changes.
- [x] Verification distinguishes failed, partial, redacted, and complete scans.
- [x] Repeated shell updates avoid duplicate edits and repeated rollback detects later changes.
- [x] Embedded helpers and Intel MacPorts appear consistently in planning and verification.

## Original suggested release sequence

| Milestone | Focus |
| --- | --- |
| v0.2.0 | Step failure handling, durable recovery records, conflict-aware rollback, and purge safeguards |
| v0.3.0 | Conservative cleanup, detection accuracy, and consistent verification |
| v0.4.0 | Bash export parity and integration tests for interrupted migrations |
| v1.0.0 | End-to-end validation on disposable Apple Silicon environments with real Intel Homebrew installations |

**Release criterion** — After an interrupted migration, the tool should identify every change it made, recover the original files without losing later user edits, and clearly report any work still outstanding.
