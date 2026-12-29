# Security & Safety Policy

**Goodbye Rosetta** (`goodbye-rosetta`) inspects macOS binaries, updates shell startup files, migrates Homebrew packages, and quarantines Intel leftovers. Because it operates on a developer's primary machine, safety and transparency are core design requirements.

## Security & Privacy Guarantees

- **Zero telemetry & zero phone-home:** `plan`, `cleanup`, `rollback`, and `verify` make **zero** network requests. Network access occurs only when you explicitly confirm installing native Homebrew (`/opt/homebrew`) or native packages during `apply`.
- **No process arguments or environment scraping:** Live Rosetta detection uses Darwin's `P_TRANSLATED` flag and `libproc.proc_pidpath` (executable path only) — it never reads process command-line arguments, environment variables, or secrets.
- **Zero third-party Python dependencies:** Runs strictly on Apple's system `/usr/bin/python3` standard library.
- **Rollback quarantine ON by default:** Removed items and edited shell configs are saved into a private (`0700`) `flock`-locked session under `~/.goodbye-rosetta/quarantine/` with two-pass SHA-256 verification and same-volume atomic `renamex_np(..., RENAME_EXCL)` moves.
- **Minimal, scoped `sudo`:**
  - `cleanup` runs with **zero `sudo`** (admin/shared items are only revealed in Finder via `open -R`).
  - `apply` / `rollback` only request scoped `sudo /bin/mv -n` for hardcoded top-level Intel Homebrew directories (`/usr/local/Homebrew`, `/usr/local/Cellar`, `/usr/local/Caskroom`) when `/usr/local` is owned by `root:wheel`, or for `/opt/vagrant` if explicitly selected.
  - `rollback delete` refuses to delete root-owned `/opt/vagrant` unless you explicitly pass `--sudo-vagrant` with a specific `--session`.
- **Safe report sharing:** Use `--redact-home` with `--markdown` or `--json` to replace `/Users/<username>` with `~` before posting audit output publicly.

## Reporting a Vulnerability or Data-Safety Bug

If you discover a security vulnerability, privilege-escalation bug, path-traversal issue, or rollback/data-loss risk:

1. **Please do not open a public issue first** for exploitable security issues — use GitHub's private **Security Advisories** ("Report a vulnerability" under the **Security** tab on this repository).
2. Include your macOS version, chip model, reproduction steps, and (if applicable) a redacted report from `./goodbye-rosetta plan --markdown --redact-home`.
3. Non-sensitive bugs and feature requests are welcome in regular GitHub Issues.
