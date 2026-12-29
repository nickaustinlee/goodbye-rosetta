"""Terminal and Markdown renderers for `plan`, `apply`, and `verify`."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from .audit import incomplete_scans, embedded_helpers


class Colors:
    def __init__(self, enabled: bool) -> None:
        self.BOLD = "\033[1m" if enabled else ""
        self.DIM = "\033[2m" if enabled else ""
        self.RED = "\033[31m" if enabled else ""
        self.GREEN = "\033[32m" if enabled else ""
        self.YELLOW = "\033[33m" if enabled else ""
        self.CYAN = "\033[36m" if enabled else ""
        self.MAGENTA = "\033[35m" if enabled else ""
        self.RESET = "\033[0m" if enabled else ""


def _scan_notes(data, verbose=False):
    warnings = data.get("scan_warnings", [])
    if warnings:
        yield f"{len(warnings)} scan warning(s). Only observed findings contribute to the lift estimate."
        for w in warnings if verbose else warnings[:3]:
            source = (w["report"] + " ") if "report" in w else ""
            yield f"{source}{w['scanner']} — {w['reason']} ({w['path']})"
        if len(warnings) > 3 and not verbose:
            yield "See JSON for all skipped entries."
    for ref in data.get("homebrew", {}).get("path_references", []):
        yield f"Check PATH at {ref['file']}:{ref['line']} — {ref['reference']}"
    selection = data.get("cli_and_runtimes", data).get("path_resolution", {})
    for command, item in selection.items():
        yield f"Current PATH selects {command} → {item['path']} ({item['status']})"


def render_plan_terminal(
    report: Dict[str, Any],
    plan: Dict[str, Any],
    verbose: bool = False,
    use_color: bool = True,
) -> str:
    """Render the full inspection + Programmatic vs. User-Only migration plan."""
    c = Colors(use_color)
    out: List[str] = []

    def add(line: str = "") -> None:
        out.append(line)

    def header(title: str) -> None:
        add(f"\n{c.BOLD}{c.CYAN}=== {title} ==={c.RESET}")

    sys_info = report["system"]
    apps_block = report["applications"]
    primary_apps = apps_block["primary_apps"]
    counts = apps_block["counts"]
    running = report["running_rosetta"]
    brew = report["homebrew"]
    cli = report["cli_and_runtimes"]
    lift = report["lift_assessment"]

    add(f"{c.BOLD}Goodbye Rosetta — Readiness Inspection & Migration Plan{c.RESET}")
    add(f"{c.DIM}Read-only scan completed in {report['scan_seconds']:.2f}s{c.RESET}")

    if incomplete_scans(report):
        add(f"{c.YELLOW}Partial scan: {', '.join(incomplete_scans(report))}.{c.RESET}")

    for note in _scan_notes(report, verbose):
        add(f"  {note}")

    # 1. System Overview
    header("1. System Overview")
    add(f"  Chip / Model : {sys_info['chip']} ({sys_info['model']}, {sys_info['arch']})")
    add(f"  macOS        : {sys_info['macos_version']} (Build {sys_info['build_version']})")
    add(f"  Rosetta 2    : {'Installed' if sys_info['rosetta_installed'] else 'Not installed'}")
    if sys_info.get("shell_translated"):
        add(f"  {c.YELLOW}Warning      : Current terminal is running under Rosetta (x86_64)!{c.RESET}")
    add(
        f"  {c.DIM}Note: Both 'Apple Silicon' and 'Universal' apps contain native ARM64 code "
        f"but may still rely on Intel helpers.{c.RESET}"
    )

    # 2. Inspection Summary
    header("2. Inspection Findings")
    n_arm = counts.get("apple_silicon", 0)
    n_uni = counts.get("universal", 0)
    n_intel = counts.get("intel_only", 0)
    n_32 = counts.get("legacy_32bit", 0)
    n_steam_sc = counts.get("steam_shortcut", 0)

    add(
        f"  {c.GREEN}Native main binaries (/Applications & ~/Applications){c.RESET} : "
        f"{n_arm} Apple Silicon + {n_uni} Universal = {c.BOLD}{n_arm + n_uni}{c.RESET} apps"
        + (f" (+{n_steam_sc} Steam shortcut(s))" if n_steam_sc else "")
    )
    add(f"  Embedded Intel helpers                     : {len(embedded_helpers(report))}")
    intel_col = c.RED if n_intel else c.GREEN
    add(
        f"  {intel_col}Intel-Only in /Applications{c.RESET}                : {c.BOLD}{n_intel}{c.RESET} app(s)"
        + (f" + {n_32} legacy 32-bit" if n_32 else "")
    )
    add(
        f"  Universal Apps Forced to Rosetta           : "
        f"{len(report['forced_rosetta']['forced_universal'])}"
    )
    add(f"  Running Under Rosetta Right Now            : {len(running)} binary group(s)")
    add(
        f"  Active Intel LaunchAgents / LaunchDaemons  : "
        f"{sum(1 for x in report['launch_items'] if not x['disabled'])}"
    )
    if brew["intel_brew_present"]:
        add(
            f"  {c.RED}Intel Homebrew (/usr/local){c.RESET}                : "
            f"{c.BOLD}DETECTED{c.RESET} ({brew['intel_formula_count']} formulae, "
            f"{len(brew['intel_leaves'])} leaves, {brew['intel_cask_count']} casks)"
        )
        add(
            f"  Native Homebrew (/opt/homebrew)            : "
            + (
                f"{c.GREEN}Installed ({brew['arm_formula_count']} formulae){c.RESET}"
                if brew["arm_brew_present"]
                else f"{c.YELLOW}Not installed yet{c.RESET}"
            )
        )
    elif brew["arm_brew_present"]:
        add(f"  {c.GREEN}Homebrew (/opt/homebrew){c.RESET}                   : Native ({brew['arm_formula_count']} formulae)")

    # Running Rosetta details (important live evidence!)
    if running:
        add(f"\n  {c.BOLD}Currently Running Under Rosetta 2:{c.RESET}")
        for p in running:
            cnt = len(p["pids"])
            suffix = f" ({cnt} processes)" if cnt > 1 else " (1 process)"
            if p["binary_status"] == "universal":
                why = (
                    f"inherited from {p['rosetta_ancestor']}"
                    if p.get("rosetta_ancestor")
                    else "inherited from Rosetta parent or Get Info"
                )
                add(f"    {c.YELLOW}•{c.RESET} {p['name']}{suffix} [Universal running via Rosetta — {why}]")
            else:
                add(f"    {c.RED}•{c.RESET} {p['name']}{suffix} [Intel-only]")
                add(f"      {c.DIM}{p['path']}{c.RESET}")

    # Verbose inspection lists
    if verbose:
        if brew.get("intel_leaves"):
            add(f"\n  {c.DIM}Intel Homebrew Leaves ({len(brew['intel_leaves'])}): {', '.join(brew['intel_leaves'])}{c.RESET}")
        if brew.get("intel_casks"):
            add(f"  {c.DIM}Intel Homebrew Casks: {', '.join(brew['intel_casks'])}{c.RESET}")
        add(f"\n  {c.DIM}Universal Apps ({n_uni}):{c.RESET}")
        for a in sorted([x for x in primary_apps if x["status"] == "universal"], key=lambda x: x["name"].lower()):
            add(f"    • {a['name']} ({a['path']})")
        add(f"\n  {c.DIM}Apple Silicon Apps ({n_arm}):{c.RESET}")
        for a in sorted([x for x in primary_apps if x["status"] == "apple_silicon"], key=lambda x: x["name"].lower()):
            add(f"    • {a['name']} ({a['path']})")

    # 3. Overall Lift Estimate
    header("3. Lift Assessment")
    lvl_col = c.GREEN if lift["score"] <= 3 else (c.YELLOW if lift["score"] <= 8 else c.RED)
    add(f"  Estimated Lift : {c.BOLD}{lvl_col}{lift['level']}{c.RESET} (score: {lift['score']})")
    if lift["reasons"]:
        add("  Key Drivers    :")
        for r in lift["reasons"]:
            add(f"    • {r}")
    elif not incomplete_scans(report) and not report.get("scan_warnings"):
        add("  No scored blockers. Check any remaining review items below.")

    # 4. Programmatic Actions (what `goodbye-rosetta apply` WILL automate)
    header("4. Programmatic Migration Plan (Automated by `goodbye-rosetta apply`)")
    auto_steps = plan["automated_steps"]
    if auto_steps:
        add(f"  {c.GREEN}{len(auto_steps)} step(s) can be executed programmatically with interactive confirmations:{c.RESET}")
        for idx, step in enumerate(auto_steps, 1):
            tag = f" {c.YELLOW}[prompts before destructive action]{c.RESET}" if step.get("destructive") else ""
            add(f"\n  {c.BOLD}{idx}. {step['title']}{c.RESET}{tag}")
            add(f"     {step['summary']}")
            details = step.get("details", {})
            if step["id"] == "reinstall_homebrew_packages":
                fl = details.get("install_formulae", [])
                preview = ", ".join(fl if verbose else fl[:18])
                more = f" (+{len(fl) - 18} more; use --verbose)" if len(fl) > 18 and not verbose else ""
                if details.get("required_taps"):
                    add(f"     Required taps — {', '.join(details['required_taps'])}")
                if fl:
                    add(f"     {c.DIM}Formulae : {preview}{more}{c.RESET}")
                if details.get("install_casks"):
                    add(f"     {c.DIM}Casks    : {', '.join(details['install_casks'])}{c.RESET}")
                for k, v in details.get("skip_formulae", {}).items():
                    add(f"     {c.DIM}Skip     : {k} ({v}){c.RESET}")
                for k, v in details.get("skip_casks", {}).items():
                    add(f"     {c.DIM}Skip cask: {k} ({v}){c.RESET}")
            elif step["id"] == "update_shell_configs" and details.get("shell_files"):
                add(f"     {c.DIM}Files    : {', '.join(details['shell_files'])}{c.RESET}")
            elif step["id"] == "cleanup_leftovers":
                for it in details.get("items", []):
                    add(f"     {c.DIM}• {it['path']} — {it['reason']} [{it['action']}]{c.RESET}")
    else:
        add(f"  {c.GREEN}Nothing requires programmatic migration.{c.RESET}")

    # 5. User-Only / Manual Actions
    header("5. User-Only Migration Steps (Manual — Not Executed Automatically)")
    manual_steps = plan["manual_steps"]
    if manual_steps:
        add(f"  {c.YELLOW}{len(manual_steps)} item(s) require manual review, vendor updates, or rebuilds:{c.RESET}")
        for idx, ms in enumerate(manual_steps, 1):
            add(f"\n  {c.BOLD}{idx}. [{ms['category']}] {ms['item']}{c.RESET}")
            add(f"     {c.DIM}Path   : {ms['path']}{c.RESET}")
            if verbose:
                for path in ms.get("bundles", []):
                    add(f"       • {path}")
            add(f"     Why    : {ms['reason']}")
            add(f"     Action : {ms['action']}")
    else:
        add(f"  {c.GREEN}No manual user-only migration steps required!{c.RESET}")

    # 6. Non-Blocking Notes
    non_blocking = plan["non_blocking_notes"]
    if non_blocking:
        header("6. Non-Blocking / Safe-to-Ignore Items")
        for nb in non_blocking:
            add(f"  {c.DIM}• [{nb['category']}] {nb['item']} — {nb['note']}{c.RESET}")

    add("")
    return "\n".join(out)


def render_plan_markdown(
    report: Dict[str, Any],
    plan: Dict[str, Any],
    verbose: bool = False,
) -> str:
    """Render the inspection & plan as clean GitHub-flavored Markdown."""
    sys_info = report["system"]
    counts = report["applications"]["counts"]
    brew = report["homebrew"]
    lift = report["lift_assessment"]

    lines: List[str] = [
        "# Goodbye Rosetta — Apple Silicon Readiness & Migration Plan",
        "",
        f"- **Chip / Model:** {sys_info['chip']} (`{sys_info['model']}`, `{sys_info['arch']}`)",
        f"- **macOS:** {sys_info['macos_version']} (Build `{sys_info['build_version']}`)",
        f"- **Rosetta 2:** {'Installed' if sys_info['rosetta_installed'] else 'Not installed'}",
        f"- **Estimated Lift:** **{lift['level']}** (score: `{lift['score']}`)",
        "",
        "**Scan coverage** — " + (", ".join(incomplete_scans(report)) or "All scanners ran"),
        *("- " + note for note in _scan_notes(report, verbose)),
        "",
        "## Inspection Summary",
        "",
        "| Area | Status |",
        "| :--- | :--- |",
        f"| `/Applications` & `~/Applications` | {counts.get('apple_silicon', 0)} Apple Silicon + {counts.get('universal', 0)} Universal main binaries; **{counts.get('intel_only', 0)} Intel-only** |",
        f"| Forced-Rosetta Universal Apps | {len(report['forced_rosetta']['forced_universal'])} |",
        f"| Currently Running Rosetta Processes | {len(report['running_rosetta'])} binary group(s) |",
        f"| Active Intel LaunchAgents / LaunchDaemons | {sum(1 for x in report['launch_items'] if not x['disabled'])} |",
        f"| Homebrew | {'**Intel at `/usr/local`** (' + str(brew['intel_formula_count']) + ' formulae, ' + str(len(brew['intel_leaves'])) + ' leaves)' if brew['intel_brew_present'] else ('Native `/opt/homebrew`' if brew['arm_brew_present'] else 'Not installed')} |",
        "",
        "## Programmatic Plan (Automated by `goodbye-rosetta apply`)",
        "",
    ]

    if plan["automated_steps"]:
        for idx, s in enumerate(plan["automated_steps"], 1):
            lines.append(f"{idx}. **{s['title']}** — {s['summary']}")
            if s["id"] == "reinstall_homebrew_packages" and s["details"].get("required_taps"):
                lines.append("   - Required taps — " + ", ".join(s["details"]["required_taps"]))
            if s["id"] == "reinstall_homebrew_packages" and verbose:
                lines.append(f"   - Formulae: `{'`, `'.join(s['details'].get('install_formulae', []))}`")
                if s["details"].get("install_casks"):
                    lines.append(f"   - Casks: `{'`, `'.join(s['details'].get('install_casks', []))}`")
            elif s["id"] == "cleanup_leftovers":
                for it in s["details"].get("items", []):
                    lines.append(f"   - `{it['path']}` — {it['reason']} (*{it['action']}*)")
    else:
        lines.append("_No programmatic migration steps needed._")

    lines += ["", "## User-Only Migration Steps (Manual)", ""]
    if plan["manual_steps"]:
        for idx, ms in enumerate(plan["manual_steps"], 1):
            lines.append(f"{idx}. **[{ms['category']}] {ms['item']}** (`{ms['path']}`)")
            if verbose:
                lines.extend(f"   - `{path}`" for path in ms.get("bundles", []))
            lines.append(f"   - **Why:** {ms['reason']}")
            lines.append(f"   - **Action:** {ms['action']}")
    else:
        lines.append("_No manual migration steps needed._")

    if plan["non_blocking_notes"]:
        lines += ["", "## Non-Blocking / Safe to Ignore", ""]
        for nb in plan["non_blocking_notes"]:
            lines.append(f"- **[{nb['category']}] {nb['item']}**: {nb['note']}")

    lines.append("")
    return "\n".join(lines)


def _archive_group_root(path_str: str) -> str:
    path = Path(path_str)
    for parent in path.parents:
        if (parent.name in ("anaconda2", "anaconda3")
                or parent.name.startswith("miniconda")
                or "Previously Relocated Items" in parent.name):
            return str(parent)
    return str(path.parent)


def _group_archive_paths(paths: List[str]) -> List[str]:
    groups: Dict[str, int] = {}
    for p in paths:
        root = _archive_group_root(p)
        groups[root] = groups.get(root, 0) + 1
    return [
        f"{root} ({count} archived bundle{'s' if count != 1 else ''}; use --verbose to list)"
        for root, count in sorted(groups.items())
    ]


def _annotate_rosetta_path(item: str) -> str:
    if (
        "/.goodbye-rosetta/quarantine/" in item
        or "/.migration-buddy/quarantine/" in item
        or ("/quarantine/" in item and "/deleted/" in item)
    ):
        return f"{item}  (pre-migration process still in memory — restart app/IDE or reboot to clear)"
    return item


def render_verify_diff(diff: Dict[str, Any], use_color: bool = True, verbose: bool = False) -> str:
    """Render before/after comparison for `goodbye-rosetta verify --baseline`."""
    c = Colors(use_color)
    brew_counts = diff.get("homebrew_resolved_counts")
    resolved_parts: List[str] = []
    for cat, buckets in diff["categories"].items():
        n = len(buckets["resolved"])
        if not n:
            continue
        if cat == "Intel Homebrew" and brew_counts and (brew_counts.get("formulae") or brew_counts.get("casks")):
            resolved_parts.append(
                f"Intel Homebrew ({brew_counts['formulae']} formulae, {brew_counts['casks']} cask(s))"
            )
        elif cat == "Intel Homebrew":
            resolved_parts.append("Intel Homebrew")
        else:
            resolved_parts.append(f"{cat} ({n})")

    running_rem = len(diff["categories"].get("Running Rosetta Processes", {}).get("remaining", []))
    archive_raw = diff["categories"].get("Archived or Runtime Apps", {}).get("remaining", [])
    archive_groups = len(_group_archive_paths(archive_raw)) if archive_raw else 0
    other_manual = sum(
        len(buckets["remaining"])
        for cat, buckets in diff["categories"].items()
        if cat not in ("Running Rosetta Processes", "Archived or Runtime Apps")
    )
    manual_total = other_manual + archive_groups
    rem_parts: List[str] = []
    if running_rem:
        rem_parts.append(f"{running_rem} running Rosetta process(es)")
    if manual_total:
        archive_detail = (
            f" (incl. {archive_groups} archived folder{'s' if archive_groups != 1 else ''} "
            f"with {len(archive_raw)} bundles)"
            if archive_groups and len(archive_raw) > archive_groups
            else ""
        )
        rem_parts.append(f"{manual_total} manual item(s){archive_detail}")

    resolved_summary = ", ".join(resolved_parts) if resolved_parts else "none yet"
    remaining_summary = ", ".join(rem_parts) if rem_parts else "none"
    lines = [
        f"{c.BOLD}Goodbye Rosetta — Before vs. After Verification{c.RESET}",
        f"  Baseline Lift : {diff['baseline_level']} (score: {diff['baseline_score']})",
        f"  Current Lift  : {diff['current_level']} (score: {diff['current_score']})",
        f"  Resolved      : {c.GREEN}{resolved_summary}{c.RESET}",
        f"  Remaining     : {c.YELLOW}{remaining_summary}{c.RESET}"
        + (f"  |  {c.RED}{diff['total_new']} new{c.RESET}" if diff["total_new"] else ""),
        "",
    ]
    lines.extend(_scan_notes(diff, verbose=verbose))
    has_quarantined_proc = False
    for category, items in diff.get("unknown_items", {}).items():
        for item in items:
            annotated = _annotate_rosetta_path(item) if category == "Running Rosetta Processes" else item
            if annotated != item:
                has_quarantined_proc = True
            lines.append(f"  {c.YELLOW}[UNKNOWN]{c.RESET} {category} — {annotated}")
    for category, gaps in diff.get("unknown_categories", {}).items():
        lines.append(f"  {c.YELLOW}[UNKNOWN]{c.RESET} {category} — {', '.join(gaps)}")
    if not diff["categories"] and not any(diff.get(key) for key in (
            "unknown_categories", "unknown_items", "scan_warnings")):
        lines.append(f"  {c.GREEN}Zero Intel blockers in both baseline and current scan!{c.RESET}")
        return "\n".join(lines)

    # Show resolved items first so users immediately see progress, then active Rosetta processes, then manual leftovers.
    def _cat_order(pair):
        cat, buckets = pair
        has_resolved = bool(buckets["resolved"])
        is_running = cat == "Running Rosetta Processes"
        return (0 if has_resolved else (1 if is_running else 2), cat)

    grouped_archives = False
    for cat, buckets in sorted(diff["categories"].items(), key=_cat_order):
        lines.append(f"{c.BOLD}{c.CYAN}=== {cat} ==={c.RESET}")
        for status_key, tag, color in (
            ("resolved", "[RESOLVED] ", c.GREEN),
            ("remaining", "[REMAINING]", c.YELLOW),
            ("new", "[NEW]      ", c.RED),
        ):
            entries = list(buckets[status_key])
            if cat == "Archived or Runtime Apps" and not verbose and len(entries) > 1:
                entries = _group_archive_paths(entries)
                grouped_archives = True
            for item in entries:
                if cat == "Intel Homebrew" and status_key == "resolved" and brew_counts:
                    item = f"{item} — {brew_counts['formulae']} formulae, {brew_counts['casks']} cask(s)"
                elif cat == "Running Rosetta Processes":
                    annotated = _annotate_rosetta_path(item)
                    if annotated != item:
                        has_quarantined_proc = True
                    item = annotated
                lines.append(f"  {color}{tag}{c.RESET} {item}")
        lines.append("")

    # Helpful orientation & next-steps footer so users aren't confused by remaining manual items or quarantine.
    footer: List[str] = []
    has_running_rosetta = has_quarantined_proc or bool(
        diff["categories"].get("Running Rosetta Processes", {}).get("remaining")
        or diff["categories"].get("Running Rosetta Processes", {}).get("new")
    )
    if has_running_rosetta:
        footer.append("Restart open apps/IDEs (or reboot) so pre-migration Rosetta processes respawn natively on Apple Silicon.")
    if diff["total_remaining"] > 0:
        footer.append(
            "Remaining items above are outstanding manual / user-only items (third-party apps, custom builds, "
            "old archives/runtimes, or vendor-managed helpers) that `goodbye-rosetta` does not remove automatically "
            "— review and update or delete them manually if unused (they are not caused by files sitting in quarantine)."
        )
    if grouped_archives:
        footer.append("Run `goodbye-rosetta verify --baseline <file> --verbose` to list every individual archived bundle.")
    if diff["total_resolved"] > 0:
        footer.append(
            "Once you've used your migrated Mac for a few days and everything works cleanly, reclaim quarantine disk space with "
            "`goodbye-rosetta rollback list` and `goodbye-rosetta rollback delete`."
        )
    if footer:
        lines.append(f"{c.BOLD}=== Next Steps & Notes ==={c.RESET}")
        for note in footer:
            lines.append(f"  • {note}")
    return "\n".join(lines)
