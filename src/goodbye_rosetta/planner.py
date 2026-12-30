"""Data-driven migration planner separating programmatic vs. user-only steps.

Takes any Mac's audit report and produces:
  1. A structured migration plan (automated_steps, manual_steps, non_blocking_notes)
     used by both `goodbye-rosetta plan` and `goodbye-rosetta apply`.
  2. Optional standalone Bash script export (`--save-script`) for users who prefer
     to inspect and edit a flat shell script before running it.
"""

from __future__ import annotations

import shlex
import json
from pathlib import Path
from typing import Any, Dict, List

from .macho import is_intel_problem
from .audit import embedded_helpers
from .quarantine import fingerprint
from .utils import valid_package

# Known deprecated/superseded Homebrew formulae & casks (generic across Macs)
DEPRECATED_FORMULAE_IF_REPLACED = {
    "p7zip": ("sevenzip", "deprecated in Homebrew; replaced by 'sevenzip'"),
}
DEPRECATED_INTEL_CASKS = {
    "java8": "deprecated Intel-only cask (install a modern ARM64 JDK such as temurin instead)",
    "java": "legacy Java cask (prefer temurin)",
}

# Known system-level support helper path prefixes handled by vendor updaters
VENDOR_UPDATER_HINTS = {
    "/Library/Application Support/Adobe/": "Keep Adobe apps updated via Creative Cloud / Acrobat's built-in updater",
    "/Library/Application Support/Microsoft/": "Keep Microsoft apps updated via Microsoft AutoUpdate",
}


def _select_exclusions(requested, packages, flag):
    pkg_set = set(packages)
    names = set()
    for name in requested:
        if not valid_package(name):
            raise ValueError(f"Unknown or ambiguous {flag} {name!r}. Check the planned package names.")
        if name in pkg_set:
            names.add(name)
            continue
        matches = {p for p in packages if p.split("/")[-1] == name}
        if len(matches) != 1:
            raise ValueError(f"Unknown or ambiguous {flag} {name!r}. Check the planned package names.")
        names.update(matches)
    return sorted(names)


def _collect_homebrew_plan(report: Dict[str, Any], formulae=(), cask_names=()) -> Dict[str, Any]:
    brew = report.get("homebrew", {})
    leaves: List[str] = list(brew.get("intel_leaves", []))
    opt_formulae: List[str] = list(brew.get("intel_path_opt_formulae", []))
    casks: List[str] = list(brew.get("intel_casks", []))

    excluded_f = _select_exclusions(formulae, leaves + opt_formulae, "--skip-formula")
    excluded_c = _select_exclusions(cask_names, casks, "--skip-cask")
    skip_formulae = dict.fromkeys(excluded_f, "Explicitly excluded with --skip-formula")
    install_formulae: List[str] = []
    leaves_set = set(leaves) - set(excluded_f)

    for f in leaves:
        if f in skip_formulae:
            continue
        if f in DEPRECATED_FORMULAE_IF_REPLACED:
            replacement, reason = DEPRECATED_FORMULAE_IF_REPLACED[f]
            if replacement in leaves_set:
                skip_formulae[f] = reason
                continue
        install_formulae.append(f)

    extra_formulae: List[str] = []
    for opt_f in opt_formulae:
        if opt_f not in install_formulae and opt_f not in skip_formulae:
            extra_formulae.append(opt_f)
            install_formulae.append(opt_f)

    skip_casks = dict.fromkeys(excluded_c, "Explicitly excluded with --skip-cask")
    install_casks: List[str] = []
    for c in casks:
        if c in skip_casks:
            continue
        if c in DEPRECATED_INTEL_CASKS:
            skip_casks[c] = DEPRECATED_INTEL_CASKS[c]
        else:
            install_casks.append(c)

    return {
        "explicit_exclusions": {"--skip-formula": excluded_f, "--skip-cask": excluded_c},
        "required_taps": sorted({p.rsplit("/", 1)[0] for p in install_formulae + install_casks if "/" in p}),
        "install_formulae": install_formulae,
        "extra_formulae": extra_formulae,
        "skip_formulae": skip_formulae,
        "install_casks": install_casks,
        "skip_casks": skip_casks,
        "data_dirs": list(brew.get("intel_data_dirs", [])),
        "shell_files": list(brew.get("shell_refs_usr_local", [])),
    }


def _is_vagrant_binary(entry: Dict[str, Any]) -> bool:
    p = entry.get("path", "")
    r = entry.get("resolved", "")
    return entry.get("name") == "vagrant" and (
        "/opt/vagrant/" in r or p == "/usr/local/bin/vagrant"
    )


def _optional_plugins(report: dict, preserve_rollback: bool) -> List[dict]:
    """Only offer the exact inspected user plug-in, never its enclosing archive."""
    items = []
    library = Path.home() / "Library"
    for category, entries in report.get("plugins_and_drivers", {}).items():
        for item in entries:
            path = Path(item["path"])
            if (category != "Kernel Extensions (Legacy)" and item.get("likely_obsolete")
                    and library in path.parents and ".." not in path.parts):
                sha256 = item.get("sha256")
                if not sha256 and path.exists() and not path.is_symlink():
                    try:
                        sha256 = fingerprint(path)
                    except (OSError, ValueError):
                        sha256 = None
                items.append({
                    "path": str(path), "requires_sudo": False, "file_version": item.get("file_version"),
                    "sha256": sha256,
                    "reason": f"{category}, modified {item.get('mtime_year')}. Confirm it is no longer needed.",
                    "action": "Move to rollback quarantine" if preserve_rollback else "Move to macOS Trash",
                })
    return items


def build_migration_plan(
    report: Dict[str, Any],
    preserve_rollback: bool = True,
    *, skip_formulae=(), skip_casks=(),
) -> Dict[str, Any]:
    """Build a structured migration plan distinguishing automated vs. user-only steps."""
    automated: List[Dict[str, Any]] = []
    manual: List[Dict[str, Any]] = []
    non_blocking: List[Dict[str, Any]] = []

    brew = report.get("homebrew", {})
    brew_plan = _collect_homebrew_plan(report, skip_formulae, skip_casks)
    cli_block = report.get("cli_and_runtimes", {})
    apps_block = report.get("applications", {})

    # ------------------------------------------------------------------
    # AUTOMATED / PROGRAMMATIC STEPS (executable by `goodbye-rosetta apply`)
    # ------------------------------------------------------------------

    has_brew_migration = bool(brew.get("intel_brew_present"))
    standalone_bins = cli_block.get("standalone_intel_bins", [])
    vagrant_bins = [b for b in standalone_bins if _is_vagrant_binary(b)]
    other_standalone_bins = [b for b in standalone_bins if not _is_vagrant_binary(b)]
    leftovers = _optional_plugins(report, preserve_rollback)

    omissions = {key: brew_plan[key] for key in ("skip_formulae", "skip_casks")}
    if has_brew_migration:
        automated.append({
            "id": "backup",
            "title": "Back up Intel Homebrew state, global npm list & shell configs",
            "destructive": False,
            "summary": (
                "Saves Brewfile, leaves, casks, taps, services, exclusions, optional npm inventory, "
                "and copies of shell startup files into ~/goodbye-rosetta-backup-<timestamp>/."
            ),
            "details": {
                "shell_files": brew_plan["shell_files"],
                "data_dirs": brew_plan["data_dirs"],
                "intel_leaves": brew.get("intel_leaves", []),
                "intel_casks": brew.get("intel_casks", []),
                "intel_installed": brew.get("intel_installed"),
                "intel_taps": brew.get("intel_taps", []),
                **omissions,
            },
        })

        if not brew.get("arm_brew_present"):
            automated.append({
                "id": "install_arm_homebrew",
                "title": "Install native Apple Silicon Homebrew (/opt/homebrew)",
                "destructive": False,
                "summary": (
                    "Runs the official Homebrew installer natively under `arch -arm64` "
                    "into /opt/homebrew (leaves /usr/local untouched until verified)."
                ),
                "details": {},
            })

        if brew_plan["install_formulae"] or brew_plan["install_casks"] or any(omissions.values()):
            skip_notes = []
            if brew_plan["skip_formulae"]:
                skip_notes.append(
                    "skipping formulae: " + ", ".join(brew_plan["skip_formulae"].keys())
                )
            if brew_plan["skip_casks"]:
                skip_notes.append(
                    "skipping casks: " + ", ".join(brew_plan["skip_casks"].keys())
                )
            skip_str = f" ({'; '.join(skip_notes)})" if skip_notes else ""
            automated.append({
                "id": "reinstall_homebrew_packages",
                "title": (
                    f"Check {len(brew_plan['install_formulae'])} formulae & "
                    f"{len(brew_plan['install_casks'])} cask(s) natively in /opt/homebrew"
                ),
                "destructive": False,
                "summary": (
                    f"Installs missing packages only, with confirmation for required taps{skip_str}."
                ),
                "details": brew_plan,
            })

        automated.append({
            "id": "update_shell_configs",
            "title": "Update shell startup files to prefer /opt/homebrew over /usr/local",
            "destructive": False,
            "summary": (
                "Adds `eval \"$(/opt/homebrew/bin/brew shellenv)\"` to ~/.zprofile and previews "
                "shellenv edits and simple PATH changes for verified native opt directories."
            ),
            "details": {
                "shell_files": brew_plan["shell_files"],
            },
        })

    if vagrant_bins:
        automated.append({
            "id": "migrate_vagrant",
            "title": "Migrate or remove Intel Vagrant (/opt/vagrant)",
            "destructive": True,
            "summary": (
                "Offers to remove Intel /opt/vagrant & /usr/local/bin/vagrant and optionally "
                "install native Apple Silicon Vagrant via Homebrew (hashicorp/tap/hashicorp-vagrant)."
            ),
            "details": {"binaries": vagrant_bins},
        })

    if has_brew_migration:
        for formula, reason in brew_plan["skip_formulae"].items():
            manual.append({"category": "Skipped Intel formula", "item": formula,
                           "path": f"/usr/local/Cellar/{formula.split('/')[-1]}", "reason": reason,
                           "action": "Check the native replacement before retiring Intel Homebrew."})
        for cask, reason in brew_plan["skip_casks"].items():
            manual.append({"category": "Skipped Intel cask", "item": cask,
                           "path": f"/usr/local/Caskroom/{cask.split('/')[-1]}", "reason": reason,
                           "action": "Check the native replacement before retiring Intel Homebrew."})
        for untracked in brew.get("intel_untracked_cellar", []):
            manual.append({
                "category": "Untracked Intel Homebrew formula",
                "item": untracked,
                "path": f"/usr/local/Cellar/{untracked}",
                "reason": "Present in /usr/local/Cellar but not reported by Homebrew metadata (removed or untapped formula).",
                "action": "Review whether you still need this tool; reinstall via its current tap/installer if needed.",
            })
        for untracked in brew.get("intel_untracked_caskroom", []):
            manual.append({
                "category": "Untracked Intel Homebrew cask",
                "item": untracked,
                "path": f"/usr/local/Caskroom/{untracked}",
                "reason": "Present in /usr/local/Caskroom but not reported by Homebrew metadata (removed or untapped cask).",
                "action": "Review whether you still need this app; reinstall natively if needed.",
            })
        manual.append({
            "category": "Homebrew path review", "item": "Local tools and keg-only paths",
            "path": ", ".join(brew_plan["shell_files"]) or "Shell startup files",
            "reason": "Later startup files may override earlier Homebrew settings.",
            "action": "Check custom /usr/local paths and native tools in a fresh shell before removal.",
        })
        data_warn = ""
        if brew_plan["data_dirs"]:
            data_warn = (
                f" WARNING: local data dir(s) detected ({', '.join(brew_plan['data_dirs'])}) — "
                "back up databases before proceeding!"
            )
        if preserve_rollback:
            brew_remove_title = "Quarantine legacy Intel Homebrew (/usr/local) for rollback [extra confirmation]"
            brew_remove_summary = (
                "Stops Intel brew services and moves /usr/local Homebrew directories & symlink map "
                "into the rollback quarantine (reversible via `goodbye-rosetta rollback`; permanent "
                f"deletion via `goodbye-rosetta rollback delete`).{data_warn}"
            )
        else:
            brew_remove_title = "Uninstall legacy Intel Homebrew (/usr/local) [extra confirmation]"
            brew_remove_summary = (
                "Stops Intel brew services and runs Homebrew's official uninstaller with "
                "--path=/usr/local. Prompted separately so you can test /opt/homebrew in a "
                f"new Terminal first.{data_warn}"
            )
        automated.append({
            "id": "uninstall_intel_homebrew",
            "title": brew_remove_title,
            "destructive": True,
            "summary": brew_remove_summary,
            "details": {
                "data_dirs": brew_plan["data_dirs"],
                **omissions,
            },
        })

    if leftovers:
        automated.append({
            "id": "cleanup_leftovers",
            "title": f"Review {len(leftovers)} older user plug-in(s)",
            "destructive": True,
            "summary": "Review each bundle and its contents. Age alone cannot establish usage.",
            "details": {"items": leftovers},
        })

    for helper in embedded_helpers(report):
        manual.append({
            "category": "Embedded Intel helper", "item": helper["name"], "path": helper["path"],
            "reason": "The main app has native code but includes an Intel-only helper.",
            "action": "Update the parent app and check the helper with the vendor.",
        })
    archives = {}
    for app in apps_block.get("leftover_intel_apps", []):
        path = Path(app["path"])
        parent = next((p for p in path.parents if p.name in ("anaconda2", "anaconda3")
                       or p.name.startswith("miniconda") or "Previously Relocated Items" in p.name),
                      path.parent)
        archives.setdefault(parent, []).append(str(path))
    for parent, bundles in sorted(archives.items()):
        manual.append({
            "category": "Archived or runtime apps", "item": f"{parent.name} ({len(bundles)} bundles)",
            "path": str(parent), "bundles": sorted(bundles),
            "reason": "Intel bundles were found inside an archive or runtime.",
            "action": "Use --verbose to review each bundle individually. Keep the environment intact.",
        })

    # 1. Universal apps forced to Rosetta
    for item in report.get("forced_rosetta", {}).get("forced_universal", []):
        manual.append({
            "category": "Forced-Rosetta Universal App (5-second fix)",
            "item": item["name"],
            "path": item["path"],
            "reason": f"Universal binary forced to x86_64 via {item['source']}.",
            "action": "In Finder, select the app -> press Cmd+I (Get Info) -> uncheck 'Open using Rosetta'.",
        })

    # 2. Intel-only GUI apps in /Applications & ~/Applications
    for app in apps_block.get("primary_apps", []):
        if is_intel_problem(app["status"]) and not app.get("is_game"):
            lu = f" (last used: {app['last_used']})" if app.get("last_used") else ""
            manual.append({
                "category": "Intel-Only Desktop App",
                "item": app["name"],
                "path": app["path"],
                "reason": f"Intel-only binary{lu}; will stop opening when Rosetta 2 is removed.",
                "action": (
                    "Check vendor website or Mac App Store for an Apple Silicon / Universal update, "
                    "find a native alternative, or move to Trash if you no longer use it."
                ),
            })

    # 3. Intel-only apps found outside /Applications
    for app in apps_block.get("other_intel_apps", []):
        if app.get("is_game"):
            continue
        p = app["path"]
        lu = f" (last used: {app['last_used']})" if app.get("last_used") else ""
        is_dev_build = "/dist/" in p or "/build/" in p
        action = (
            "Rebuild this app from source after switching to native Apple Silicon Python/toolchains."
            if is_dev_build
            else "Update via vendor if an Apple Silicon version exists, or drag to Trash if unused."
        )
        manual.append({
            "category": "Intel-Only App (Outside /Applications)",
            "item": app["name"],
            "path": p,
            "reason": f"Intel-only app bundle{lu}.",
            "action": action,
        })

    # 4. Vendor-managed Application Support helpers (e.g. Adobe licensing helpers)
    vendor_groups: Dict[str, List[str]] = {}
    for app in apps_block.get("support_intel_apps", []):
        p = app["path"]
        for prefix, hint in VENDOR_UPDATER_HINTS.items():
            if p.startswith(prefix):
                vendor_groups.setdefault(prefix, []).append(app["name"])
                break
        else:
            manual.append({
                "category": "Intel support helper", "item": app["name"], "path": p,
                "reason": f"Intel helper. Last used {app.get('last_used') or 'unknown'}.",
                "action": "Review its parent application and vendor updates before removing it.",
            })
    for prefix, names in sorted(vendor_groups.items()):
        manual.append({
            "category": "Vendor-Managed Support Helpers",
            "item": f"{Path(prefix.rstrip('/')).name} ({len(names)} helper apps)",
            "path": prefix.rstrip("/"),
            "reason": f"Intel helper apps bundled by vendor: {', '.join(sorted(set(names)))}.",
            "action": VENDOR_UPDATER_HINTS[prefix] + " ahead of macOS 28.",
        })

    # 5. Active Intel LaunchAgents / LaunchDaemons
    for item in report.get("launch_items", []):
        if item.get("disabled"):
            continue
        manual.append({
            "category": f"Active {item['scope']}",
            "item": item["label"],
            "path": item["plist"],
            "reason": f"Launches Intel-only binary: {item['executable']}.",
            "action": "Update the parent application to an Apple Silicon build, or unload and remove this plist if the app is gone.",
        })

    # 6. Active Plugins, Printer/Scanner Drivers, Audio Plugins, JVMs
    for cat, entries in sorted(report.get("plugins_and_drivers", {}).items()):
        for it in entries:
            if cat == "Kernel Extensions (Legacy)" or any(x["path"] == it["path"] for x in leftovers):
                continue
            action = (
                "Remove legacy Intel printer driver and re-add printer using macOS built-in AirPrint / IPP Everywhere, "
                "or install an Apple Silicon driver from the manufacturer."
                if cat == "Printer Drivers"
                else "Download an Apple Silicon / Universal update from the plugin or vendor website, or delete if unused."
            )
            manual.append({
                "category": cat,
                "item": it["name"],
                "path": it["path"],
                "reason": f"Intel-only {cat.lower()} binary.",
                "action": action,
            })

    # 7. MacPorts (if Intel)
    if brew.get("macports_intel_present"):
        manual.append({
            "category": "Intel MacPorts",
            "item": "MacPorts (/opt/local)",
            "path": "/opt/local",
            "reason": "MacPorts installation is x86_64.",
            "action": "Follow MacPorts official migration guide (save `port -qv installed`, reinstall arm64 MacPorts, restore ports).",
        })

    for rt in cli_block.get("intel_runtimes", []):
        manual.append({
            "category": "Intel language runtime", "item": rt["runtime"], "path": rt["path"],
            "reason": f"Intel interpreter modified {rt.get('mtime_year') or 'at an unknown date'}.",
            "action": "Review dependent projects, export environments, then recreate them natively.",
        })

    # 9. Non-Vagrant standalone Intel CLI binaries
    for b in other_standalone_bins:
        resolved = b.get("resolved", "")
        is_app_helper = ".app/Contents/" in resolved
        action = (
            "Managed by its parent .app bundle — keep that app updated (auxiliary helper binary)."
            if is_app_helper
            else "Reinstall an Apple Silicon / Universal build of this CLI tool, or delete it if no longer needed."
        )
        manual.append({
            "category": "Standalone Intel CLI Binary",
            "item": b["name"],
            "path": b["path"] + (f" -> {resolved}" if resolved else ""),
            "reason": "Intel-only CLI binary outside Homebrew.",
            "action": action,
        })

    # 10. Post-migration developer environment note (when Homebrew is being migrated)
    if has_brew_migration:
        manual.append({
            "category": "Post-Migration Restart & Virtualenvs",
            "item": "Terminal, IDEs, MCP servers & project virtualenvs",
            "path": "(active sessions & local project venvs)",
            "reason": (
                "Existing Python/Poetry virtualenvs referencing /usr/local/opt/python@... and "
                "running IDE/MCP processes spawned by Intel Node/Python will keep using Rosetta until restarted/recreated."
            ),
            "action": (
                "After running `apply`, open a brand-new Terminal window, restart your IDE/apps, "
                "and recreate any local Python virtualenvs (e.g. `poetry env remove --all && poetry install`)."
            ),
        })

    # ------------------------------------------------------------------
    # NON-BLOCKING / INFORMATIONAL NOTES
    # ------------------------------------------------------------------

    for g in apps_block.get("steam_games", []):
        if is_intel_problem(g["status"]):
            non_blocking.append({
                "category": "Steam Game (Apple Legacy Game Exception)",
                "item": g["name"],
                "path": g["path"],
                "note": "Intel-only game; Apple plans limited Rosetta retention in macOS 28 for older unmaintained games.",
            })

    for it in report.get("plugins_and_drivers", {}).get("Kernel Extensions (Legacy)", []):
        non_blocking.append({
            "category": "Legacy Kernel Extension",
            "item": it["name"],
            "path": it["path"],
            "note": "Inactive legacy kext in /Library/Extensions; safe to leave untouched on Apple Silicon.",
        })

    return {
        "preserve_rollback": preserve_rollback,
        "explicit_exclusions": brew_plan["explicit_exclusions"],
        "automated_steps": automated,
        "manual_steps": manual,
        "non_blocking_notes": non_blocking,
        "has_automated_work": len(automated) > 0,
        "has_manual_work": len(manual) > 0,
    }


# Keep a single executor for the CLI and exported scripts. The quoted here-document
# contains plain, reviewable module sources. stdin stays available for confirmations.
_BOOTSTRAP = """import os, sys, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory(prefix="goodbye-rosetta-") as work:
    package = Path(work) / "goodbye_rosetta"
    package.mkdir()
    with os.fdopen(3, encoding="utf-8") as bundle:
        for line in bundle:
            if line.startswith("# MODULE "):
                output = package / Path(line.split()[-1]).name
                output.write_text(bundle.read(int(line.split()[2])), encoding="utf-8")
    sys.path.insert(0, work)
    from goodbye_rosetta.cli import main
    raise SystemExit(main(sys.argv[1:]))
"""


def generate_bash_script(report: Dict[str, Any], plan: Dict[str, Any]) -> str:
    """Export a standalone launcher that re-audits before applying the reviewed policy."""
    preserve = plan.get("preserve_rollback", True)
    args = ["apply"]
    if not preserve:
        args.append("--no-rollback")
    for flag in ("--skip-formula", "--skip-cask"):
        for name in plan.get("explicit_exclusions", {}).get(flag, []):
            args.extend([flag, name])
    if report.get("coverage", {}).get("system_profiler") == "skipped":
        args.append("--fast")
    lines = [
        "#!/bin/bash", "set -euo pipefail",
        "# Goodbye Rosetta (Apple Silicon Migration Buddy). Re-scans and asks for confirmation before applying.",
        "# Usage: bash migrate.sh [--dry-run]",
        "# Rollback quarantine enabled" if preserve else "# WARNING: permanent mode (--no-rollback)",
        "# Original plan for review. The new scan determines what will run.",
    ]
    # JSON escapes line breaks and control characters in all externally supplied metadata.
    lines.extend("# " + line for line in json.dumps(plan, indent=2).splitlines())
    lines += [
        'if (( $# > 1 )) || [[ $# == 1 && "$1" != --dry-run && "$1" != -n ]]; then',
        '  echo "Usage: bash migrate.sh [--dry-run]" >&2', '  exit 2', 'fi',
        'exec /usr/bin/python3 -I -B -c ' + shlex.quote(_BOOTSTRAP) + " " +
        shlex.join(args) + ' "$@" 3<<\'GOODBYE_ROSETTA_SOURCE_END\'',
    ]
    for module in ("__init__", "utils", "macho", "audit", "report", "quarantine",
                   "executor", "planner", "cleanup", "cli"):
        source = Path(__file__).with_name(module + ".py").read_text(encoding="utf-8")
        if "GOODBYE_ROSETTA_SOURCE_END" in source.splitlines():
            raise ValueError("Unexpected bundle delimiter")
        lines.extend([f"# MODULE {len(source)} {module}.py", source])
    lines.append("GOODBYE_ROSETTA_SOURCE_END")
    return "\n".join(lines) + "\n"
