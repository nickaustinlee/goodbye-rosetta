"""Command-line interface for Goodbye Rosetta (`plan`, `apply`, `cleanup`, `rollback`, `verify`)."""

from __future__ import annotations

import argparse
import json
import shlex
import stat
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .audit import diff_reports, run_full_audit, incomplete_scans
from .cleanup import CleanupExecutor, build_cleanup_plan, render_cleanup_plan
from .executor import ApplyExecutor
from .planner import build_migration_plan, generate_bash_script
from .quarantine import (
    DEFAULT_QUARANTINE_ROOT,
    list_quarantine_sessions,
    purge_quarantine_session,
    restore_quarantine_session,
    session_legacy_review_reasons,
    verify_quarantine_session,
)
from .report import render_plan_markdown, render_plan_terminal, render_verify_diff
from .utils import redact_home


def _write_or_print(content: str, target: str) -> None:
    if target == "-":
        print(content)
    else:
        Path(target).write_text(content, encoding="utf-8")
        print(f"Wrote output to {target}")


def _run_plan_stage(args: argparse.Namespace) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    preserve_rollback = not getattr(args, "no_rollback", False)
    report = run_full_audit(include_system_profiler=not getattr(args, "fast", False))
    plan = build_migration_plan(report, preserve_rollback=preserve_rollback,
                                skip_formulae=args.skip_formula, skip_casks=args.skip_cask)

    display_report = redact_home(report) if getattr(args, "redact_home", False) else report
    display_plan = redact_home(plan) if getattr(args, "redact_home", False) else plan

    if getattr(args, "json", None) is not None:
        payload = json.dumps({"audit": display_report, "plan": display_plan}, indent=2) + "\n"
        _write_or_print(payload, args.json)
    elif getattr(args, "markdown", None) is not None:
        md = render_plan_markdown(display_report, display_plan, verbose=getattr(args, "verbose", False))
        _write_or_print(md, args.markdown)
    else:
        use_color = (not getattr(args, "no_color", False)) and sys.stdout.isatty()
        print(
            render_plan_terminal(
                display_report,
                display_plan,
                verbose=getattr(args, "verbose", False),
                use_color=use_color,
            )
        )

    save_script = getattr(args, "save_script", None)
    if save_script:
        script_text = generate_bash_script(display_report, display_plan)
        script_path = Path(save_script)
        with script_path.open("x", encoding="utf-8") as stream:
            script_path.chmod(stat.S_IRWXU)
            stream.write(script_text)
        print(f"Exported Bash launcher with bundled Python to {script_path}", file=sys.stderr)

    return report, plan


def cmd_plan(args: argparse.Namespace) -> int:
    _report, plan = _run_plan_stage(args)
    if args.json is None and args.markdown is None:
        if plan["has_automated_work"]:
            args_apply = ["goodbye-rosetta", "apply"]
            if args.fast:
                args_apply.append("--fast")
            for flag, names in plan["explicit_exclusions"].items():
                for name in names:
                    args_apply.extend([flag, name])
            command = shlex.join(args_apply)
            print(f"Review the plan above. Preview with recovery enabled using\n  {command} --dry-run")
            if args.no_rollback:
                print("The plan used permanent mode. Applying that policy also requires --no-rollback.")
            else:
                print(f"Run interactively with recovery enabled using\n  {command}")
        elif plan["has_manual_work"]:
            print("No programmatic steps needed — work through the user-only items above, then re-run `goodbye-rosetta plan`.")
        else:
            print("No actions proposed for the items scanned. Review coverage and running processes.")
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    _report, plan = _run_plan_stage(args)

    if _report.get("coverage", {}).get("homebrew", "complete") != "complete":
        print("Homebrew inspection incomplete. Resolve scan errors before applying.", file=sys.stderr)
        return 1
    if not plan["has_automated_work"]:
        print("There are no programmatic steps to execute on this Mac.")
        if plan["has_manual_work"]:
            print("Review the user-only steps listed above to finish your migration.")
        return 0

    preserve_rollback = not args.no_rollback
    notes = []
    if preserve_rollback:
        notes.append(f"rollback quarantine enabled in {args.quarantine_dir}")
    else:
        print(
            "\nWARNING: --no-rollback is enabled (USE AT YOUR OWN RISK!).\n"
            "  Deleted items and Intel Homebrew uninstallation will NOT be saved to rollback quarantine."
        )
        notes.append("NO ROLLBACK — permanent mode")
    suffix = f" ({'; '.join(notes)})"

    try:
        reply = "yes" if args.dry_run else input(
            f"\nDo you want to execute the programmatic plan above{suffix}? [y/N]: "
        ).strip().lower()
    except EOFError:
        reply = ""

    if reply not in ("y", "yes"):
        print("Aborted — no changes were made to your Mac.")
        return 0

    use_color = (not args.no_color) and sys.stdout.isatty()
    executor = ApplyExecutor(
        dry_run=args.dry_run,
        preserve_rollback=preserve_rollback,
        quarantine_root=Path(args.quarantine_dir).expanduser(),
        use_color=use_color,
    )
    return executor.execute(plan)


def cmd_rollback(args: argparse.Namespace) -> int:
    qroot = Path(args.quarantine_dir).expanduser()
    invalid: List[str] = []
    sessions = list_quarantine_sessions(qroot, invalid=invalid)
    for issue in invalid:
        print(f"Ignoring unverified session {issue}", file=sys.stderr)

    # Resolve action (supports both `rollback delete` / `rollback list` and legacy `--purge` / `--list`)
    action = args.action
    if args.list:
        action = "list"
    elif args.purge:
        action = "delete"

    if args.all and (action != "delete" or args.session):
        print("--all requires rollback delete without --session.", file=sys.stderr)
        return 2
    if args.sudo_vagrant and (action != "delete" or not args.session):
        print("--sudo-vagrant requires rollback delete --session ID.", file=sys.stderr)
        return 2
    if action == "list":
        if not sessions:
            print(f"No rollback quarantine sessions found in {qroot}.")
            return 0
        print(f"Rollback quarantine sessions in {qroot}:")
        for s in sessions:
            print(
                f"  • {s['session_id']}  ({s['manifest']['state']}, {s['action_count']} recorded action(s), "
                f"{s['size_human']}) — {s['path']}"
            )
        return 0

    if invalid and not args.session:
        print("Automatic selection disabled. Choose a verified --session from rollback list.", file=sys.stderr)
        return 1
    if not sessions:
        print(f"No valid rollback quarantine sessions found in {qroot}.")
        return 1

    if action == "delete" and args.all:
        print(f"Found {len(sessions)} quarantine session(s) in {qroot}:")
        deletable = []
        blocked = []
        for s in sessions:
            legacy_reasons = session_legacy_review_reasons(s["manifest"])
            if legacy_reasons:
                print(
                    f"Skipping legacy session {s['session_id']} in --all "
                    f"({'; '.join(legacy_reasons)}). Review explicitly with "
                    f"rollback delete --session {s['session_id']} --dry-run."
                )
                blocked.append(s)
                continue
            ok, msg = purge_quarantine_session(Path(s["path"]), dry_run=True, root=qroot, expected=s["manifest"])
            print(msg)
            if ok:
                deletable.append(s)
            else:
                blocked.append(s)
        if args.dry_run:
            return 1 if blocked else 0
        if not deletable:
            return 1
        if blocked:
            print(
                f"\nNote: {len(blocked)} session(s) above cannot be auto-deleted (resolve with rollback or "
                "pass --session explicitly)."
            )
        try:
            reply = input(f"\nPermanently delete the {len(deletable)} eligible quarantine session(s) above? [y/N]: ").strip().lower()
        except EOFError:
            reply = ""
        if reply not in ("y", "yes"):
            print("Aborted — quarantine kept intact.")
            return 0
        rc = 1 if blocked else 0
        for s in deletable:
            ok, msg = purge_quarantine_session(Path(s["path"]), dry_run=args.dry_run, root=qroot, expected=s["manifest"])
            print(" ", msg)
            if not ok:
                rc = 1
        return rc

    # Pick specified session or newest session
    target = None
    if args.session:
        for s in sessions:
            if s["session_id"] == args.session:
                target = s
                break
        if target is None:
            print(
                f"Session '{args.session}' not found in {qroot}. Run `goodbye-rosetta rollback list`.",
                file=sys.stderr,
            )
            return 1
    else:
        target = sessions[0]
        if action == "restore":
            def _has_file_ops(s_item: Dict[str, Any]) -> bool:
                return any(
                    a.get("type") in ("shell_file", "quarantined_path", "intel_homebrew_quarantined")
                    for a in s_item["manifest"].get("actions", [])
                )
            if not _has_file_ops(target):
                prior = next((s for s in sessions[1:] if _has_file_ops(s) and s["manifest"].get("state") != "restored"), None)
                if prior is not None:
                    print(
                        f"Newest session {target['session_id']} has no recorded file/shell changes; "
                        f"older actionable session {prior['session_id']} exists. "
                        f"Choose explicitly with --session {prior['session_id']} (or --session {target['session_id']}).",
                        file=sys.stderr,
                    )
                    return 1

    if action == "verify":
        print(f"Checking session {target['session_id']} ({target['manifest']['state']})")
        rc, message = verify_quarantine_session(target["manifest"], qroot)
        print(message)
        return rc

    if action == "delete":
        print(f"Quarantine session : {target['session_id']} ({target['size_human']})")
        print(f"Path               : {target['path']}")
        if target["manifest"]["state"] == "purging":
            print("Deletion has already started. Continuing permanently removes remaining items.")
        legacy_reasons = session_legacy_review_reasons(target["manifest"])
        for reason in legacy_reasons:
            print(f"WARNING            : {reason}")
        if args.dry_run:
            ok, msg = purge_quarantine_session(Path(target["path"]), dry_run=True, root=qroot,
                                               expected=target["manifest"], allow_sudo_vagrant=args.sudo_vagrant)
            print(msg)
            return 0 if ok else 1
        try:
            reply = input("\nPermanently delete this quarantine forever? [y/N]: ").strip().lower()
            if reply in ("y", "yes") and args.sudo_vagrant:
                reply = input("Allow sudo for protected Vagrant contents in this session? [y/N]: ").strip().lower()
            if reply in ("y", "yes") and legacy_reasons:
                reply = input(
                    "Confirm you reviewed this legacy v1 session despite missing digest coverage? [y/N]: "
                ).strip().lower()
        except EOFError:
            reply = ""
        if reply not in ("y", "yes"):
            print("Aborted — quarantine kept intact.")
            return 0
        ok, msg = purge_quarantine_session(
            Path(target["path"]), root=qroot, expected=target["manifest"],
            allow_sudo_vagrant=args.sudo_vagrant,
            allow_legacy_purge=bool(legacy_reasons),
        )
        print(msg)
        return 0 if ok else 1

    # Standard rollback restore
    manifest = target["manifest"]
    if manifest["state"] == "purging":
        print("Deletion started. This session cannot be restored. Review rollback delete --dry-run.", file=sys.stderr)
        return 1
    actions = manifest.get("actions", [])
    print(f"Quarantine session : {target['session_id']} (created {target['created_at']})")
    print(f"Path               : {target['path']} ({target['size_human']})")
    print(f"Recorded actions   : {len(actions)}")
    print(f"Session state      : {manifest['state']}")
    for step, result in manifest["steps"].items():
        print(f"  {step}: {result}")
    for idx, a in enumerate(reversed(actions), 1):
        atype = a.get("type")
        if atype == "shell_file":
            print(f"  {idx}. Restore shell file: {a['original_path']}")
        elif atype in ("quarantined_path", "intel_homebrew_quarantined"):
            moves = a["moves"]
            print(f"  {idx}. Verify and restore {len(moves)} item(s): {a.get('reason', '')}")
            for move in moves[:10]:
                print(f"     {move['original_path']}")
            if len(moves) > 10:
                print("     See --dry-run for all paths.")
    if any(a["type"].startswith("arm_") for a in actions):
        print("  Native Homebrew and installed packages will be retained.")

    dry_note = " (DRY RUN)" if args.dry_run else ""
    try:
        reply = "yes" if args.dry_run else input(
            f"\nExecute rollback for session {target['session_id']}{dry_note}? [y/N]: "
        ).strip().lower()
    except EOFError:
        reply = ""
    if reply not in ("y", "yes"):
        print("Aborted — no rollback performed.")
        return 0

    rc, logs = restore_quarantine_session(manifest, dry_run=args.dry_run, root=qroot)
    for line in logs:
        print(" ", line)
    if rc == 0 and not args.dry_run:
        if any(a["type"] in ("shell_file", "quarantined_path", "intel_homebrew_quarantined") for a in actions):
            print("\nRecorded file recovery complete. Check any services and native installs separately.")
        else:
            print("No recorded files to restore. Check any services and native installs separately.")
    return rc


def cmd_cleanup(args: argparse.Namespace) -> int:
    report = run_full_audit(include_system_profiler=not args.fast)
    qroot = Path(args.quarantine_dir).expanduser()
    plan = build_cleanup_plan(report, quarantine_root=qroot)
    use_color = (not args.no_color) and sys.stdout.isatty()
    print(render_cleanup_plan(plan, use_color=use_color))
    if not plan["quarantinable"] and not plan["finder_reveal"]:
        print("No removable Intel leftovers found.")
        return 0
    if not args.dry_run:
        try:
            reply = input(
                f"Walk through these cleanup items interactively "
                f"(rollback quarantine in {qroot}; every item defaults to No)? [y/N]: "
            ).strip().lower()
        except EOFError:
            reply = ""
        if reply not in ("y", "yes"):
            print("Aborted — no changes were made to your Mac.")
            return 0
    executor = CleanupExecutor(
        dry_run=args.dry_run,
        quarantine_root=qroot,
        use_color=use_color,
    )
    return executor.execute(plan)


def cmd_verify(args: argparse.Namespace) -> int:
    current = run_full_audit(include_system_profiler=not args.fast)
    use_color = (not args.no_color) and sys.stdout.isatty()

    if args.baseline:
        raw = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        baseline = raw["audit"] if isinstance(raw, dict) and "audit" in raw else raw
        if not isinstance(baseline, dict) or not isinstance(baseline.get("applications"), dict):
            raise ValueError("Expected a baseline from plan --json.")
        if args.json and args.json != "-" and Path(args.json).exists() and Path(args.json).samefile(args.baseline):
            raise ValueError("Choose an output file different from the baseline.")
        for key, kind in (("coverage", dict), ("scan_warnings", list), ("launch_items", list),
                          ("running_rosetta", list), ("cli_and_runtimes", dict), ("homebrew", dict),
                          ("plugins_and_drivers", dict), ("forced_rosetta", dict)):
            if key in baseline and not isinstance(baseline[key], kind):
                raise ValueError(f"Malformed baseline section {key}.")
        try:
            diff = diff_reports(baseline, current)
        except (AttributeError, TypeError, KeyError, IndexError) as exc:
            raise ValueError("Malformed baseline. Use an unmodified plan --json report.") from exc
        if args.json is not None:
            _write_or_print(json.dumps(diff, indent=2) + "\n", args.json)
        else:
            print(render_verify_diff(diff, use_color=use_color, verbose=args.verbose))
        return 2 if diff["unknown_categories"] or diff["unknown_items"] else 0

    plan = build_migration_plan(current)
    if args.json is not None:
        _write_or_print(json.dumps({"audit": current, "plan": plan}, indent=2) + "\n", args.json)
    else:
        print(render_plan_terminal(current, plan, verbose=args.verbose, use_color=use_color))
    return 2 if incomplete_scans(current) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="goodbye-rosetta",
        description=(
            "Goodbye Rosetta (Apple Silicon Migration Buddy): assess a Mac's readiness for a "
            "Rosetta-free Apple Silicon future and safely plan, apply, cleanup, rollback, and verify the migration."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # plan
    p_plan = sub.add_parser(
        "plan",
        help="Read-only full inspection + programmatic vs. user-only migration plan.",
    )
    p_plan.add_argument("--verbose", "-v", action="store_true", help="Include full safe app lists & all Homebrew leaves.")
    p_plan.add_argument("--fast", action="store_true", help="Skip slower system_profiler disk-wide scan.")
    p_plan.add_argument(
        "--no-rollback",
        action="store_true",
        help="Preview plan without rollback quarantine (permanent deletion/uninstall mode).",
    )
    p_plan.add_argument("--json", nargs="?", const="-", default=None, metavar="FILE", help="Output audit + plan as JSON (stdout or FILE).")
    p_plan.add_argument("--markdown", nargs="?", const="-", default=None, metavar="FILE", help="Output audit + plan as Markdown (stdout or FILE).")
    p_plan.add_argument("--redact-home", action="store_true", help="Replace /Users/<username> with '~' for safe sharing.")
    p_plan.add_argument("--save-script", metavar="FILE", help="Export a standalone Bash launcher with the Python engine and a fresh plan review.")
    p_plan.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    p_plan.set_defaults(func=cmd_plan)

    # apply
    p_apply = sub.add_parser(
        "apply",
        help="Run `plan`, then ask [y/N] before executing programmatic steps (preserves rollback quarantine by default).",
    )
    p_apply.add_argument("--dry-run", "-n", action="store_true", help="Preview all actions without modifying your Mac.")
    p_apply.add_argument(
        "--no-rollback",
        action="store_true",
        help=(
            "Opt out of rollback quarantine (USE AT YOUR OWN RISK — deletes items & uninstalls "
            "Intel Homebrew without quarantining them). Also accepts -no-rollback."
        ),
    )
    p_apply.add_argument(
        "--quarantine-dir",
        default=str(DEFAULT_QUARANTINE_ROOT),
        metavar="DIR",
        help=f"Quarantine root directory for rollback preservation (default: {DEFAULT_QUARANTINE_ROOT}).",
    )
    p_apply.add_argument("--verbose", "-v", action="store_true", help="Show verbose plan output before asking to apply.")
    p_apply.add_argument("--fast", action="store_true", help="Skip slower system_profiler disk-wide scan.")
    p_apply.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    for command in (p_plan, p_apply):
        for kind in ("formula", "cask"):
            command.add_argument(f"--skip-{kind}", action="append", default=[], metavar="NAME",
                                 help=f"Explicitly omit this {kind} from native installation. Repeatable.")
    p_apply.set_defaults(func=cmd_apply)

    # rollback
    p_rb = sub.add_parser(
        "rollback",
        help="Restore, verify, delete, or list quarantine sessions.",
    )
    p_rb.add_argument(
        "action",
        nargs="?",
        choices=["restore", "verify", "delete", "list"],
        default="restore",
        help="Restore (default), verify file integrity without changes, delete, or list.",
    )
    p_rb.add_argument("--session", metavar="ID", help="Target a specific session ID (defaults to most recent).")
    p_rb.add_argument("--all", action="store_true", help="With `rollback delete`, delete ALL quarantine sessions.")
    p_rb.add_argument("--sudo-vagrant", action="store_true",
                      help="Allow individually checked privileged deletes inside a named Vagrant quarantine.")
    p_rb.add_argument("--dry-run", "-n", action="store_true", help="Preview rollback or delete actions without modifying disk.")
    p_rb.add_argument("--list", action="store_true", help="Alias for `rollback list`.")
    p_rb.add_argument("--purge", action="store_true", help="Alias for `rollback delete`.")
    p_rb.add_argument(
        "--quarantine-dir",
        default=str(DEFAULT_QUARANTINE_ROOT),
        metavar="DIR",
        help=f"Quarantine root directory (default: {DEFAULT_QUARANTINE_ROOT}).",
    )
    p_rb.set_defaults(func=cmd_rollback)

    # cleanup
    p_clean = sub.add_parser(
        "cleanup",
        help="Interactively quarantine remaining user-owned Intel leftovers (zero sudo) and reveal admin/shared items in Finder.",
    )
    p_clean.add_argument("--dry-run", "-n", action="store_true", help="Preview eligible leftovers, sizes, and actions without modifying disk.")
    p_clean.add_argument(
        "--quarantine-dir",
        default=str(DEFAULT_QUARANTINE_ROOT),
        metavar="DIR",
        help=f"Quarantine root directory for rollback preservation (default: {DEFAULT_QUARANTINE_ROOT}).",
    )
    p_clean.add_argument("--fast", action="store_true", help="Skip slower system_profiler disk-wide scan.")
    p_clean.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    p_clean.set_defaults(func=cmd_cleanup)

    # verify
    p_verify = sub.add_parser(
        "verify",
        help="Re-scan your Mac and optionally diff progress against a saved `--baseline` JSON.",
    )
    p_verify.add_argument("--baseline", metavar="JSON_FILE", help="Baseline JSON produced by `goodbye-rosetta plan --json before.json`.")
    p_verify.add_argument("--verbose", "-v", action="store_true", help="List individual archived bundles and all scan warnings.")
    p_verify.add_argument("--fast", action="store_true", help="Skip slower system_profiler disk-wide scan.")
    p_verify.add_argument("--json", nargs="?", const="-", default=None, metavar="FILE", help="Output verification result as JSON.")
    p_verify.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    p_verify.set_defaults(func=cmd_verify)

    return parser


def normalize_argv(argv: List[str]) -> List[str]:
    """Allow `-no-rollback` as a friendly alias for `--no-rollback`."""
    return ["--no-rollback" if a == "-no-rollback" else a for a in argv]


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    parser = build_parser()
    args = parser.parse_args(normalize_argv(raw_argv))
    try:
        return int(args.func(args))
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Could not complete {args.command}: {exc}", file=sys.stderr)
        return 1
