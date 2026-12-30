"""Regression tests covering red-team / bug-bash issues (#2 through #36)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from goodbye_rosetta import audit, cleanup as cl, cli, executor as ex, planner, quarantine as q, utils
from goodbye_rosetta.macho import FAT_MAGIC, MH_CIGAM_64


def _thin(cputype: int) -> bytes:
    return struct.pack(">I", MH_CIGAM_64) + struct.pack("<IIII", cputype, 0, 2, 0) + b"\x00" * 32


def _fat(cputypes: list[int]) -> bytes:
    nfat = len(cputypes)
    header = struct.pack(">II", FAT_MAGIC, nfat)
    entries = bytearray()
    offset = 8 + nfat * 20
    for ct in cputypes:
        entries += struct.pack(">IIIII", ct, 0, offset, 16, 12)
        offset += 16
    return header + bytes(entries) + b"\x00" * (nfat * 16)


X86 = _thin(0x01000007)
ARM64 = _thin(0x0100000C)
UNIVERSAL = _fat([0x01000007, 0x0100000C])


def _make_app(app_dir: Path, exe_name: str, exe_bytes: bytes, extra_plist: dict | None = None) -> Path:
    macos = app_dir / "Contents/MacOS"
    macos.mkdir(parents=True, exist_ok=True)
    exe = macos / exe_name
    exe.write_bytes(exe_bytes)
    exe.chmod(0o755)
    plist = {
        "CFBundleName": app_dir.stem,
        "CFBundleIdentifier": f"test.redteam.{app_dir.stem.lower()}",
        "CFBundleExecutable": exe_name,
    }
    if extra_plist:
        plist.update(extra_plist)
    (app_dir / "Contents/Info.plist").write_bytes(plistlib.dumps(plist))
    return app_dir


class RedTeamRegressionTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.qroot = self.home / "quarantine"
        stack.enter_context(patch.object(Path, "home", return_value=self.home))

    # --- #2: miniconda-helper.app must NOT expand to ~/Projects ---
    def test_issue_02_miniconda_named_app_does_not_expand_to_parent(self):
        projects = self.home / "Projects"
        app = _make_app(projects / "miniconda-helper.app", "helper", X86)
        sibling = projects / "other-project"
        sibling.mkdir(parents=True)
        (sibling / "README.md").write_text("keep")

        with patch.object(audit, "find_app_bundles", return_value=[]), \
                patch.object(audit, "query_system_profiler_intel_apps",
                             return_value=[{"name": "miniconda-helper", "path": str(app), "version": "1", "arch_kind": "arch_i64"}]), \
                patch.object(audit, "batch_last_used_dates", return_value={}):
            apps_rep = audit.audit_applications(include_system_profiler=True)

        self.assertEqual([a["path"] for a in apps_rep["other_intel_apps"]], [str(app)])
        self.assertEqual(apps_rep["leftover_intel_apps"], [])
        plan = cl.build_cleanup_plan({"applications": apps_rep, "cli_and_runtimes": {}, "plugins_and_drivers": {}},
                                     quarantine_root=self.qroot)
        self.assertEqual([i["path"] for i in plan["quarantinable"]], [str(app)])
        self.assertNotIn(str(projects), [i["path"] for i in plan["quarantinable"]])

    # --- #3: change between cleanup moves preserves changed item & recovers unaffected item ---
    def test_issue_03_change_between_cleanup_moves_preserves_content_and_recovers_unaffected(self):
        app1 = _make_app(self.home / "Apps/First.app", "First", X86)
        app2 = _make_app(self.home / "Apps/Second.app", "Second", X86)
        h1 = q.fingerprint(app1)
        rep = {"applications": {"primary_apps": [audit.inspect_app_bundle(app1), audit.inspect_app_bundle(app2)]}}
        plan = cl.build_cleanup_plan(rep, quarantine_root=self.qroot)

        real_move = q._move
        moved_count = 0

        def mutate_second_after_first_move(src, dest, sudo):
            nonlocal moved_count
            real_move(src, dest, sudo)
            moved_count += 1
            if moved_count == 1:
                (app2 / "Contents/MacOS/Second").write_bytes(ARM64)

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch("builtins.input", return_value="y"), \
                patch.object(q, "_move", side_effect=mutate_second_after_first_move):
            exe = cl.CleanupExecutor(quarantine_root=self.qroot, use_color=False)
            self.assertEqual(exe.execute(plan), 1)

        # Second app was caught BEFORE moving and keeps its new bytes intact!
        self.assertFalse(app1.exists())
        self.assertTrue(app2.exists())
        self.assertEqual((app2 / "Contents/MacOS/Second").read_bytes(), ARM64)
        sessions = q.list_quarantine_sessions(self.qroot)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["manifest"]["state"], "incomplete")
        # Rollback cleanly recovers app1 while leaving app2's updated content intact!
        rc, logs = q.restore_quarantine_session(sessions[0]["manifest"], root=self.qroot)
        self.assertEqual(rc, 0, logs)
        self.assertEqual(q.fingerprint(app1), h1)
        self.assertEqual((app2 / "Contents/MacOS/Second").read_bytes(), ARM64)
        # #34: verification summary must count only 1 verified restore and report 1 preserved source
        reloaded = q.list_quarantine_sessions(self.qroot)[0]["manifest"]
        vrc, vmsg = q.verify_quarantine_session(reloaded, self.qroot)
        self.assertEqual(vrc, 0, vmsg)
        self.assertIn("Verified 1 restored file or directory operation(s)", vmsg)
        self.assertIn("1 changed source preserved in place (never moved)", vmsg)
        self.assertNotIn("Verified 2 restored", vmsg)
        cli_out = io.StringIO()
        with contextlib.redirect_stdout(cli_out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["rollback", "verify", "--quarantine-dir", str(self.qroot)]), 0)
        self.assertIn("Verified 1 restored file or directory operation(s)", cli_out.getvalue())
        self.assertIn("1 changed source preserved in place", cli_out.getvalue())

    def test_issue_03b_post_move_corruption_still_recovers_unaffected_item(self):
        app1 = _make_app(self.home / "Apps2/First.app", "First", X86)
        app2 = _make_app(self.home / "Apps2/Second.app", "Second", X86)
        h1 = q.fingerprint(app1)
        rep = {"applications": {"primary_apps": [audit.inspect_app_bundle(app1), audit.inspect_app_bundle(app2)]}}
        plan = cl.build_cleanup_plan(rep, quarantine_root=self.qroot)

        real_move = q._move
        moved_count = 0

        def corrupt_second_dest_after_move(src, dest, sudo):
            nonlocal moved_count
            real_move(src, dest, sudo)
            moved_count += 1
            if moved_count == 2:
                (dest / "Contents/MacOS/Second").write_bytes(ARM64)

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch("builtins.input", return_value="y"), \
                patch.object(q, "_move", side_effect=corrupt_second_dest_after_move):
            exe = cl.CleanupExecutor(quarantine_root=self.qroot, use_color=False)
            self.assertEqual(exe.execute(plan), 1)

        sessions = q.list_quarantine_sessions(self.qroot)
        self.assertEqual(sessions[0]["manifest"]["state"], "incomplete")
        rc, logs = q.restore_quarantine_session(sessions[0]["manifest"], root=self.qroot)
        # Unaffected app1 recovers cleanly while corrupted app2 stays safely in quarantine!
        self.assertEqual(rc, 1)
        self.assertTrue(app1.exists())
        self.assertEqual(q.fingerprint(app1), h1)
        self.assertFalse(app2.exists())
        self.assertTrue(any("UNRESOLVED" in line for line in logs))

    # --- #4: missing /usr/local/bin/brew with populated Cellar/Homebrew must NOT verify as resolved ---
    def test_issue_04_verify_does_not_mark_intel_brew_resolved_when_only_symlink_missing(self):
        fake_root = self.home / "fs"
        (fake_root / "usr/local/Homebrew/bin").mkdir(parents=True)
        (fake_root / "usr/local/Homebrew/bin/brew").write_text("#!/bin/sh\n")
        (fake_root / "usr/local/Cellar/jq/1.0/bin").mkdir(parents=True)
        (fake_root / "usr/local/Cellar/jq/1.0/bin/jq").write_bytes(X86)
        real_path = Path

        def fake_path(p, *a):
            s = str(p)
            if s.startswith(("/usr/local", "/opt/homebrew", "/opt/local")):
                return real_path(str(fake_root) + s, *a)
            return real_path(p, *a)

        coverage, warnings = {}, []
        with utils.track_scan(coverage, "homebrew", warnings), \
                patch.object(audit, "Path", side_effect=fake_path) as pmod:
            pmod.home.return_value = self.home
            hb = audit.audit_homebrew()

        self.assertEqual(coverage["homebrew"], "partial")
        self.assertTrue(any("missing or dangling" in w["reason"] for w in warnings))
        baseline = {
            "coverage": {"homebrew": "complete"}, "scan_warnings": [],
            "applications": {}, "forced_rosetta": {}, "running_rosetta": [],
            "launch_items": [], "plugins_and_drivers": {}, "cli_and_runtimes": {},
            "homebrew": {"intel_brew_present": True, "intel_formula_count": 1, "intel_cask_count": 0},
        }
        current = dict(baseline, coverage={"homebrew": coverage["homebrew"]},
                       scan_warnings=warnings, homebrew=hb)
        diff = audit.diff_reports(baseline, current)
        self.assertIn("Intel Homebrew", diff["unknown_categories"])
        self.assertEqual(diff["total_resolved"], 0)

    # --- #5: apply optional plugin step rejects nested file edits for both quarantine and Trash ---
    def test_issue_05_apply_optional_plugin_rejects_nested_edit_in_quarantine_and_trash(self):
        for preserve in (True, False):
            with self.subTest(preserve_rollback=preserve):
                fw = self.home / f"Library/Frameworks/Old{int(preserve)}.framework"
                (fw / "Versions/A").mkdir(parents=True)
                nested = fw / "Versions/A/Old"
                nested.write_bytes(X86)
                ver = utils.file_version(fw)
                rep = {"plugins_and_drivers": {"Third-Party Frameworks": [{
                    "name": fw.name, "path": str(fw), "likely_obsolete": True,
                    "mtime_year": 2015, "file_version": ver,
                }]}}
                plan = planner.build_migration_plan(rep, preserve_rollback=preserve)
                app = ex.ApplyExecutor(preserve_rollback=preserve, quarantine_root=self.qroot, use_color=False)
                app.preflight_arm64 = lambda: True

                def mutate_nested(prompt):
                    nested.write_bytes(ARM64)
                    self.assertEqual(utils.file_version(fw), ver)
                    return True

                app._confirm = mutate_nested
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                        patch.object(app, "_move_to_trash", side_effect=AssertionError("should not trash")) as trash_mock:
                    self.assertEqual(app.execute(plan), 1)
                    trash_mock.assert_not_called()
                self.assertEqual(nested.read_bytes(), ARM64)

    # --- #6: missing manifest in newest session disables auto-selection; ignores .DS_Store ---
    def test_issue_06_missing_manifest_in_newest_session_disables_auto_select_and_ignores_ds_store(self):
        f1 = self.home / "one"
        f2 = self.home / "two"
        f1.write_bytes(b"1")
        f2.write_bytes(b"2")
        s1 = q.QuarantineSession(self.qroot, session_id="20261229-100000-000000-1111111111")
        s1.initialize()
        s1.quarantine_path(f1)
        s2 = q.QuarantineSession(self.qroot, session_id="20261229-110000-000000-2222222222")
        s2.initialize()
        s2.quarantine_path(f2)
        (self.qroot / ".DS_Store").write_bytes(b"finder")

        # Valid when both manifests exist (and .DS_Store ignored)
        invalid: list[str] = []
        self.assertEqual(len(q.list_quarantine_sessions(self.qroot, invalid=invalid)), 2)
        self.assertEqual(invalid, [])

        # Remove newer session's manifest.json while keeping deleted/ payload
        s2.manifest_path.unlink()
        invalid = []
        sessions = q.list_quarantine_sessions(self.qroot, invalid=invalid)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(len(invalid), 1)
        self.assertIn(s2.session_id, invalid[0])

        # CLI disables automatic selection, but explicit --session s1 still works!
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["rollback", "--dry-run", "--quarantine-dir", str(self.qroot)]), 1)
            self.assertEqual(cli.main(["rollback", "delete", "--dry-run", "--quarantine-dir", str(self.qroot)]), 1)
            self.assertEqual(
                cli.main(["rollback", "--dry-run", "--quarantine-dir", str(self.qroot), "--session", s1.session_id]),
                0,
            )

    # --- #7: rollback delete preflight refuses active shell session with live conflict ---
    def test_issue_07_rollback_delete_preflight_blocks_live_shell_conflict(self):
        rc_file = self.home / ".zshrc"
        rc_file.write_bytes(b"before\n")
        sess = q.QuarantineSession(self.qroot)
        sess.initialize()
        sess.record_shell_change(rc_file, b"after\n")
        q.atomic_write(rc_file, b"after\n", rc_file)
        # User edits .zshrc after migration without running rollback first
        rc_file.write_bytes(b"user-later-edit\n")
        ok, msg = q.purge_quarantine_session(sess.session_dir, dry_run=True, root=self.qroot)
        self.assertFalse(ok)
        self.assertIn("Conflict", msg)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["rollback", "delete", "--all", "--dry-run", "--quarantine-dir", str(self.qroot)]), 1)

    # --- #8: script-based app with unrelated Intel sibling is NOT classified intel_only ---
    def test_issue_08_script_app_with_unrelated_intel_sibling_not_classified_intel_only(self):
        app = _make_app(self.home / "Work.app", "exe", b"#!/bin/sh\n/usr/bin/uname -m\n")
        (app / "Contents/MacOS/unused").write_bytes(X86)
        info = audit.inspect_app_bundle(app)
        self.assertNotEqual(info["status"], "intel_only")
        self.assertIn("MacOS/unused", info["embedded_intel_helpers"])
        plan = cl.build_cleanup_plan({"applications": {"primary_apps": [info]}}, quarantine_root=self.qroot)
        self.assertEqual(plan["quarantinable"], [])

        # Control: when launcher actually references the sibling binary, it IS classified intel_only!
        app2 = _make_app(self.home / "RealIntelWrapper.app", "run", b'#!/bin/sh\nexec "$(dirname "$0")/real_x86"\n')
        (app2 / "Contents/MacOS/real_x86").write_bytes(X86)
        info2 = audit.inspect_app_bundle(app2)
        self.assertEqual(info2["status"], "intel_only")
        self.assertEqual(info2["note"], "script -> real_x86")

    # --- #9: interrupted purge resume detects same-length preserved-mtime edit & handles hard links ---
    def test_issue_09_interrupted_purge_resume_detects_same_size_same_mtime_edit_and_handles_hardlinks(self):
        tree = self.home / "tree"
        tree.mkdir()
        (tree / "a").write_bytes(b"first")
        (tree / "b").write_bytes(b"old")
        sess = q.QuarantineSession(self.qroot)
        sess.initialize()
        sess.quarantine_path(tree)
        real_del = q._delete_node

        def stop_after_first(*args):
            real_del(*args)
            raise KeyboardInterrupt

        with patch.object(q, "_delete_node", side_effect=stop_after_first):
            self.assertFalse(q.purge_quarantine_session(sess.session_dir)[0])

        saved = Path(json.loads(sess.manifest_path.read_text())["actions"][0]["moves"][0]["quarantine_path"])
        surviving = saved / "b"
        before = surviving.stat()
        surviving.write_bytes(b"NEW")
        os.utime(surviving, ns=(before.st_atime_ns, before.st_mtime_ns))
        ok, msg = q.purge_quarantine_session(sess.session_dir, dry_run=True)
        self.assertFalse(ok)
        self.assertIn("Changed", msg)

        # Control: untouched resume with hard-linked siblings succeeds cleanly
        tree2 = self.home / "tree2"
        tree2.mkdir()
        (tree2 / "h1").write_bytes(b"shared")
        os.link(tree2 / "h1", tree2 / "h2")
        sess2 = q.QuarantineSession(self.qroot)
        sess2.initialize()
        sess2.quarantine_path(tree2)
        with patch.object(q, "_delete_node", side_effect=stop_after_first):
            self.assertFalse(q.purge_quarantine_session(sess2.session_dir)[0])
        self.assertTrue(q.purge_quarantine_session(sess2.session_dir)[0])

    # --- #10: case-insensitive duplicate app spellings deduplicated & blocked in quarantine ---
    def test_issue_10_case_insensitive_duplicate_app_spellings_deduplicated_and_guarded(self):
        app_dir = self.home / "Applications"
        studio = _make_app(app_dir / "Studio.app", "Studio", X86)
        upper = app_dir / "STUDIO.app"
        if not (upper.exists() and os.path.samefile(studio, upper)):
            self.skipTest("Volume is case-sensitive")

        with patch.object(audit, "find_app_bundles", return_value=[studio]), \
                patch.object(audit, "query_system_profiler_intel_apps",
                             return_value=[{"name": "Studio", "path": str(upper), "version": "1", "arch_kind": "arch_i64"}]), \
                patch.object(audit, "batch_last_used_dates", return_value={}):
            apps_rep = audit.audit_applications(include_system_profiler=True)
        self.assertEqual(len(apps_rep["primary_apps"]), 1)
        self.assertEqual(apps_rep["other_intel_apps"], [])

        # Even if a synthetic plan injects both spellings, cleanup & quarantine reject duplicates!
        dup_rep = {"applications": {"primary_apps": [audit.inspect_app_bundle(studio), audit.inspect_app_bundle(upper)]}}
        plan = cl.build_cleanup_plan(dup_rep, quarantine_root=self.qroot)
        self.assertEqual(len(plan["quarantinable"]), 1)

        sess = q.QuarantineSession(self.qroot)
        sess.initialize()
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            sess._quarantine([studio, upper], "quarantined_path", "dup", False)

    # --- #11 & #24: shellenv inside retiring Intel guard & brew shellenv zsh/unquoted variants ---
    def test_issue_11_and_24_shellenv_inside_retiring_guard_and_shellenv_variants(self):
        for variant in (
            'eval "$(/usr/local/bin/brew shellenv zsh)"',
            'eval $(/usr/local/bin/brew shellenv)',
            'eval "$(/usr/local/bin/brew shellenv)" # brew',
        ):
            self.assertIn("/usr/local/bin/brew shellenv", audit.intel_path_references(variant))

        zprofile = self.home / ".zprofile"
        zshrc = self.home / ".zshrc"
        zprofile.write_text(
            'if [[ -x /usr/local/bin/brew ]]; then\n'
            '  eval "$(/usr/local/bin/brew shellenv)"\n'
            'fi\n',
            encoding="utf-8",
        )
        zshrc.write_text('eval "$(/usr/local/bin/brew shellenv zsh)" # legacy\n', encoding="utf-8")

        app = ex.ApplyExecutor(preserve_rollback=False, use_color=False)
        app._verify_backups = lambda: None
        app._verify_packages = lambda: None
        app._confirm = lambda prompt: True
        with contextlib.redirect_stdout(io.StringIO()):
            res = app._step_update_shell_configs({})
        self.assertEqual(res, ex.Result.SUCCESS)
        # Guarded line triggered a manual warning AND a top-level native shellenv was added!
        self.assertTrue(any("Conditional Intel Homebrew guard" in w for w in app.path_warnings))
        z_lines = [l.strip() for l in zprofile.read_text().splitlines()]
        self.assertIn('eval "$(/opt/homebrew/bin/brew shellenv)"', z_lines)
        # Standalone shellenv zsh variant in .zshrc was cleanly rewritten!
        self.assertIn('eval "$(/opt/homebrew/bin/brew shellenv zsh)" # legacy', zshrc.read_text())

    # --- #12: declining every optional apply step leaves no empty session masking prior rollback ---
    def test_issue_12_declining_all_apply_steps_does_not_mask_previous_rollback(self):
        prev = self.home / "previous"
        prev.write_bytes(b"restore-me")
        s1 = q.QuarantineSession(self.qroot, session_id="20261229-100000-000000-aaaaaaaaaa")
        s1.initialize()
        s1.quarantine_path(prev)

        fw = self.home / "Library/Frameworks/Old.framework"
        fw.mkdir(parents=True)
        plan = planner.build_migration_plan({"plugins_and_drivers": {"Frameworks": [{
            "name": "Old.framework", "path": str(fw), "likely_obsolete": True,
            "mtime_year": 2014, "file_version": utils.file_version(fw),
        }]}})
        app = ex.ApplyExecutor(quarantine_root=self.qroot, use_color=False)
        app.preflight_arm64 = lambda: True
        app._confirm = lambda prompt: False
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app.execute(plan), 0)

        sessions = q.list_quarantine_sessions(self.qroot)
        self.assertEqual([s["session_id"] for s in sessions], [s1.session_id])

    # --- #13: LaunchAgent unwraps env & arch -x86_64 without leaking env secrets ---
    def test_issue_13_launch_agent_unwraps_arch_and_env_without_leaking_secrets(self):
        intel_bin = self.home / "bin/intel_worker"
        uni_bin = self.home / "bin/uni_worker"
        intel_bin.parent.mkdir(parents=True)
        intel_bin.write_bytes(X86)
        uni_bin.write_bytes(UNIVERSAL)
        agents = self.home / "Library/LaunchAgents"
        agents.mkdir(parents=True)

        plists = [
            ("direct", [str(intel_bin)]),
            ("env_wrapped", ["/usr/bin/env", "API_TOKEN=super-secret-value", str(intel_bin)]),
            ("arch_x86", ["/usr/bin/arch", "-x86_64", str(uni_bin)]),
            ("arch_arm64", ["/usr/bin/arch", "-arm64", str(uni_bin)]),
        ]
        for label, prog_args in plists:
            (agents / f"{label}.plist").write_bytes(plistlib.dumps({"Label": label, "ProgramArguments": prog_args}))

        # Limit audit_launch_items to our temporary home by avoiding host /Library plists
        real_path = Path
        with patch.object(audit, "Path", side_effect=lambda p: real_path(self.home / "empty") if str(p).startswith("/Library/") else real_path(p)) as pmod:
            pmod.home.return_value = self.home
            found = audit.audit_launch_items()

        labels = {f["label"] for f in found}
        self.assertEqual(labels, {"direct", "env_wrapped", "arch_x86"})
        self.assertNotIn("super-secret-value", json.dumps(found))

    # --- #14: Native app audit detects embedded Intel helpers in Frameworks & XPCServices ---
    def test_issue_14_native_app_detects_intel_helpers_in_frameworks_and_xpcservices(self):
        app = _make_app(self.home / "Native.app", "Native", ARM64)
        _make_app(app / "Contents/Helpers/Helper.app", "Helper", X86)
        _make_app(app / "Contents/Frameworks/Child.app", "Child", X86)
        _make_app(app / "Contents/XPCServices/Service.xpc", "Service", X86)
        _make_app(app / "Contents/Frameworks/NativeChild.app", "NativeChild", ARM64)

        info = audit.inspect_app_bundle(app)
        self.assertEqual(info["status"], "apple_silicon")
        self.assertEqual(
            info["embedded_intel_helpers"],
            ["Frameworks/Child.app", "Helpers/Helper.app", "XPCServices/Service.xpc"],
        )

    # --- #15: Intel app in native Conda env does NOT offer entire native Conda base ---
    def test_issue_15_intel_app_in_native_conda_env_does_not_offer_whole_conda_base(self):
        conda = self.home / "miniconda3"
        (conda / "bin").mkdir(parents=True)
        (conda / "bin/python").write_bytes(ARM64)
        viewer = _make_app(conda / "envs/legacy/bin/Viewer.app", "Viewer", X86)

        with patch.object(audit, "find_app_bundles", return_value=[]), \
                patch.object(audit, "query_system_profiler_intel_apps",
                             return_value=[{"name": "Viewer", "path": str(viewer), "version": "1", "arch_kind": "arch_i64"}]), \
                patch.object(audit, "batch_last_used_dates", return_value={}):
            apps_rep = audit.audit_applications(include_system_profiler=True)
        with patch.dict(os.environ, {"PATH": "/usr/bin"}):
            cli_rep = audit.audit_cli_and_runtimes(intel_brew_present=False)
        self.assertFalse(any(r["root_dir"] == str(conda) for r in cli_rep["intel_runtimes"]))

        plan = cl.build_cleanup_plan({"applications": apps_rep, "cli_and_runtimes": cli_rep, "plugins_and_drivers": {}},
                                     quarantine_root=self.qroot)
        self.assertEqual([i["path"] for i in plan["quarantinable"]], [str(viewer)])
        self.assertNotIn(str(conda), [i["path"] for i in plan["quarantinable"]])

    # --- #16: macOS resource fork changes detected by fingerprint, verify & purge ---
    def test_issue_16_resource_fork_changes_detected_by_fingerprint_and_verify(self):
        if sys.platform != "darwin":
            self.skipTest("macOS resource fork test")
        target = self.home / "with_rsrc.dat"
        target.write_bytes(b"data-fork")
        rsrc_path = Path(os.path.join(str(target), "..namedfork", "rsrc"))
        rsrc_path.write_bytes(b"original resource")
        before_hash = q.fingerprint(target)

        sess = q.QuarantineSession(self.qroot)
        sess.initialize()
        sess.quarantine_path(target)
        saved = Path(json.loads(sess.manifest_path.read_text())["actions"][0]["moves"][0]["quarantine_path"])
        saved_rsrc = Path(os.path.join(str(saved), "..namedfork", "rsrc"))
        self.assertEqual(saved_rsrc.read_bytes(), b"original resource")
        self.assertEqual(q.verify_quarantine_session(sess.manifest, self.qroot)[0], 0)

        # Modify only resource fork -> verify, purge, and restore MUST fail!
        saved_rsrc.write_bytes(b"modified resource")
        self.assertNotEqual(q.fingerprint(saved), before_hash)
        self.assertEqual(q.verify_quarantine_session(sess.manifest, self.qroot)[0], 1)
        self.assertFalse(q.purge_quarantine_session(sess.session_dir, dry_run=True)[0])
        self.assertEqual(q.restore_quarantine_session(sess.manifest)[0], 1)

        # Restoring original resource fork makes verification & restore succeed again
        saved_rsrc.write_bytes(b"original resource")
        self.assertEqual(q.restore_quarantine_session(sess.manifest)[0], 0)
        self.assertEqual(rsrc_path.read_bytes(), b"original resource")

    # --- #17 & #27: indirect brew aliases, libexec links, and symlink loops ---
    def test_issue_17_and_27_indirect_brew_aliases_libexec_and_symlink_loops(self):
        prefix = self.home / "brew"
        for sub in ("Homebrew/bin", "Cellar/tool", "bin", "libexec", "opt"):
            (prefix / sub).mkdir(parents=True)
        (prefix / "Homebrew/bin/brew").write_bytes(b"brew")
        (prefix / "Cellar/tool/bin").write_bytes(b"tool")
        (prefix / "bin/brew").symlink_to("../Homebrew/bin/brew")
        (prefix / "bin/tool").symlink_to("../Cellar/tool/bin")
        (prefix / "bin/alias").symlink_to("tool")
        (prefix / "libexec/other").symlink_to("../Cellar/tool/bin")
        # Circular loop under opt must NOT crash (#27)
        (prefix / "opt/loop_a").symlink_to("loop_b")
        (prefix / "opt/loop_b").symlink_to("loop_a")
        (prefix / "bin/keep_me").write_bytes(b"user")

        brew_dirs = (str(prefix / "Homebrew"), str(prefix / "Cellar"))
        sym_parents = (str(prefix / "bin"), str(prefix / "libexec"), str(prefix / "opt"))
        sess = q.QuarantineSession(self.qroot)
        sess.initialize()
        ok, summary = sess.quarantine_intel_homebrew(brew_dirs, sym_parents)
        self.assertTrue(ok)
        self.assertEqual(summary["symlink_count"], 4)
        self.assertFalse((prefix / "bin/alias").is_symlink())
        self.assertFalse((prefix / "libexec/other").is_symlink())
        self.assertTrue((prefix / "bin/keep_me").is_file())
        self.assertTrue((prefix / "opt/loop_a").is_symlink())
        self.assertEqual(q.restore_quarantine_session(sess.manifest)[0], 0)
        self.assertEqual((prefix / "bin/alias").read_bytes(), b"tool")
        self.assertEqual((prefix / "libexec/other").read_bytes(), b"tool")

    # --- #18 & #28: missing or escaping CFBundleExecutable emits warning, never resolved ---
    def test_issue_18_and_28_missing_or_escaping_cfbundle_executable_warns_not_resolved(self):
        app = _make_app(self.home / "Applications/Run.app", "exe", X86)
        cov_b, warn_b = {}, []
        with utils.track_scan(cov_b, "applications", warn_b):
            base_app = audit.inspect_app_bundle(app)
        self.assertEqual(base_app["status"], "intel_only")

        # Remove declared executable and drop an unrelated arm64 sibling (#18)
        (app / "Contents/MacOS/exe").unlink()
        (app / "Contents/MacOS/unrelated").write_bytes(ARM64)
        cov_a, warn_a = {}, []
        with utils.track_scan(cov_a, "applications", warn_a):
            after_app = audit.inspect_app_bundle(app)
        self.assertEqual(after_app["status"], "non_macho")
        self.assertTrue(any("missing" in w["reason"] for w in warn_a))

        base = {"coverage": {"applications": "complete"}, "scan_warnings": [],
                "applications": {"primary_apps": [base_app]}, "forced_rosetta": {},
                "running_rosetta": [], "launch_items": [], "plugins_and_drivers": {},
                "homebrew": {}, "cli_and_runtimes": {}}
        curr = dict(base, scan_warnings=warn_a, applications={"primary_apps": [after_app]})
        diff = audit.diff_reports(base, curr)
        self.assertEqual(diff["total_resolved"], 0)
        self.assertIn("Intel Apps (/Applications)", diff["unknown_items"])

        # Absolute CFBundleExecutable traversal (#28)
        outside = self.home / "outside_arm"
        outside.write_bytes(ARM64)
        spoof = _make_app(self.home / "Spoof.app", "RealIntel", X86,
                          extra_plist={"CFBundleExecutable": str(outside)})
        cov_s, warn_s = {}, []
        with utils.track_scan(cov_s, "applications", warn_s):
            spoof_info = audit.inspect_app_bundle(spoof)
        self.assertEqual(spoof_info["status"], "non_macho")
        self.assertTrue(any("escapes bundle" in w["reason"] for w in warn_s))

    # --- #19: backdating framework mtime must NOT mark verify resolved ---
    def test_issue_19_backdating_framework_mtime_does_not_mark_verify_resolved(self):
        fw = self.home / "Library/Frameworks/Test.framework"
        (fw / "Versions/A").mkdir(parents=True)
        (fw / "Versions/A/Test").write_bytes(X86)
        (fw / "Test").symlink_to("Versions/A/Test")
        real_path = Path

        def fake_path(p):
            return real_path(self.home / "empty") if str(p).startswith("/Library/") else real_path(p)

        with patch.object(audit, "Path", side_effect=fake_path) as pmod:
            pmod.home.return_value = self.home
            before_p = audit.audit_plugins_and_drivers()
            os.utime(fw, (1_520_000_000, 1_520_000_000))  # 2018
            after_p = audit.audit_plugins_and_drivers()

        base = {"coverage": {"plugins_and_drivers": "complete"}, "scan_warnings": [],
                "applications": {}, "forced_rosetta": {}, "running_rosetta": [],
                "launch_items": [], "plugins_and_drivers": before_p, "homebrew": {}, "cli_and_runtimes": {}}
        curr = dict(base, plugins_and_drivers=after_p)
        diff = audit.diff_reports(base, curr)
        self.assertEqual(diff["total_resolved"], 0)
        self.assertEqual(diff["total_remaining"], 1)

    # --- #20: fast discovery finds .APP and reconciles case-only rename ---
    def test_issue_20_fast_discovery_finds_uppercase_APP_and_reconciles_case_rename(self):
        apps_dir = self.home / "Applications"
        lower = _make_app(apps_dir / "Run.app", "Run", X86)
        before_apps = [audit.inspect_app_bundle(p) for p in audit.find_app_bundles([apps_dir])]
        self.assertEqual(len(before_apps), 1)

        upper = apps_dir / "Run.APP"
        lower.rename(upper)
        after_apps = [audit.inspect_app_bundle(p) for p in audit.find_app_bundles([apps_dir])]
        self.assertEqual(len(after_apps), 1)
        self.assertEqual(after_apps[0]["status"], "intel_only")

        base = {"coverage": {"applications": "complete"}, "scan_warnings": [],
                "applications": {"primary_apps": before_apps}, "forced_rosetta": {},
                "running_rosetta": [], "launch_items": [], "plugins_and_drivers": {},
                "homebrew": {}, "cli_and_runtimes": {}}
        curr = dict(base, applications={"primary_apps": after_apps})
        diff = audit.diff_reports(base, curr)
        self.assertEqual(diff["total_resolved"], 0)
        self.assertEqual(diff["total_remaining"], 1)

    # --- #21: rollback delete & verify succeed after native replacement installed at original path ---
    def test_issue_21_rollback_delete_and_verify_succeed_after_native_replacement_at_same_path(self):
        app = _make_app(self.home / "MyApp.app", "MyApp", X86)
        sess = q.QuarantineSession(self.qroot)
        with sess.applying():
            sess.record_step("cleanup_manual_leftovers", "running")
            sess.quarantine_path(app, requires_sudo=False, reason="old intel app")
            sess.record_step("cleanup_manual_leftovers", "awaiting_verification")
        # Install a brand-new native Apple Silicon app at the exact same path
        _make_app(app, "MyApp", ARM64)
        # Restore still protects the native replacement (conflict!)
        self.assertEqual(q.restore_quarantine_session(sess.manifest, root=self.qroot)[0], 1)
        # Reload active session (reset conflict back to active to test direct delete/verify)
        sess2_app = _make_app(self.home / "MyApp2.app", "MyApp2", X86)
        sess2 = q.QuarantineSession(self.qroot)
        with sess2.applying():
            sess2.record_step("cleanup_manual_leftovers", "running")
            sess2.quarantine_path(sess2_app, requires_sudo=False, reason="old intel app 2")
            sess2.record_step("cleanup_manual_leftovers", "awaiting_verification")
        _make_app(sess2_app, "MyApp2", ARM64)
        vrc, vmsg = q.verify_quarantine_session(sess2.manifest, self.qroot)
        self.assertEqual(vrc, 0, vmsg)
        self.assertIn("replacement", vmsg)
        ok, msg = q.purge_quarantine_session(sess2.session_dir, root=self.qroot)
        self.assertTrue(ok, msg)
        self.assertFalse(sess2.session_dir.exists())
        self.assertTrue(sess2_app.exists())

    # --- #22: interrupted package-only apply does not wedge rollback delete --all ---
    def test_issue_22_interrupted_package_only_apply_does_not_block_rollback_delete_all(self):
        old = self.home / "old"
        old.write_bytes(b"old")
        s1 = q.QuarantineSession(self.qroot, session_id="20261229-100000-000000-aaaaaaaaaa")
        s1.initialize()
        s1.quarantine_path(old)

        app = ex.ApplyExecutor(quarantine_root=self.qroot, use_color=False)
        app.preflight_arm64 = lambda: True

        def fake_reinstall(step):
            app.quarantine.record_arm_packages_installed(["jq"], [])
            raise KeyboardInterrupt

        plan = {"automated_steps": [{"id": "reinstall_homebrew_packages", "title": "pkg", "details": {}}]}
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch.object(app, "_step_reinstall_homebrew_packages", side_effect=fake_reinstall):
            self.assertEqual(app.execute(plan), 1)

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["rollback", "delete", "--all", "--dry-run", "--quarantine-dir", str(self.qroot)]), 0)
            with patch("builtins.input", return_value="y"):
                self.assertEqual(cli.main(["rollback", "delete", "--all", "--quarantine-dir", str(self.qroot)]), 0)
        self.assertEqual(q.list_quarantine_sessions(self.qroot), [])

    # --- #23: audit_homebrew detects cask-only / script-only Intel Homebrew via portable-ruby ---
    def test_issue_23_audit_homebrew_detects_cask_only_and_script_only_intel_brew(self):
        fake_root = self.home / "fs"
        (fake_root / "usr/local/bin").mkdir(parents=True)
        (fake_root / "usr/local/Homebrew/bin").mkdir(parents=True)
        (fake_root / "usr/local/Homebrew/bin/brew").write_text("#!/bin/bash\n")
        (fake_root / "usr/local/bin/brew").symlink_to("../Homebrew/bin/brew")
        (fake_root / "usr/local/Homebrew/Library/Homebrew/vendor/portable-ruby/current/bin").mkdir(parents=True)
        (fake_root / "usr/local/Homebrew/Library/Homebrew/vendor/portable-ruby/current/bin/ruby").write_bytes(X86)
        (fake_root / "usr/local/Caskroom/gcloud-cli").mkdir(parents=True)

        real_path = Path
        def fake_path(p, *a):
            s = str(p)
            if s.startswith(("/usr/local", "/opt/homebrew", "/opt/local")):
                return real_path(str(fake_root) + s, *a)
            return real_path(p, *a)

        def fake_cmd(cmd, **kw):
            if cmd[1] == "config":
                return 0, "HOMEBREW_PREFIX: /usr/local\nmacOS: 26.6.2-arm64\nRosetta 2: false\n", ""
            if cmd[1] == "leaves":
                return 0, "", ""
            if cmd[1] == "tap":
                return 0, "", ""
            if cmd[1] == "info":
                return 0, json.dumps({"formulae": [], "casks": [{"token": "gcloud-cli", "tap": "homebrew/cask"}]}), ""
            return 1, "", ""

        with patch.object(audit, "Path", side_effect=fake_path) as pmod, \
                patch.object(audit, "run_cmd", side_effect=fake_cmd):
            pmod.home.return_value = self.home
            hb = audit.audit_homebrew()
        self.assertTrue(hb["intel_brew_present"])
        self.assertEqual(hb["intel_casks"], ["gcloud-cli"])

    # --- #25: unused dangling or non-UTF-8 ~/.bashrc does not crash update_shell_configs ---
    def test_issue_25_unused_dangling_or_non_utf8_dotfile_does_not_crash_shell_update(self):
        (self.home / ".zprofile").write_text("# clean\n")
        (self.home / ".bashrc").symlink_to(self.home / "deleted/bashrc")
        app = ex.ApplyExecutor(preserve_rollback=False, use_color=False)
        app._verify_backups = lambda: None
        app._verify_packages = lambda: None
        app._confirm = lambda prompt: True
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app._step_update_shell_configs({}), ex.Result.SUCCESS)

        (self.home / ".bashrc").unlink()
        (self.home / ".bashrc").write_bytes(b"# caf\xe9 comment\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app._step_update_shell_configs({}), ex.Result.SUCCESS)
        self.assertEqual((self.home / ".bashrc").read_bytes(), b"# caf\xe9 comment\n")

    # --- #26: core + same-named tap formula in qualify_leaves & _select_exclusions ---
    def test_issue_26_core_and_same_named_tap_formula_in_qualify_leaves_and_skip_formula(self):
        raw = json.dumps({
            "formulae": [
                {"name": "terraform", "full_name": "terraform", "tap": "homebrew/core"},
                {"name": "terraform", "full_name": "hashicorp/tap/terraform", "tap": "hashicorp/tap"},
            ],
            "casks": [],
        })
        pkgs = utils.brew_packages(raw)
        self.assertEqual(
            utils.qualify_leaves(["terraform", "hashicorp/tap/terraform"], pkgs),
            ["hashicorp/tap/terraform", "terraform"],
        )
        self.assertEqual(
            planner._select_exclusions(["terraform"], pkgs["--formula"], "--skip-formula"),
            ["terraform"],
        )

    # --- #29: migrate_vagrant preflights sudo before moving /usr/local/bin/vagrant ---
    def test_issue_29_migrate_vagrant_preflights_sudo_before_moving_symlink(self):
        opt_v = self.home / "opt/vagrant"
        (opt_v / "bin").mkdir(parents=True)
        exe = opt_v / "bin/vagrant"
        exe.write_bytes(X86)
        link = self.home / "usr_local/bin/vagrant"
        link.parent.mkdir(parents=True)
        link.symlink_to(exe)
        step = {"id": "migrate_vagrant", "title": "Vagrant",
                "details": {"binaries": [{"path": str(link), "resolved": str(exe),
                                          "file_version": utils.file_version(exe)}]}}
        app = ex.ApplyExecutor(quarantine_root=self.qroot, use_color=False)
        app.preflight_arm64 = lambda: True
        app._confirm = lambda prompt: True
        real_access = os.access

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch.object(ex, "VAGRANT_PATHS", (str(opt_v), str(link))), \
                patch.object(q, "VAGRANT_PATHS", (str(opt_v), str(link))), \
                patch.object(ex.os, "access", side_effect=lambda p, m: Path(p) != opt_v.parent and real_access(p, m)), \
                patch.object(ex, "ensure_sudo", return_value=1), \
                patch("builtins.input", return_value="2"):
            self.assertEqual(app.execute({"automated_steps": [step]}), 1)
        # Neither symlink nor directory was moved!
        self.assertTrue(link.is_symlink())
        self.assertTrue(opt_v.is_dir())

    # --- #30: standalone CLI prefers real ~/bin binary over earlier ~/.local/bin symlink ---
    def test_issue_30_standalone_cli_prefers_real_binary_over_earlier_symlink(self):
        (self.home / "bin").mkdir()
        (self.home / ".local/bin").mkdir(parents=True)
        real_bin = self.home / "bin/mytool"
        real_bin.write_bytes(X86)
        link = self.home / ".local/bin/mytool"
        link.symlink_to(real_bin)
        with patch.dict(os.environ, {"PATH": "/usr/bin"}):
            res = audit.audit_cli_and_runtimes(intel_brew_present=False)
        matches = [b["path"] for b in res["standalone_intel_bins"] if "mytool" in b["path"]]
        self.assertEqual(matches, [str(real_bin)])

    # --- #35: dangling .zprofile symlink fails cleanly with diagnostic & blocks Intel retirement ---
    def test_issue_35_dangling_zprofile_fails_cleanly_and_blocks_retirement(self):
        zprofile = self.home / ".zprofile"
        missing = self.home / "does-not-exist-profile"
        zprofile.symlink_to(missing)

        # Direct call raises ValueError (never AttributeError) and preserves symlink
        app = ex.ApplyExecutor(preserve_rollback=False, use_color=False)
        app._verify_backups = lambda: None
        app._verify_packages = lambda: None
        app._confirm = lambda prompt: True
        with self.assertRaisesRegex(ValueError, r"broken symlink.*\.zprofile|\.zprofile.*broken symlink"):
            app._step_update_shell_configs({})
        self.assertTrue(zprofile.is_symlink())
        self.assertEqual(os.readlink(zprofile), str(missing))

        # Full execute() fails update_shell_configs, blocks uninstall_intel_homebrew, exits 1
        plan = {
            "has_automated_work": True,
            "automated_steps": [
                {"id": "backup", "title": "Backup", "details": {}},
                {"id": "update_shell_configs", "title": "Shell", "details": {}},
                {"id": "uninstall_intel_homebrew", "title": "Retire", "details": {}},
            ],
        }
        exec_app = ex.ApplyExecutor(quarantine_root=self.qroot, use_color=False)
        exec_app.preflight_arm64 = lambda: True
        exec_app._verify_backups = lambda: None
        exec_app._verify_packages = lambda: None
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                patch.object(exec_app, "_step_backup", return_value=ex.Result.SUCCESS), \
                patch.object(exec_app, "_step_uninstall_intel_homebrew",
                             side_effect=AssertionError("must be blocked")):
            rc = exec_app.execute(plan)
        self.assertEqual(rc, 1)
        self.assertEqual(exec_app.results["update_shell_configs"], ex.Result.FAILED)
        self.assertEqual(exec_app.results["uninstall_intel_homebrew"], ex.Result.BLOCKED)
        self.assertIn("broken symlink", err.getvalue())
        self.assertTrue(zprofile.is_symlink())

        # CLI path also returns controlled exit code 1 with diagnostic
        cli_err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(cli_err), \
                patch.object(cli, "run_full_audit", return_value={}), \
                patch.object(cli, "build_migration_plan", return_value=plan), \
                patch.object(cli, "render_plan_terminal", return_value="plan"), \
                patch("builtins.input", return_value="y"), \
                patch.object(ex.ApplyExecutor, "preflight_arm64", return_value=True), \
                patch.object(ex.ApplyExecutor, "_step_backup", return_value=ex.Result.SUCCESS), \
                patch.object(ex.ApplyExecutor, "_verify_backups", return_value=None), \
                patch.object(ex.ApplyExecutor, "_verify_packages", return_value=None):
            cli_rc = cli.main(["apply", "--no-color", "--quarantine-dir", str(self.qroot)])
        self.assertEqual(cli_rc, 1)
        self.assertIn("broken symlink", cli_err.getvalue())
        self.assertTrue(zprofile.is_symlink())

    # --- #36: quoted/tab-indented here-docs preserved; fresh shell resolves native Homebrew ---
    def test_issue_36_heredoc_examples_preserved_and_native_init_active(self):
        # Case 1: quoted here-doc with Intel shellenv example -> preserved verbatim & native appended
        zprofile = self.home / ".zprofile"
        original_quoted = (
            "cat <<'EXAMPLE' >/dev/null\n"
            'eval "$(/usr/local/bin/brew shellenv)"\n'
            "EXAMPLE\n"
        )
        zprofile.write_text(original_quoted, encoding="utf-8")

        app = ex.ApplyExecutor(preserve_rollback=False, use_color=False)
        app._verify_backups = lambda: None
        app._verify_packages = lambda: None
        app._confirm = lambda prompt: True
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app._step_update_shell_configs({}), ex.Result.SUCCESS)

        saved = zprofile.read_text(encoding="utf-8")
        self.assertIn(original_quoted, saved)
        self.assertTrue(saved.rstrip().endswith('eval "$(/opt/homebrew/bin/brew shellenv)"'))

        # Verify in a fresh zsh -f that sourcing updated .zprofile actually activates native brew!
        if Path("/bin/zsh").is_file():
            fake_native_bin = self.home / "fake_native_bin"
            fake_native_bin.mkdir()
            (fake_native_bin / "brew").write_text("#!/bin/sh\necho native\n", encoding="utf-8")
            (fake_native_bin / "brew").chmod(0o755)
            probe = subprocess.run(
                [
                    "/bin/zsh", "-f", "-c",
                    f'function /opt/homebrew/bin/brew {{ printf \'export PATH="{fake_native_bin}:$PATH"\\n\'; }}\n'
                    f'PATH="/usr/bin:/bin"; source "{zprofile}"; command -v brew',
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(probe.returncode, 0, probe.stderr)
            self.assertEqual(probe.stdout.strip(), str(fake_native_bin / "brew"))

        # Case 2: tab-indented here-doc (<<-'EXAMPLE') containing native example is NOT counted as active
        tab_heredoc = (
            "if true; then\n"
            "\tcat <<-'EXAMPLE' >/dev/null\n"
            '\t\teval "$(/opt/homebrew/bin/brew shellenv)"\n'
            "\tEXAMPLE\n"
            "fi\n"
        )
        zprofile.write_text(tab_heredoc, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app._step_update_shell_configs({}), ex.Result.SUCCESS)
        saved_tab = zprofile.read_text(encoding="utf-8")
        self.assertIn(tab_heredoc, saved_tab)
        self.assertTrue(saved_tab.rstrip().endswith('eval "$(/opt/homebrew/bin/brew shellenv)"'))

        # Case 3: real Intel shellenv immediately after closing delimiter IS rewritten (no duplicate)
        after_delim = (
            'cat <<"EXAMPLE" >/dev/null\n'
            'eval "$(/usr/local/bin/brew shellenv)"\n'
            "EXAMPLE\n"
            'eval "$(/usr/local/bin/brew shellenv)"\n'
        )
        zprofile.write_text(after_delim, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app._step_update_shell_configs({}), ex.Result.SUCCESS)
        saved_after = zprofile.read_text(encoding="utf-8").splitlines()
        self.assertEqual(saved_after[1], 'eval "$(/usr/local/bin/brew shellenv)"')
        self.assertEqual(saved_after[3], 'eval "$(/opt/homebrew/bin/brew shellenv)"')
        self.assertEqual(len(saved_after), 4)

        # Case 4: here-string (<<<) and arithmetic (<<) do not mask real shellenv
        herestring_and_arith = (
            'x=$(( 1 << 2 ))\n'
            'cat <<< "hello" >/dev/null\n'
            'eval "$(/usr/local/bin/brew shellenv)"\n'
        )
        zprofile.write_text(herestring_and_arith, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app._step_update_shell_configs({}), ex.Result.SUCCESS)
        self.assertIn('eval "$(/opt/homebrew/bin/brew shellenv)"', zprofile.read_text(encoding="utf-8"))

        # Case 5: unclosed here-document in .zprofile fails cleanly instead of appending dead code
        zprofile.write_text("cat <<'UNCLOSED' >/dev/null\necho hi\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "Unclosed here-document"):
            app._step_update_shell_configs({})

    # --- #5 edge case: missing fingerprint during planning fails closed in apply ---
    def test_issue_05b_missing_fingerprint_during_planning_fails_closed(self):
        for preserve in (True, False):
            with self.subTest(preserve_rollback=preserve):
                fw = self.home / f"Library/Frameworks/NoHash{int(preserve)}.framework"
                (fw / "Versions/A").mkdir(parents=True)
                nested = fw / "Versions/A/NoHash"
                nested.write_bytes(X86)
                ver = utils.file_version(fw)
                rep = {"plugins_and_drivers": {"Third-Party Frameworks": [{
                    "name": fw.name, "path": str(fw), "likely_obsolete": True,
                    "mtime_year": 2015, "file_version": ver,
                }]}}
                with patch.object(planner, "fingerprint", side_effect=OSError("transient read error")):
                    plan = planner.build_migration_plan(rep, preserve_rollback=preserve)
                step = next(s for s in plan["automated_steps"] if s["id"] == "cleanup_leftovers")
                self.assertIsNone(step["details"]["items"][0]["sha256"])

                # Mutate nested binary before apply confirmation; apply MUST fail closed!
                nested.write_bytes(ARM64)
                app = ex.ApplyExecutor(preserve_rollback=preserve, quarantine_root=self.qroot, use_color=False)
                app.preflight_arm64 = lambda: True
                app._confirm = lambda prompt: True
                err = io.StringIO()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
                        patch.object(app, "_move_to_trash", side_effect=AssertionError("must not trash")) as trash_mock:
                    self.assertEqual(app.execute(plan), 1)
                    trash_mock.assert_not_called()
                self.assertIn("Missing content fingerprint", err.getvalue())
                self.assertEqual(nested.read_bytes(), ARM64)

    # --- #8 edge case: comment-only or substring mention of Intel sibling is ignored ---
    def test_issue_08b_comment_only_or_substring_sibling_mention_not_intel_only(self):
        app = _make_app(
            self.home / "Commented.app",
            "launch",
            b"#!/bin/sh\n# do not run oldtool\n/usr/bin/uname -m # oldtool\n",
        )
        (app / "Contents/MacOS/oldtool").write_bytes(X86)
        info = audit.inspect_app_bundle(app)
        self.assertNotEqual(info["status"], "intel_only")
        self.assertIn("MacOS/oldtool", info["embedded_intel_helpers"])
        plan = cl.build_cleanup_plan({"applications": {"primary_apps": [info]}}, quarantine_root=self.qroot)
        self.assertEqual(plan["quarantinable"], [])

        # Substring in another binary's name must not match the Intel sibling
        app2 = _make_app(
            self.home / "NativeSibling.app",
            "launch",
            b'#!/bin/sh\nexec "$(dirname "$0")/oldtool_arm64"\n',
        )
        (app2 / "Contents/MacOS/oldtool").write_bytes(X86)
        (app2 / "Contents/MacOS/oldtool_arm64").write_bytes(ARM64)
        info2 = audit.inspect_app_bundle(app2)
        self.assertEqual(info2["status"], "apple_silicon")
        self.assertEqual(info2["note"], "script -> oldtool_arm64")
        self.assertIn("MacOS/oldtool", info2["embedded_intel_helpers"])

    # --- #2 edge case: 'Previously Relocated Items - Notes/miniconda-project' must NOT expand ---
    def test_issue_02b_user_relocated_notes_and_miniconda_project_not_expanded(self):
        proj = self.home / "Previously Relocated Items - Notes" / "miniconda-project"
        app = _make_app(proj / "sub/Tool.app", "Tool", X86)
        (proj / "important_notes.md").write_text("do not delete")

        with patch.object(audit, "find_app_bundles", return_value=[]), \
                patch.object(audit, "query_system_profiler_intel_apps",
                             return_value=[{"name": "Tool", "path": str(app), "version": "1", "arch_kind": "arch_i64"}]), \
                patch.object(audit, "batch_last_used_dates", return_value={}):
            apps_rep = audit.audit_applications(include_system_profiler=True)

        self.assertEqual([a["path"] for a in apps_rep["other_intel_apps"]], [str(app)])
        self.assertEqual(apps_rep["leftover_intel_apps"], [])

        # Even if fed directly as leftover_intel_apps, cleanup limits the offer to Tool.app only
        plan = cl.build_cleanup_plan(
            {"applications": {"leftover_intel_apps": [audit.inspect_app_bundle(app)]},
             "cli_and_runtimes": {}, "plugins_and_drivers": {}},
            quarantine_root=self.qroot,
        )
        self.assertEqual([i["path"] for i in plan["quarantinable"]], [str(app)])
        self.assertNotIn(str(proj), [i["path"] for i in plan["quarantinable"]])

    # --- #18 edge case: declared CFBundleExecutable replaced by directory warns & marks unknown ---
    def test_issue_18b_directory_replacing_declared_executable_warns_and_marks_unknown(self):
        app = _make_app(self.home / "Applications/DirExe.app", "exe", X86)
        cov_b, warn_b = {}, []
        with utils.track_scan(cov_b, "applications", warn_b):
            base_app = audit.inspect_app_bundle(app)
        self.assertEqual(base_app["status"], "intel_only")

        # Replace Contents/MacOS/exe with a directory of the exact same name
        exe_path = app / "Contents/MacOS/exe"
        exe_path.unlink()
        exe_path.mkdir()
        cov_a, warn_a = {}, []
        with utils.track_scan(cov_a, "applications", warn_a):
            after_app = audit.inspect_app_bundle(app)
        self.assertEqual(after_app["status"], "non_macho")
        self.assertTrue(any("not a regular file" in w["reason"] for w in warn_a))

        base = {"coverage": {"applications": "complete"}, "scan_warnings": [],
                "applications": {"primary_apps": [base_app]}, "forced_rosetta": {},
                "running_rosetta": [], "launch_items": [], "plugins_and_drivers": {},
                "homebrew": {}, "cli_and_runtimes": {}}
        curr = dict(base, scan_warnings=warn_a, applications={"primary_apps": [after_app]})
        diff = audit.diff_reports(base, curr)
        self.assertEqual(diff["total_resolved"], 0)
        self.assertIn("Intel Apps (/Applications)", diff["unknown_items"])

    # --- #32: cross-version legacy v1 fingerprint sessions (with & without resource forks) + no v2 downgrade ---
    def test_issue_32_legacy_v1_fingerprint_compatibility_and_no_v2_downgrade(self):
        def _make_legacy_session(target_file: Path, sid: str) -> tuple[Path, dict]:
            sdir = self.qroot / sid
            (sdir / "deleted").mkdir(parents=True)
            (sdir / "shell").mkdir(parents=True)
            os.chmod(self.qroot, 0o700)
            os.chmod(sdir, 0o700)
            os.chmod(sdir / "deleted", 0o700)
            os.chmod(sdir / "shell", 0o700)
            v1_hash = q.fingerprint(target_file, include_rsrc=False)
            ident = q._identity(target_file)
            parent_ident = q._identity(target_file.parent)
            slot = sdir / "deleted/000000-000000"
            target_file.rename(slot)
            # Pre-PR manifest format: version=2, NO fingerprint_version key
            manifest = {
                "application": q.FORMAT,
                "version": 2,
                "session_id": sid,
                "created_at": "2026-12-29T00:00:00+00:00",
                "quarantine_dir": str(sdir),
                "identity": q._identity(sdir),
                "state": "active",
                "steps": {"cleanup_manual_leftovers": "success"},
                "actions": [{
                    "type": "quarantined_path",
                    "reason": "Legacy pre-PR session",
                    "requires_sudo": False,
                    "pending": False,
                    "moves": [{
                        "original_path": str(target_file),
                        "quarantine_path": str(slot),
                        "identity": ident,
                        "parent": parent_ident,
                        "sha256": v1_hash,
                    }],
                }],
            }
            q._save(sdir, manifest)
            return sdir, manifest

        # Control: forkless legacy v1 session verifies, restores, and purges cleanly without warning
        forkless = self.home / "legacy_plain.dat"
        forkless.write_bytes(b"plain-data")
        sdir_plain, man_plain = _make_legacy_session(forkless, "20261229-090000-000000-1111111111")
        vrc, vmsg = q.verify_quarantine_session(man_plain, self.qroot)
        self.assertEqual(vrc, 0, vmsg)
        self.assertNotIn("resource fork", vmsg)
        rrc, rlogs = q.restore_quarantine_session(man_plain, root=self.qroot)
        self.assertEqual(rrc, 0, rlogs)
        self.assertEqual(forkless.read_bytes(), b"plain-data")
        self.assertTrue(q.purge_quarantine_session(sdir_plain, root=self.qroot)[0])

        if sys.platform != "darwin":
            return

        # Resource-fork legacy v1 session: verifies with explicit warning, gates purge, restores cleanly
        rsrc_file = self.home / "legacy_rsrc.dat"
        rsrc_file.write_bytes(b"data-fork-v1")
        Path(os.path.join(str(rsrc_file), "..namedfork", "rsrc")).write_bytes(b"legacy-rsrc-bytes")
        sdir_rsrc, man_rsrc = _make_legacy_session(rsrc_file, "20261229-090500-000000-2222222222")

        loaded = q.list_quarantine_sessions(self.qroot)
        self.assertEqual([s["session_id"] for s in loaded], ["20261229-090500-000000-2222222222"])
        vrc, vmsg = q.verify_quarantine_session(loaded[0]["manifest"], self.qroot)
        self.assertEqual(vrc, 0, vmsg)
        self.assertIn("Legacy fingerprint v1", vmsg)
        self.assertIn("resource fork", vmsg)

        # Dry-run purge succeeds with explicit LEGACY REVIEW note; live purge without opt-in refuses
        pok, pmsg = q.purge_quarantine_session(sdir_rsrc, dry_run=True, root=self.qroot)
        self.assertTrue(pok, pmsg)
        self.assertIn("LEGACY REVIEW REQUIRED", pmsg)
        self.assertFalse(q.purge_quarantine_session(sdir_rsrc, dry_run=False, root=self.qroot)[0])

        # Restore recovers both data fork and resource fork with explicit warning
        rrc, rlogs = q.restore_quarantine_session(loaded[0]["manifest"], root=self.qroot)
        self.assertEqual(rrc, 0, rlogs)
        self.assertTrue(any("resource fork" in line for line in rlogs))
        self.assertEqual(rsrc_file.read_bytes(), b"data-fork-v1")
        self.assertEqual(Path(os.path.join(str(rsrc_file), "..namedfork", "rsrc")).read_bytes(), b"legacy-rsrc-bytes")

        # New v2 session NEVER silently downgrades to v1 when resource fork changes!
        v2_file = self.home / "new_v2_rsrc.dat"
        v2_file.write_bytes(b"data-fork-v2")
        Path(os.path.join(str(v2_file), "..namedfork", "rsrc")).write_bytes(b"orig-v2-rsrc")
        sess_v2 = q.QuarantineSession(self.qroot)
        sess_v2.initialize()
        self.assertEqual(sess_v2.manifest["fingerprint_version"], q.FINGERPRINT_VERSION)
        sess_v2.quarantine_path(v2_file)
        saved_v2 = Path(sess_v2.manifest["actions"][0]["moves"][0]["quarantine_path"])
        Path(os.path.join(str(saved_v2), "..namedfork", "rsrc")).write_bytes(b"tampered-v2-rsrc")
        self.assertEqual(q.verify_quarantine_session(sess_v2.manifest, self.qroot)[0], 1)
        self.assertEqual(q.restore_quarantine_session(sess_v2.manifest, root=self.qroot)[0], 1)
        self.assertFalse(q.purge_quarantine_session(sess_v2.session_dir, dry_run=True, root=self.qroot)[0])

    # --- #33: cross-version interrupted legacy v1 purge journal (files + symlinks) + v2 strictness ---
    def test_issue_33_legacy_v1_interrupted_purge_resume_and_v2_strictness(self):
        tree = self.home / "legacy_purge_tree"
        tree.mkdir()
        (tree / "keep.txt").write_bytes(b"remaining-file")
        (tree / "sym").symlink_to("keep.txt")

        sid = "20261229-091000-000000-3333333333"
        sdir = self.qroot / sid
        (sdir / "deleted").mkdir(parents=True)
        (sdir / "shell").mkdir(parents=True)
        os.chmod(self.qroot, 0o700)
        os.chmod(sdir, 0o700)
        os.chmod(sdir / "deleted", 0o700)
        os.chmod(sdir / "shell", 0o700)
        slot = sdir / "deleted/000000-000000"
        v1_hash = q.fingerprint(tree, include_rsrc=False)
        ident = q._identity(tree)
        parent_ident = q._identity(tree.parent)
        tree.rename(slot)

        # Build pre-PR 930f09b v1 purge_entries (stat-only, including 7-int symlink record, NO purge_format key)
        purge_entries = {}
        for rel in ("deleted/000000-000000/keep.txt", "deleted/000000-000000/sym", "deleted/000000-000000"):
            purge_entries[rel] = q._node_state(sdir / rel, version=1)
        manifest = {
            "application": q.FORMAT,
            "version": 2,
            "session_id": sid,
            "created_at": "2026-12-29T00:00:00+00:00",
            "quarantine_dir": str(sdir),
            "identity": q._identity(sdir),
            "state": "purging",
            "purge_entries": purge_entries,
            "steps": {"cleanup_manual_leftovers": "success"},
            "actions": [{
                "type": "quarantined_path",
                "reason": "Legacy purge",
                "requires_sudo": False,
                "pending": False,
                "moves": [{
                    "original_path": str(tree),
                    "quarantine_path": str(slot),
                    "identity": ident,
                    "parent": parent_ident,
                    "sha256": v1_hash,
                }],
            }],
        }
        q._save(sdir, manifest)

        # Dry-run preview succeeds and clearly identifies legacy v1 journal (no false "Changed" error!)
        ok, msg = q.purge_quarantine_session(sdir, dry_run=True, root=self.qroot)
        self.assertTrue(ok, msg)
        self.assertIn("Resume legacy", msg)
        self.assertIn("legacy purge v1", msg)

        # Blind delete without explicit legacy confirmation is refused (both direct & CLI --all)
        self.assertFalse(q.purge_quarantine_session(sdir, dry_run=False, root=self.qroot)[0])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(
                cli.main(["rollback", "delete", "--all", "--dry-run", "--quarantine-dir", str(self.qroot)]),
                1,
            )

        # Real modification on a legacy entry still fails as an observed change
        extra = slot / "unexpected"
        extra.write_bytes(b"intruder")
        bad_ok, bad_msg = q.purge_quarantine_session(sdir, dry_run=True, root=self.qroot)
        self.assertFalse(bad_ok)
        self.assertIn("Changed or new item during purge", bad_msg)
        extra.unlink()

        # Explicit CLI review + double confirmation completes legacy v1 purge cleanly
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch("builtins.input", side_effect=["y", "y"]):
            self.assertEqual(
                cli.main(["rollback", "delete", "--session", sid, "--quarantine-dir", str(self.qroot)]),
                0,
            )
        self.assertFalse(sdir.exists())

        # New v2 interrupted purge persists purge_format=2 and detects symlink retarget + same-size/mtime edit
        tree2 = self.home / "v2_purge_tree"
        tree2.mkdir()
        (tree2 / "a").write_bytes(b"first")
        (tree2 / "link").symlink_to("target_a")
        sess2 = q.QuarantineSession(self.qroot)
        sess2.initialize()
        sess2.quarantine_path(tree2)
        real_del = q._delete_node

        def stop_first(*args):
            real_del(*args)
            raise KeyboardInterrupt

        with patch.object(q, "_delete_node", side_effect=stop_first):
            self.assertFalse(q.purge_quarantine_session(sess2.session_dir, root=self.qroot)[0])
        j2 = json.loads(sess2.manifest_path.read_text())
        self.assertEqual(j2["purge_format"], q.PURGE_FORMAT_VERSION)
        saved2 = Path(j2["actions"][0]["moves"][0]["quarantine_path"])
        link2 = saved2 / "link"
        link2.unlink()
        link2.symlink_to("target_b")
        ok2, msg2 = q.purge_quarantine_session(sess2.session_dir, dry_run=True, root=self.qroot)
        self.assertFalse(ok2)
        self.assertIn("Changed or new item during purge", msg2)


if __name__ == "__main__":
    unittest.main()
