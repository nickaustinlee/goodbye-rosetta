"""Isolated tests for `goodbye-rosetta cleanup` (zero-sudo quarantine, Finder reveal, protection)."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from goodbye_rosetta import cleanup as cl
from goodbye_rosetta.cli import main
from goodbye_rosetta.quarantine import (
    fingerprint,
    purge_quarantine_session,
    restore_quarantine_session,
    verify_quarantine_session,
)


class CleanupTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.qroot = self.home / "quarantine"
        stack.enter_context(patch.object(Path, "home", return_value=self.home))

        # User-owned Intel runtime (with nested archived .app that must deduplicate!)
        self.conda = self.home / "anaconda2"
        (self.conda / "bin/Assistant.app/Contents/MacOS").mkdir(parents=True)
        (self.conda / "bin/python").write_bytes(b"intel-python")
        (self.conda / "bin/Assistant.app/Contents/MacOS/Assistant").write_bytes(b"intel-qt")

        # User-owned Intel app (developer build)
        self.dev_app = self.home / "Projects/demo/dist/Tool.app"
        (self.dev_app / "Contents/MacOS").mkdir(parents=True)
        (self.dev_app / "Contents/MacOS/Tool").write_bytes(b"intel-tool")

        # User-owned support helper
        self.helper = self.home / "Library/Application Support/OldVendor/WatchDog.app"
        (self.helper / "Contents/MacOS").mkdir(parents=True)
        (self.helper / "Contents/MacOS/WatchDog").write_bytes(b"intel-watchdog")

        # Simulated root-owned/admin runtime
        self.shared_dir = self.home / "shared_root_runtime"
        (self.shared_dir / "bin").mkdir(parents=True)
        (self.shared_dir / "bin/python").write_bytes(b"root-python")

        self.report = {
            "applications": {
                "primary_apps": [],
                "other_intel_apps": [
                    {"name": "Tool", "path": str(self.dev_app), "status": "intel_only",
                     "is_game": False, "mtime_year": 2025, "last_used": "2025-12-29"},
                ],
                "support_intel_apps": [
                    {"name": "WatchDog", "path": str(self.helper), "status": "intel_only",
                     "mtime_year": 2021, "last_used": "never / unknown"},
                    {"name": "adobe_licensing_helper",
                     "path": "/Library/Application Support/Adobe/Acrobat/adobe_licensing_helper.app",
                     "status": "intel_only", "mtime_year": 2024},
                ],
                "leftover_intel_apps": [
                    {"name": "Assistant", "path": str(self.conda / "bin/Assistant.app"),
                     "status": "intel_only", "mtime_year": 2017},
                ],
                "steam_games": [
                    {"name": "Empire Total War", "path": "/tmp/Steam/Empire.app", "status": "intel_only"},
                ],
            },
            "plugins_and_drivers": {
                "Kernel Extensions (Legacy)": [
                    {"name": "HighPointIOP.kext", "path": "/Library/Extensions/HighPointIOP.kext",
                     "status": "intel_only", "mtime_year": 2026},
                ],
            },
            "cli_and_runtimes": {
                "intel_runtimes": [
                    {"runtime": "Anaconda 2 (~/anaconda2)", "path": str(self.conda / "bin/python"),
                     "root_dir": str(self.conda), "mtime_year": 2017},
                    {"runtime": "Anaconda 3 (/opt/anaconda3)", "path": str(self.shared_dir / "bin/python"),
                     "root_dir": str(self.shared_dir), "mtime_year": 2020},
                ],
                "standalone_intel_bins": [
                    {"name": "prlcore2dmp", "path": "/usr/local/bin/prlcore2dmp",
                     "resolved": "/Applications/Parallels Desktop.app/Contents/MacOS/prlcore2dmp",
                     "status": "intel_only"},
                    {"name": "vagrant", "path": "/usr/local/bin/vagrant",
                     "resolved": "/opt/vagrant/bin/vagrant", "status": "intel_only"},
                ],
            },
        }

    def _fake_lstat_with_root_shared(self):
        real_lstat = Path.lstat
        shared = self.shared_dir

        def fake(path):
            st = real_lstat(path)
            if path == shared or shared in path.parents:
                return unittest.mock.Mock(
                    st_mode=st.st_mode, st_ino=st.st_ino, st_dev=st.st_dev,
                    st_nlink=st.st_nlink, st_uid=0, st_gid=0,
                    st_size=st.st_size, st_mtime_ns=st.st_mtime_ns, st_ctime_ns=st.st_ctime_ns,
                    st_flags=getattr(st, "st_flags", 0),
                )
            return st
        return fake

    def test_plan_classifies_deduplicates_and_protects_vendor_items(self):
        with patch.object(Path, "lstat", self._fake_lstat_with_root_shared()):
            plan = cl.build_cleanup_plan(self.report, quarantine_root=self.qroot)

        q_paths = [i["path"] for i in plan["quarantinable"]]
        f_paths = [i["path"] for i in plan["finder_reveal"]]
        p_names = [i["name"] for i in plan["protected"]]

        # Nested Assistant.app inside ~/anaconda2 is deduplicated under ~/anaconda2
        self.assertEqual(q_paths, [str(self.conda), str(self.dev_app), str(self.helper)])
        self.assertEqual(f_paths, [str(self.shared_dir)])
        self.assertIn("Adobe (1 helper apps)", p_names)
        self.assertIn("HighPointIOP.kext", p_names)
        self.assertIn("prlcore2dmp", p_names)
        self.assertIn("Empire Total War", p_names)

        # Dev build warning & runtime warning rendered clearly
        text = cl.render_cleanup_plan(plan, use_color=False)
        self.assertIn("Developer build", text)
        self.assertIn("Entire runtime/environment folder", text)
        self.assertIn("Finder Reveal Only", text)
        self.assertIn("Protected / Vendor-Managed", text)

    def test_dry_run_and_declining_leave_no_quarantine_or_changes(self):
        with patch.object(Path, "lstat", self._fake_lstat_with_root_shared()):
            plan = cl.build_cleanup_plan(self.report, quarantine_root=self.qroot)

        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch("subprocess.run", side_effect=AssertionError("unexpected subprocess")):
            exe_dry = cl.CleanupExecutor(dry_run=True, quarantine_root=self.qroot, use_color=False)
            self.assertEqual(exe_dry.execute(plan), 0)
        self.assertFalse(self.qroot.exists())
        self.assertTrue(self.conda.exists() and self.dev_app.exists() and self.helper.exists())

        with contextlib.redirect_stdout(io.StringIO()), \
                patch("builtins.input", return_value="n"), \
                patch("subprocess.run", side_effect=AssertionError("unexpected subprocess")):
            exe_no = cl.CleanupExecutor(dry_run=False, quarantine_root=self.qroot, use_color=False)
            self.assertEqual(exe_no.execute(plan), 0)
        self.assertFalse(self.qroot.exists())

    def test_selective_quarantine_finder_reveal_rollback_and_delete(self):
        conda_hash = fingerprint(self.conda)
        helper_hash = fingerprint(self.helper)
        with patch.object(Path, "lstat", self._fake_lstat_with_root_shared()):
            plan = cl.build_cleanup_plan(self.report, quarantine_root=self.qroot)

        # Select conda=y, dev_app=n, helper=y; confirm batch=y; Finder reveal shared_dir=y
        answers = iter(["y", "n", "y", "y", "y"])
        with contextlib.redirect_stdout(io.StringIO()), \
                patch("builtins.input", side_effect=lambda _: next(answers)), \
                patch("goodbye_rosetta.cleanup.subprocess.run") as open_mock:
            open_mock.return_value.returncode = 0
            exe = cl.CleanupExecutor(dry_run=False, quarantine_root=self.qroot, use_color=False)
            self.assertEqual(exe.execute(plan), 0)

        # Selected items quarantined, declined dev_app untouched, shared_dir opened in Finder only
        self.assertFalse(self.conda.exists())
        self.assertFalse(self.helper.exists())
        self.assertTrue(self.dev_app.exists())
        self.assertTrue(self.shared_dir.exists())
        open_mock.assert_called_once_with(["/usr/bin/open", "-R", str(self.shared_dir)], check=False)

        # Verify -> Restore -> Verify -> Delete via standard v2 quarantine engine
        session = exe.quarantine
        self.assertIsNotNone(session)
        self.assertEqual(verify_quarantine_session(session.manifest, self.qroot)[0], 0)
        rc, logs = restore_quarantine_session(session.manifest, root=self.qroot)
        self.assertEqual(rc, 0, logs)
        self.assertEqual(fingerprint(self.conda), conda_hash)
        self.assertEqual(fingerprint(self.helper), helper_hash)
        self.assertEqual(verify_quarantine_session(session.manifest, self.qroot)[0], 0)
        ok, msg = purge_quarantine_session(session.session_dir, root=self.qroot)
        self.assertTrue(ok, msg)
        self.assertFalse(session.session_dir.exists())

    def test_drift_during_review_blocks_quarantine(self):
        plan = cl.build_cleanup_plan(self.report, quarantine_root=self.qroot)
        plan["quarantinable"] = [i for i in plan["quarantinable"] if i["path"] == str(self.helper)]
        plan["finder_reveal"] = []

        # Modify target after inspection before confirmation completes
        (self.helper / "Contents/MacOS/tampered").write_bytes(b"changed")
        os.utime(self.helper, (1_700_000_000, 1_700_000_000))

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch("builtins.input", side_effect=["y", "y"]):
            exe = cl.CleanupExecutor(dry_run=False, quarantine_root=self.qroot, use_color=False)
            self.assertEqual(exe.execute(plan), 1)
        self.assertTrue(self.helper.exists())

    def test_nested_edit_at_confirmation_blocks_entire_batch(self):
        plan = cl.build_cleanup_plan(self.report, quarantine_root=self.qroot)
        binary = self.helper / "Contents/MacOS/WatchDog"
        version = cl.file_version(self.helper)

        def approve(prompt):
            if "Move these" in prompt:
                before = binary.stat()
                binary.write_bytes(b"other-watchdog")
                os.utime(binary, ns=(before.st_atime_ns, before.st_mtime_ns))
                self.assertEqual(cl.file_version(self.helper), version)
            return "y"

        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
                patch("builtins.input", side_effect=approve):
            exe = cl.CleanupExecutor(quarantine_root=self.qroot, use_color=False)
            self.assertEqual(exe.execute(plan), 1)
        self.assertIn("changed since inspection", err.getvalue())
        self.assertTrue(self.conda.exists() and self.dev_app.exists())
        self.assertEqual(binary.read_bytes(), b"other-watchdog")
        self.assertFalse(self.qroot.exists())

    def test_unverifiable_tree_is_manual_only(self):
        with patch.object(cl, "fingerprint", side_effect=PermissionError("denied")):
            plan = cl.build_cleanup_plan(self.report, quarantine_root=self.qroot)
        self.assertFalse(plan["quarantinable"])
        self.assertIn(str(self.helper), [i["path"] for i in plan["finder_reveal"]])

    def test_symlinked_parent_does_not_offer_resolved_app(self):
        alias = self.home / "alias"
        alias.symlink_to(self.dev_app.parent, target_is_directory=True)
        linked = alias / self.dev_app.name
        report = {"applications": {"primary_apps": [
            {"name": "Tool", "path": str(linked), "status": "intel_only"},
        ]}}
        plan = cl.build_cleanup_plan(report, quarantine_root=self.qroot)
        self.assertFalse(plan["quarantinable"])
        self.assertEqual([i["path"] for i in plan["protected"]], [str(linked)])
        self.assertIn("symlink", plan["protected"][0]["reason"])

    def test_missing_path_under_symlinked_parent_ignored_and_large_hash_notice(self):
        alias = self.home / "alias"
        alias.symlink_to(self.dev_app.parent, target_is_directory=True)
        missing = alias / "DoesNotExist.app"
        report = {"applications": {"primary_apps": [
            {"name": "Missing", "path": str(missing), "status": "intel_only"},
            {"name": "Tool", "path": str(self.dev_app), "status": "intel_only"},
        ]}}
        err = io.StringIO()
        with contextlib.redirect_stderr(err), patch.object(cl, "LARGE_HASH_NOTICE_BYTES", 1):
            plan = cl.build_cleanup_plan(report, quarantine_root=self.qroot)
        self.assertEqual([i["path"] for i in plan["quarantinable"]], [str(self.dev_app)])
        self.assertEqual(plan["protected"], [])
        self.assertIn(f"Hashing {self.dev_app}", err.getvalue())

    def test_finder_failures_propagate_and_do_not_count_as_reveals(self):
        with patch.object(cl, "_inspect_tree_for_user_quarantine", return_value=(0, False, "manual")):
            plan = cl.build_cleanup_plan(self.report, quarantine_root=self.qroot)
        plan["finder_reveal"] = plan["finder_reveal"][:3]
        out, err = io.StringIO(), io.StringIO()
        results = [subprocess.CompletedProcess([], 1), OSError("cannot launch"),
                   subprocess.CompletedProcess([], 0)]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                patch("builtins.input", return_value="y"), \
                patch("goodbye_rosetta.cleanup.subprocess.run", side_effect=results) as opener:
            exe = cl.CleanupExecutor(quarantine_root=self.qroot, use_color=False)
            self.assertEqual(exe.execute(plan), 1)
        self.assertEqual(opener.call_count, 3)
        self.assertIn(str(self.conda), err.getvalue())
        self.assertIn("cannot launch", err.getvalue())
        self.assertIn("1 revealed in Finder", out.getvalue())
        self.assertNotIn("Cleanup complete", out.getvalue())
        self.assertFalse(self.qroot.exists())

    def test_forbidden_roots_and_symlinks_never_quarantined(self):
        link_app = self.home / "Link.app"
        link_app.symlink_to(self.dev_app)
        bad_report = {
            "applications": {
                "primary_apps": [
                    {"name": "Home", "path": str(self.home), "status": "intel_only", "is_game": False},
                    {"name": "Link", "path": str(link_app), "status": "intel_only", "is_game": False},
                ],
                "other_intel_apps": [], "support_intel_apps": [],
                "leftover_intel_apps": [], "steam_games": [],
            },
            "plugins_and_drivers": {},
            "cli_and_runtimes": {"intel_runtimes": [], "standalone_intel_bins": []},
        }
        plan = cl.build_cleanup_plan(bad_report, quarantine_root=self.qroot)
        self.assertEqual(plan["quarantinable"], [])
        self.assertTrue(any(p["path"] == str(self.home) for p in plan["protected"]))
        self.assertTrue(any(f["path"] == str(link_app) for f in plan["finder_reveal"]))

    def test_cli_cleanup_dry_run(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), \
                patch("goodbye_rosetta.cli.run_full_audit", return_value=self.report), \
                patch.object(Path, "lstat", self._fake_lstat_with_root_shared()):
            rc = main(["cleanup", "--dry-run", "--no-color", "--quarantine-dir", str(self.qroot)])
        self.assertEqual(rc, 0)
        self.assertIn("DRY RUN", out.getvalue())
        self.assertFalse(self.qroot.exists())
