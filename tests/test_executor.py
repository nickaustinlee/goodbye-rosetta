"""Exercise the executor under an isolated home with fake package trees and commands."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mac_migration_buddy import executor as ex
from mac_migration_buddy.planner import build_migration_plan
from mac_migration_buddy.quarantine import restore_quarantine_session


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(self.output))
        self.intel = self.home / "local/bin/brew"
        self.arm = self.home / "native/bin/brew"
        self.intel.parent.mkdir(parents=True)
        self.arm.parent.mkdir(parents=True)
        self.repo = self.home / "local/Homebrew"
        self.repo.mkdir()
        (self.repo / "brew").write_bytes(b"Intel")
        self.intel.symlink_to("../Homebrew/brew")
        stack.enter_context(patch.object(Path, "home", return_value=self.home))
        stack.enter_context(patch.object(ex, "INTEL_BREW", self.intel))
        stack.enter_context(patch.object(ex, "ARM_BREW", self.arm))
        stack.enter_context(patch("subprocess.run", side_effect=AssertionError("unexpected subprocess")))
        stack.enter_context(patch("shutil.which", return_value=None))
        self.run = stack.enter_context(patch.object(ex, "run_cmd", side_effect=self.fake_cmd))
        self.app = ex.ApplyExecutor(quarantine_root=self.home / "quarantine", use_color=False)
        self.app.preflight_arm64 = lambda: True
        self.app._confirm = lambda prompt: True
        self.install = stack.enter_context(patch.object(self.app, "_download_and_run_script",
                                                       side_effect=AssertionError("unexpected installer")))
        self.interact = stack.enter_context(patch.object(self.app, "_run_interactive", return_value=0))
        # Even if the executor regresses, no test can use the real Homebrew directories.
        real_method = self.app.quarantine.quarantine_intel_homebrew
        self.move = stack.enter_context(patch.object(
            ex.QuarantineSession, "quarantine_intel_homebrew",
            side_effect=lambda: real_method((str(self.repo),), (str(self.intel.parent),))))
        self.report = {"homebrew": {"intel_brew_present": True, "intel_leaves": ["test-tool"],
                                    "arm_brew_present": True}}
        self.arm.write_bytes(b"native")
        self.zprofile = self.home / ".zprofile"
        self.dump = True
        self.installed = "test-tool"
        self.taps = []
        self.native_taps = []
        self.casks = []
        self.native_casks = []

    def fake_cmd(self, cmd, **kwargs):
        self.assertIn(cmd[0], (str(self.arm), str(self.intel)))
        if cmd[1] == "--prefix":
            return 0, str(Path(cmd[0]).parent.parent), ""
        if cmd[1] == "bundle":
            self.assertNotIn("--describe", cmd)
            dest = Path(cmd[-1].split("=", 1)[1])
            self.assertEqual(dest.parent, self.app.backup_dir)
            if self.dump:
                dest.write_text('brew "test-tool"')
            return 0, "", ""
        native = cmd[0] == str(self.arm)
        if cmd[1] == "leaves":
            return 0, "\n".join(self.report["homebrew"]["intel_leaves"]), ""
        if cmd[1] == "tap":
            return 0, "\n".join(self.native_taps if native else self.taps), ""
        if cmd[1:] == ["info", "--json=v2", "--installed"]:
            names = self.installed.splitlines() if native else self.report["homebrew"]["intel_leaves"]
            casks = self.native_casks if native else self.casks
            return 0, json.dumps({
                "formulae": [{"name": n.split("/")[-1], "full_name": n} for n in names],
                "casks": [{"token": n.split("/")[-1], "full_token": n} for n in casks],
            }), ""
        if cmd[1:] == ["services", "list", "--json"]:
            return 0, "[]", ""
        self.fail(f"Unexpected command {cmd}")

    def apply(self):
        return self.app.execute(build_migration_plan(self.report))

    def assert_protected(self):
        self.assertEqual(self.intel.read_bytes(), b"Intel")
        self.assertFalse(self.zprofile.exists())
        self.assertEqual(self.app.results["uninstall_intel_homebrew"], ex.Result.BLOCKED)
        self.move.assert_not_called()

    def test_backup_error(self):
        self.run.side_effect = lambda *a, **kw: (1, "", "failed")
        self.assertEqual(self.apply(), 1)
        self.assert_protected()
        self.interact.assert_not_called()

    def test_successful_command_but_missing_brewfile(self):
        self.dump = False
        self.assertEqual(self.apply(), 1)
        self.assert_protected()

    def test_failed_native_installer(self):
        self.arm.unlink()
        self.report["homebrew"]["arm_brew_present"] = False
        self.install.side_effect = None
        self.install.return_value = 1
        self.assertEqual(self.apply(), 1)
        self.install.assert_called_once()
        self.assert_protected()

    def test_declined_native_installer(self):
        self.arm.unlink()
        self.report["homebrew"]["arm_brew_present"] = False
        self.app._confirm = lambda _: False
        self.assertEqual(self.apply(), 1)
        self.install.assert_not_called()
        self.assert_protected()

    def test_permanent_mode_also_blocks_uninstaller_after_failed_backup(self):
        self.app = ex.ApplyExecutor(preserve_rollback=False)
        self.app.preflight_arm64 = lambda: True
        self.dump = False
        with patch.object(self.app, "_download_and_run_script") as installer:
            self.assertEqual(self.apply(), 1)
            self.assert_protected()
            installer.assert_not_called()

    def test_declined_removal_keeps_services_and_does_not_duplicate_shellenv(self):
        self.app._confirm = lambda prompt: "Stop Intel" not in prompt
        self.assertEqual(self.apply(), 0)
        self.assertEqual(self.app.results["uninstall_intel_homebrew"], ex.Result.SKIPPED)
        self.assertTrue(self.intel.exists())
        self.assertFalse(any("stop" in call.args[0] for call in self.interact.call_args_list))
        original = self.zprofile.read_bytes()
        with patch.object(self.app, "_confirm", side_effect=AssertionError("duplicate edit")):
            self.assertEqual(self.app._step_update_shell_configs({}), ex.Result.SUCCESS)
        self.assertEqual(self.zprofile.read_bytes(), original)

    def test_changed_link_target_blocks_restore(self):
        first, second = self.home / "one", self.home / "two"
        first.write_bytes(b"before")
        second.write_bytes(b"keep")
        self.zprofile.symlink_to(first)
        self.app._confirm = lambda prompt: "Stop Intel" not in prompt
        self.assertEqual(self.apply(), 0)
        self.zprofile.unlink()
        self.zprofile.symlink_to(second)
        self.assertEqual(restore_quarantine_session(self.app.quarantine.manifest)[0], 1)
        self.assertEqual(second.read_bytes(), b"keep")

    def test_failed_package_install(self):
        self.installed = ""
        self.interact.return_value = 1
        self.assertEqual(self.apply(), 1)
        self.assert_protected()

    def test_missing_package_despite_zero_exit(self):
        self.installed = ""
        self.assertEqual(self.apply(), 1)
        self.assert_protected()

    def test_altered_backup_blocks_removal(self):
        def confirm(prompt):
            if "Stop Intel" in prompt:
                (self.app.backup_dir / "Brewfile.intel").write_text("changed")
            return True

        self.app._confirm = confirm
        self.assertEqual(self.apply(), 1)
        self.move.assert_not_called()
        self.assertTrue(self.intel.exists())

    def test_failed_service_stop_keeps_intel(self):
        self.interact.side_effect = lambda args, **kw: int("stop" in args)
        self.assertEqual(self.apply(), 1)
        self.move.assert_not_called()
        self.assertTrue(self.intel.exists())

    def test_dry_run_no_files_or_external_commands(self):
        self.app = ex.ApplyExecutor(dry_run=True, quarantine_root=self.home / "q")
        before = sorted(self.home.rglob("*"))
        self.assertEqual(self.apply(), 0)
        self.assertEqual(before, sorted(self.home.rglob("*")))
        self.run.assert_not_called()
        self.move.assert_not_called()

    def test_simulated_full_round_trip_preserves_links_permissions_and_paths(self):
        real = self.home / "dotfiles"
        original = (b'export PATH="/usr/local/bin:$PATH"\n'
                    b'alias mine=/usr/local/bin/my-tool\n'
                    b'eval "$(/usr/local/bin/brew shellenv)"\n')
        real.write_bytes(original)
        real.chmod(0o640)
        self.zprofile.symlink_to(real)
        self.assertEqual(self.apply(), 0, self.output.getvalue())
        self.assertTrue(self.zprofile.is_symlink())
        self.assertEqual(real.stat().st_mode & 0o777, 0o640)
        self.assertEqual(real.read_bytes(), original.replace(b"/usr/local/bin/brew", b"/opt/homebrew/bin/brew"))
        self.assertFalse(self.intel.is_symlink())
        self.assertTrue((self.app.backup_dir / "SHA256SUMS").exists())
        rc, logs = restore_quarantine_session(self.app.quarantine.manifest)
        self.assertEqual(rc, 0, logs)
        self.assertEqual(self.intel.read_bytes(), b"Intel")
        self.assertTrue(self.zprofile.is_symlink())
        self.assertEqual(real.read_bytes(), original)
        self.assertEqual(real.stat().st_mode & 0o777, 0o640)

    def test_optional_npm_failure_keeps_output_and_backup_success(self):
        with patch("shutil.which", return_value="npm"):
            self.run.side_effect = lambda cmd, **kw: (
                (1, "useful package list", "ELSPROBLEMS") if cmd[0] == "npm" else self.fake_cmd(cmd))
            self.assertEqual(self.apply(), 0, self.output.getvalue())
        self.assertIn("Optional npm inventory incomplete", self.output.getvalue())
        self.assertIn("useful package list", (self.app.backup_dir / "npm_globals.txt").read_text())
        self.assertIn("ELSPROBLEMS", (self.app.backup_dir / "npm_globals.status.txt").read_text())
        self.assertIn("npm_globals.txt", (self.app.backup_dir / "SHA256SUMS").read_text())

    def test_staged_run_avoids_package_prompts_and_rechecks_native(self):
        self.app._confirm = lambda prompt: "Install" not in prompt
        self.assertEqual(self.apply(), 0, self.output.getvalue())
        self.assertEqual(self.app.results["reinstall_homebrew_packages"], ex.Result.SATISFIED)
        self.assertEqual(self.interact.call_count, 1)
        self.assertIn("stop", self.interact.call_args.args[0])
        self.move.assert_called_once()

    def test_package_disappears_after_verified_install(self):
        def confirm(prompt):
            if "Stop Intel" in prompt:
                self.installed = ""
            return True
        self.app._confirm = confirm
        self.assertEqual(self.apply(), 1)
        self.move.assert_not_called()
        self.interact.assert_not_called()

    def test_retry_only_missing_qualified_formula_and_cask(self):
        self.taps = ["custom/repo"]
        self.casks = ["custom/repo/app"]
        self.report["homebrew"].update(intel_leaves=["custom/repo/tool", "test-tool"],
                                       intel_taps=self.taps, intel_casks=self.casks)
        self.installed += "\nwrong/repo/tool"
        def install(args, **kw):
            if args[1] == "tap":
                self.native_taps.append(args[-1])
            elif args[1:3] == ["install", "--formula"]:
                self.assertEqual(kw["env"].get("HOMEBREW_NO_ASK"), "1")
                self.installed += "\n" + args[-1]
            elif args[1:3] == ["install", "--cask"]:
                self.assertEqual(kw["env"].get("HOMEBREW_NO_ASK"), "1")
                self.native_casks.append(args[-1])
            return 0
        self.interact.side_effect = install
        self.assertEqual(self.apply(), 0, self.output.getvalue())
        self.assertEqual([c.args[0][1:] for c in self.interact.call_args_list], [
            ["tap", "custom/repo"], ["install", "--formula", "custom/repo/tool"],
            ["install", "--cask", "custom/repo/app"], ["services", "stop", "--all"]])
        self.assertEqual((self.app.backup_dir / "intel_taps.txt").read_text(), "custom/repo\n")

    def test_declined_tap_blocks_dependent_edits(self):
        self.report["homebrew"]["intel_leaves"] = ["custom/repo/tool"]
        self.app._confirm = lambda prompt: "Trust" not in prompt
        self.assertEqual(self.apply(), 1)
        self.interact.assert_not_called()
        self.assert_protected()

    def test_exclusions_are_backed_up_and_require_retirement_consent(self):
        self.casks = ["old-app"]
        self.report["homebrew"]["intel_casks"] = self.casks
        self.installed = ""
        plan = build_migration_plan(self.report, skip_formulae=["test-tool"], skip_casks=["old-app"])
        self.app._confirm = lambda prompt: "without verifying" not in prompt
        self.assertEqual(self.app.execute(plan), 0, self.output.getvalue())
        self.interact.assert_not_called()
        self.assertTrue(self.intel.exists())
        excluded = json.loads((self.app.backup_dir / "exclusions.json").read_text())
        self.assertIn("test-tool", excluded["skip_formulae"])
        self.assertIn("old-app", excluded["skip_casks"])

    def test_failure_is_local_but_unfinished_move_blocks_all(self):
        plan = {"automated_steps": [{"id": name, "title": name} for name in
                                    ("migrate_vagrant", "cleanup_leftovers")]}
        with patch.object(self.app, "_step_migrate_vagrant", return_value=ex.Result.FAILED), \
                patch.object(self.app, "_step_cleanup_leftovers", return_value=ex.Result.SUCCESS) as run:
            self.assertEqual(self.app.execute(plan), 1)
            run.assert_called_once()
        another = ex.ApplyExecutor(quarantine_root=self.home / "another")
        with patch.object(another, "preflight_arm64", return_value=True), \
                patch.object(another, "_step_cleanup_leftovers") as cleanup, \
                patch.object(another, "_step_migrate_vagrant",
                             side_effect=lambda _: another.quarantine.quarantine_path(self.arm)), \
                patch("mac_migration_buddy.quarantine._move", side_effect=OSError("interruption")):
            self.assertEqual(another.execute(plan), 1)
            cleanup.assert_not_called()
            self.assertTrue(self.arm.exists())

    def test_only_simple_verified_opt_paths_rewritten(self):
        self.installed = "node@22\npython@3.14"
        self.report["homebrew"]["intel_leaves"] = self.installed.splitlines()
        prefix = self.arm.parent.parent
        (prefix / "Cellar/node@22/22.1/bin").mkdir(parents=True)
        (prefix / "opt").mkdir()
        (prefix / "opt/node@22").symlink_to("../Cellar/node@22/22.1")
        (prefix / "opt/python@3.14").symlink_to("../Cellar/node@22/22.1")
        rc = self.home / ".zshrc"
        old = ('export PATH="/usr/local/opt/node@22/bin:$PATH"\n'
               'export PATH="/usr/local/opt/python@3.14/bin:$PATH"\n'
               'export PATH="/usr/local/opt/node@22/bin:$PATH" && echo private\n'
               '# export PATH="/usr/local/opt/node@22/bin:$PATH"\n')
        rc.write_text(old)
        self.assertEqual(self.apply(), 0, self.output.getvalue())
        self.assertEqual(rc.read_text(), old.replace("/usr/local/", "/opt/homebrew/", 1))
        self.assertIn(".zshrc:2", self.output.getvalue())
        self.assertNotIn("echo private", self.output.getvalue())
        self.assertEqual(restore_quarantine_session(self.app.quarantine.manifest)[0], 0)
        self.assertEqual(rc.read_text(), old)

    def test_unedited_shell_changed_before_removal(self):
        def confirm(prompt):
            if "Stop Intel" in prompt:
                (self.home / ".zshrc").write_text("new config")
            return True
        self.app._confirm = confirm
        self.assertEqual(self.apply(), 1)
        self.interact.assert_not_called()
        self.move.assert_not_called()

    def test_hardware_specific_preflight(self):
        for arch, translated, hardware, message in [
                ("x86_64", "0", "0", "Intel Mac"), ("x86_64", "1", "1", "translated"),
                ("arm64", "0", "1", "")]:
            self.output.seek(0)
            self.output.truncate()
            self.run.side_effect = [(0, translated, ""), (0, hardware, "")]
            with patch.object(ex.platform, "machine", return_value=arch):
                self.assertEqual(ex.ApplyExecutor.preflight_arm64(self.app), not message)
            self.assertIn(message, self.output.getvalue())

    def test_unreadable_brew_file_blocks_before_service_stop(self):
        import os
        inaccessible = self.repo / "protected"
        inaccessible.write_bytes(b"test")
        access = os.access
        with patch("os.access", side_effect=lambda path, mode: path != inaccessible and access(path, mode)):
            self.assertEqual(self.apply(), 1, self.output.getvalue())
        self.move.assert_not_called()
        self.interact.assert_not_called()
        self.assertIn("unreadable", self.output.getvalue())

    def test_sigint_from_interactive_child_stops_batch_immediately(self):
        with patch("subprocess.run", return_value=type("P", (), {"returncode": 130})()):
            with self.assertRaises(KeyboardInterrupt):
                ex.ApplyExecutor._run_interactive(self.app, ["/opt/homebrew/bin/brew", "install", "--formula", "jq"])

    def test_service_stop_success_with_active_services_is_failure(self):
        self.run.side_effect = lambda cmd, **kw: (
            (0, '[{"name":"db","status":"started","running":true}]', "")
            if cmd[1] == "services" else self.fake_cmd(cmd))
        self.assertEqual(self.apply(), 1)
        self.interact.assert_called_once()
        self.move.assert_not_called()
        self.assertIn("Check stopped services manually", self.output.getvalue())
        self.assertIn("db", self.output.getvalue())

    def test_replaced_plugin_after_review_is_preserved(self):
        target = self.home / "Library/Frameworks/Old.framework"
        target.mkdir(parents=True)
        self.report = {"plugins_and_drivers": {"Frameworks": [{
            "path": str(target), "name": target.name, "likely_obsolete": True,
            "file_version": ex.file_version(target)}]}}
        def confirm(prompt):
            target.rename(target.with_name("old"))
            target.mkdir()
            return True
        self.app._confirm = confirm
        self.assertEqual(self.apply(), 1)
        self.assertTrue(target.is_dir())
        self.assertFalse(self.app.quarantine.manifest["actions"])

    def test_vagrant_stale_audit_cannot_remove_updated_executable(self):
        root, link = self.home / "vagrant", self.home / "link"
        root.mkdir()
        exe = root / "vagrant"
        exe.write_bytes(b"intel")
        link.symlink_to(exe)
        step = {"id": "migrate_vagrant", "title": "Vagrant",
                "details": {"binaries": [{"path": str(link), "resolved": str(exe),
                                           "file_version": ex.file_version(exe)}]}}
        exe.write_bytes(b"replacement")
        with patch.object(ex, "VAGRANT_PATHS", (str(root), str(link))), \
                patch("builtins.input", side_effect=AssertionError("stale plan")):
            self.assertEqual(self.app.execute({"automated_steps": [step]}), 1)
        self.assertEqual(link.read_bytes(), b"replacement")
        self.assertFalse(self.app.quarantine.manifest["actions"])

    def test_sum_file_change_prevents_removal(self):
        def confirm(prompt):
            if "Stop Intel" in prompt:
                (self.app.backup_dir / "SHA256SUMS").write_bytes(b"edited")
            return True
        self.app._confirm = confirm
        self.assertEqual(self.apply(), 1)
        self.move.assert_not_called()
        self.interact.assert_not_called()

    def test_commit_failure_leaves_unverified_status_in_journal(self):
        with patch("mac_migration_buddy.quarantine._verify_files", side_effect=ValueError("changed at commit")):
            self.assertEqual(self.apply(), 1)
        self.assertNotIn("Finished selected steps", self.output.getvalue())
        data = json.loads(self.app.quarantine.manifest_path.read_text())
        self.assertEqual(data["state"], "applying")
        self.assertEqual(data["steps"]["uninstall_intel_homebrew"], "awaiting_verification")
        self.assertEqual(restore_quarantine_session(data)[0], 0)
        self.assertTrue(self.intel.is_file())

    def test_success_is_recorded_after_validation(self):
        self.assertEqual(self.apply(), 0)
        data = json.loads(self.app.quarantine.manifest_path.read_text())
        self.assertEqual(data["state"], "active")
        self.assertEqual(data["steps"]["uninstall_intel_homebrew"], "success")
        self.assertIn("Verified the recorded files", self.output.getvalue())
