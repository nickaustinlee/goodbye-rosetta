"""Crash and recovery cases using only files in a temporary home."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mac_migration_buddy import quarantine as q
from mac_migration_buddy.cli import main


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        stack.enter_context(patch.object(Path, "home", return_value=self.home))
        stack.enter_context(patch("subprocess.run", side_effect=AssertionError("unexpected command")))
        self.root = self.home / "quarantine"
        self.session = q.QuarantineSession(self.root)
        self.session.initialize()

    def load(self):
        return json.loads(self.session.manifest_path.read_text())

    def test_recovery_after_each_interruption(self):
        actual = q._move
        for stop in range(4):
            with self.subTest(stop=stop):
                prefix = self.home / f"prefix{stop}"
                cellar, repo, bin_dir = [prefix / name for name in ("Cellar", "Homebrew", "bin")]
                for directory in (cellar, repo, bin_dir):
                    directory.mkdir(parents=True)
                (cellar / "tool").write_bytes(b"data")
                link = bin_dir / "tool"
                link.symlink_to("../Cellar/tool")
                unrelated = bin_dir / "other"
                unrelated.symlink_to("../../other/Cellar/tool")
                session = q.QuarantineSession(self.root)
                session.initialize()
                count = 0

                def interrupt(*args):
                    nonlocal count
                    if count == stop == 0:
                        raise KeyboardInterrupt
                    actual(*args)
                    count += 1
                    if count == stop:
                        raise KeyboardInterrupt

                with patch.object(q, "_move", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
                    session.quarantine_intel_homebrew((str(repo), str(cellar)), (str(bin_dir),))
                self.assertTrue(unrelated.is_symlink())
                journal = json.loads(session.manifest_path.read_text())
                self.assertTrue(journal["actions"][0]["pending"])
                self.assertFalse(q.purge_quarantine_session(session.session_dir)[0])
                rc, logs = q.restore_quarantine_session(journal)
                self.assertEqual(rc, 0, logs)
                self.assertTrue(repo.is_dir())
                self.assertEqual(link.read_bytes(), b"data")
                self.assertEqual(q.restore_quarantine_session(journal)[0], 0)

    def test_corrupt_tree_is_detected_before_restore(self):
        item = self.home / "folder"
        item.mkdir()
        (item / "file").write_bytes(b"good")
        self.session.quarantine_path(item)
        saved = Path(self.load()["actions"][0]["moves"][0]["quarantine_path"])
        (saved / "file").write_bytes(b"bad!")
        rc, logs = q.restore_quarantine_session(self.load())
        self.assertEqual(rc, 1, logs)
        self.assertTrue(saved.is_dir())
        self.assertFalse(item.exists())
        self.assertEqual(self.load()["state"], "conflict")
        self.assertFalse(q.purge_quarantine_session(self.session.session_dir)[0])

    def test_detect_post_move_change(self):
        item = self.home / "original"
        item.write_bytes(b"good")
        actual = q._move

        def changed(src, dest, sudo):
            actual(src, dest, sudo)
            dest.write_bytes(b"bad!")

        with patch.object(q, "_move", side_effect=changed), self.assertRaises(ValueError):
            self.session.quarantine_path(item)
        self.assertTrue(self.load()["actions"][0]["pending"])

    def test_rollback_detects_bad_postcondition_and_never_reports_success(self):
        item = self.home / "original"
        item.write_bytes(b"good")
        self.session.quarantine_path(item)
        with patch.object(q, "_move", return_value=None):
            self.assertEqual(q.restore_quarantine_session(self.load())[0], 1)
        self.assertFalse(item.exists())
        self.assertEqual(q.restore_quarantine_session(self.load())[0], 0)
        self.assertEqual(item.read_bytes(), b"good")

    def test_cli_conflict_keeps_both_versions_then_retry_recovers(self):
        item = self.home / "tool"
        item.write_bytes(b"original")
        self.session.quarantine_path(item)
        item.write_bytes(b"replacement")
        output = io.StringIO()
        with patch("builtins.input", return_value="yes"), contextlib.redirect_stdout(output):
            rc = main(["rollback", "--quarantine-dir", str(self.root)])
        self.assertEqual(rc, 1)
        self.assertIn("UNRESOLVED", output.getvalue())
        self.assertNotIn("recovery complete", output.getvalue())
        self.assertNotIn("rollback delete", output.getvalue())
        self.assertEqual(item.read_bytes(), b"replacement")
        item.rename(self.home / "replacement")
        self.assertEqual(q.restore_quarantine_session(self.load())[0], 0)
        self.assertEqual(item.read_bytes(), b"original")

    def test_shell_conflicts_and_missing_backups(self):
        new = self.home / ".zprofile"
        old = self.home / ".zshrc"
        old.write_bytes(b"before")
        for target in (old, new):
            self.session.record_shell_change(target, b"after")
            q.atomic_write(target, b"my changes", target if target.exists() else None)
        self.assertEqual(q.restore_quarantine_session(self.load())[0], 1)
        for target in (old, new):
            self.assertEqual(target.read_bytes(), b"my changes")
            target.write_bytes(b"after")
        backup = Path(self.load()["actions"][0]["backup_path"])
        backup.write_bytes(b"wrong")
        self.assertEqual(q.restore_quarantine_session(self.load())[0], 1)
        self.assertEqual(old.read_bytes(), b"after")
        # A known conflict prevents even unrelated changes during this rollback.
        self.assertEqual(new.read_bytes(), b"after")
        backup.unlink()
        self.assertEqual(q.restore_quarantine_session(self.load())[0], 1)

    def test_dry_restore_and_repeated_restore_leave_edits_alone(self):
        new = self.home / ".zprofile"
        self.session.record_shell_change(new, b"after")
        q.atomic_write(new, b"after")
        old = self.load()
        self.assertEqual(q.restore_quarantine_session(self.load(), dry_run=True)[0], 0)
        self.assertEqual(old, self.load())
        self.assertTrue(new.exists())
        self.assertEqual(q.restore_quarantine_session(old)[0], 0)
        new.write_bytes(b"later")
        self.assertEqual(q.restore_quarantine_session(self.load())[0], 1)
        self.assertEqual(new.read_bytes(), b"later")

    def test_verify_cli_checks_active_and_restored_without_writing(self):
        item = self.home / "tool"
        item.write_bytes(b"original")
        self.session.quarantine_path(item)
        args = ["rollback", "verify", "--quarantine-dir", str(self.root)]
        with contextlib.redirect_stdout(io.StringIO()), patch("builtins.input", side_effect=AssertionError):
            before = self.load()
            self.assertEqual(main(args), 0)
            self.assertEqual(self.load(), before)
            self.assertEqual(q.restore_quarantine_session(self.load())[0], 0)
            self.assertEqual(main(args), 0)
            item.write_bytes(b"modified")
            self.assertEqual(main(args), 1)
            self.assertEqual(item.read_bytes(), b"modified")

    def test_checksummed_manifest_detects_removed_action(self):
        item = self.home / "tool"
        item.touch()
        self.session.quarantine_path(item)
        data = self.load()
        data["actions"].clear()
        self.session.manifest_path.write_text(json.dumps(data))
        self.assertEqual(q.verify_quarantine_session(data, self.root)[0], 1)
        self.assertFalse(q.purge_quarantine_session(self.session.session_dir)[0])

    def test_purge_rejects_additional_contents(self):
        path = self.session.session_dir / "shell/unrelated"
        path.write_bytes(b"keep")
        self.assertFalse(q.purge_quarantine_session(self.session.session_dir)[0])
        self.assertEqual(path.read_bytes(), b"keep")

    def test_incomplete_apply_does_not_claim_success(self):
        session = q.QuarantineSession(self.root)
        with self.assertRaises(KeyboardInterrupt), session.applying():
            session.record_step("backup", "running")
            raise KeyboardInterrupt
        manifest = json.loads(session.manifest_path.read_text())
        self.assertEqual(manifest["state"], "applying")
        self.assertEqual(q.verify_quarantine_session(manifest, self.root)[0], 1)
        self.assertFalse(q.purge_quarantine_session(session.session_dir)[0])

    def test_manifest_write_failure_does_not_lose_source(self):
        item = self.home / "original"
        item.touch()
        original = self.load()
        with patch.object(q.os, "replace", side_effect=OSError("interrupted")), self.assertRaises(OSError):
            self.session.quarantine_path(item)
        self.assertEqual(self.load(), original)
        self.assertTrue(item.exists())

    def test_sessions_private_exclusive_and_scoped(self):
        session = self.session
        self.assertEqual(session.session_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual(session.manifest_path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            q.QuarantineSession(self.root, session.session_id).initialize()
        with self.assertRaises(ValueError):
            q.QuarantineSession(self.root, "../escape")
        fake = self.root / "project"
        fake.mkdir(mode=0o700)
        (fake / "manifest.json").write_text('{"name":"project"}')
        alias = self.root / "alias"
        alias.symlink_to(session.session_dir)
        self.assertEqual(len(q.list_quarantine_sessions(self.root)), 1)
        for folder in (fake, alias):
            self.assertFalse(q.purge_quarantine_session(folder, root=self.root)[0])
        self.assertFalse(q.purge_quarantine_session(session.session_dir, root=self.home)[0])
        self.assertTrue(session.manifest_path.exists())

    def test_changed_or_malformed_manifest_refused(self):
        item = self.home / "original"
        item.touch()
        self.session.quarantine_path(item)
        original = self.load()
        data = self.load()
        data["actions"][0]["moves"][0]["quarantine_path"] = str(self.home / "outside")
        self.session.manifest_path.write_text(json.dumps(data))
        self.assertEqual(q.list_quarantine_sessions(self.root), [])
        self.assertFalse(q.purge_quarantine_session(self.session.session_dir)[0])
        self.assertEqual(q.restore_quarantine_session(original)[0], 1)
        self.assertEqual(q.restore_quarantine_session(data)[0], 1)

    def test_locked_session_cannot_be_purged_or_restored(self):
        with q._locked(self.session.session_dir):
            self.assertFalse(q.purge_quarantine_session(self.session.session_dir)[0])
            self.assertEqual(q.restore_quarantine_session(self.load())[0], 1)

    def test_nested_links_special_files_and_two_hash_passes(self):
        cellar = self.home / "Cellar"
        cellar.mkdir()
        os.mkfifo(cellar / "fifo")
        (cellar / "binary").write_bytes(b"123")
        lib = self.home / "lib"
        nested = lib / "pkgconfig"
        nested.mkdir(parents=True)
        link = nested / "brew.pc"
        link.symlink_to("../../Cellar/binary")
        outside = self.home / "outside"
        outside.mkdir()
        (outside / "also").symlink_to("../Cellar/binary")
        (lib / "unrelated").symlink_to("../outside")
        session = q.QuarantineSession(self.root)
        with patch.object(q, "fingerprint", wraps=q.fingerprint) as hashed, session.applying():
            ok, result = session.quarantine_intel_homebrew((str(cellar),), (str(lib),))
            self.assertTrue(ok)
            self.assertEqual(result["symlink_count"], 1)
        self.assertEqual(hashed.call_count, 4)
        self.assertFalse(link.is_symlink())
        self.assertTrue((outside / "also").is_symlink())
        self.assertTrue((lib / "unrelated").is_symlink())
        self.assertEqual(q.restore_quarantine_session(session.manifest)[0], 0)
        self.assertEqual(link.read_bytes(), b"123")
        self.assertTrue((cellar / "fifo").is_fifo())

    def test_unreadable_payload_blocks_batch_before_first_move(self):
        cellar = self.home / "Cellar"
        cellar.mkdir()
        (cellar / "blocked").write_bytes(b"x")
        lib = self.home / "lib"
        lib.mkdir()
        link = lib / "first"
        link.symlink_to("../Cellar/blocked")
        with patch.object(Path, "open", side_effect=PermissionError("unreadable")), \
                self.assertRaises((PermissionError, ValueError)):
            self.session.quarantine_intel_homebrew((str(cellar),), (str(lib),))
        self.assertTrue(link.is_symlink())
        self.assertTrue(cellar.is_dir())
        self.assertFalse(self.load()["actions"])

    def test_unwritable_child_prevents_any_purge(self):
        first = self.home / "first"
        first.symlink_to("missing")
        self.session.quarantine_path(first)
        parent = self.home / "tree"
        parent.mkdir()
        protected = parent / "protected"
        protected.mkdir()
        (protected / "leaf").write_bytes(b"x")
        self.session.quarantine_path(parent)
        folder = self.session.session_dir
        saved = Path(self.load()["actions"][1]["moves"][0]["quarantine_path"])
        protected = saved / "protected"
        protected.chmod(0o555)
        try:
            access = os.access
            with patch.object(q.os, "access", side_effect=lambda p, m: p != protected and access(p, m)):
                for dry in (True, False):
                    self.assertFalse(q.purge_quarantine_session(folder, dry_run=dry)[0])
            self.assertEqual(self.load()["state"], "active")
            self.assertTrue(Path(self.load()["actions"][0]["moves"][0]["quarantine_path"]).is_symlink())
        finally:
            protected.chmod(0o755)
        self.assertEqual(q.restore_quarantine_session(self.load(), dry_run=True)[0], 0)

    def test_interrupted_deletion_cannot_restore_and_can_resume(self):
        parent = self.home / "tree"
        parent.mkdir()
        (parent / "a").write_bytes(b"first")
        (parent / "b").write_bytes(b"second")
        self.session.quarantine_path(parent)
        folder = self.session.session_dir
        delete = q._delete_node
        def interrupt(*args):
            delete(*args)
            raise KeyboardInterrupt
        with patch.object(q, "_delete_node", side_effect=interrupt):
            self.assertFalse(q.purge_quarantine_session(folder)[0])
        data = self.load()
        self.assertEqual(data["state"], "purging")
        self.assertEqual(q.restore_quarantine_session(data)[0], 1)
        self.assertEqual(q.verify_quarantine_session(data, self.root)[0], 1)
        saved = Path(data["actions"][0]["moves"][0]["quarantine_path"])
        self.assertFalse((saved / "a").exists())
        new = saved / "new"
        new.write_text("unexpected")
        self.assertFalse(q.purge_quarantine_session(folder)[0])
        self.assertTrue(new.exists())
        new.unlink()
        self.assertTrue(q.purge_quarantine_session(folder, dry_run=True)[0])
        self.assertTrue(q.purge_quarantine_session(folder)[0])
        self.assertFalse(folder.exists())

    def test_vagrant_only_sudo_scoped_to_root_owned_parent_and_preview(self):
        root = self.home / "vagrant"
        link = self.home / "link"
        root.mkdir()
        (root / "file").write_bytes(b"data")
        link.symlink_to(root / "file")
        with patch.object(q, "VAGRANT_PATHS", (str(root), str(link))):
            self.session.quarantine_vagrant()
            folder = self.session.session_dir
            saved = Path(self.load()["actions"][0]["moves"][1]["quarantine_path"])
            stat = Path.stat
            def fake_owner(path, *args, **kwargs):
                actual = stat(path, *args, **kwargs)
                if path == saved and not kwargs.get("follow_symlinks") is False:
                    return unittest.mock.Mock(st_uid=0, st_mode=actual.st_mode)
                return actual
            with patch.object(q.os, "access", side_effect=lambda path, mode: path != saved), \
                    patch.object(Path, "stat", fake_owner), patch.object(q.subprocess, "run") as sudo:
                self.assertFalse(q.purge_quarantine_session(folder)[0])
                ok, msg = q.purge_quarantine_session(folder, dry_run=True, allow_sudo_vagrant=True)
                self.assertTrue(ok, msg)
                self.assertIn("1 privileged", msg)
                sudo.assert_not_called()
            self.assertEqual(q.restore_quarantine_session(self.load())[0], 0)
            self.assertEqual(link.read_bytes(), b"data")

    def test_vagrant_replacement_protected_during_rollback(self):
        root, link = self.home / "vagrant", self.home / "link"
        root.mkdir()
        link.symlink_to(root)
        with patch.object(q, "VAGRANT_PATHS", (str(root), str(link))):
            self.session.quarantine_vagrant()
            root.mkdir()
            link.symlink_to(root)
            self.session.record_vagrant_replacement()
            self.assertEqual(q.verify_quarantine_session(self.load(), self.root)[0], 0)
            self.assertEqual(q.restore_quarantine_session(self.load())[0], 1)
            self.assertTrue(link.is_symlink())
            link.unlink()
            root.rmdir()
            self.assertEqual(q.restore_quarantine_session(self.load())[0], 0)

    def test_already_in_place_shell_with_corrupt_snapshot_blocks_all_recovery(self):
        rc = self.home / ".zshrc"
        rc.write_bytes(b"original")
        self.session.record_shell_change(rc, b"after")
        saved = Path(self.load()["actions"][0]["backup_path"])
        item = self.home / "tool"
        item.write_bytes(b"data")
        self.session.quarantine_path(item)
        saved.write_bytes(b"wrong")
        for dry in (True, False):
            self.assertEqual(q.restore_quarantine_session(self.load(), dry_run=dry)[0], 1)
            self.assertFalse(item.exists())

    def test_failed_unrelated_step_does_not_skip_payload_verification(self):
        item = self.home / "tool"
        item.write_bytes(b"data")
        session = q.QuarantineSession(self.root)
        with self.assertRaisesRegex(ValueError, "Could not verify move"), session.applying():
            session.record_step("another", "failed")
            session.quarantine_path(item)
            saved = Path(session.manifest["actions"][0]["moves"][0]["quarantine_path"])
            saved.write_bytes(b"changed")
        journal = json.loads(session.manifest_path.read_text())
        self.assertNotEqual(journal["state"], "active")
        self.assertEqual(q.verify_quarantine_session(journal, self.root)[0], 1)

    def test_root_lock_contention_leaves_no_phantom_success(self):
        other = q.QuarantineSession(self.root)
        with q._locked(self.root, private=False), self.assertRaises(OSError), other.applying():
            self.fail("entered locked session")
        self.assertFalse(other.session_dir.exists())

    def test_explicit_vagrant_delete_only_targets_reviewed_child(self):
        root, link = self.home / "vagrant", self.home / "link"
        root.mkdir()
        (root / "-file").write_bytes(b"binary")
        link.symlink_to(root / "-file")
        with patch.object(q, "VAGRANT_PATHS", (str(root), str(link))):
            self.session.quarantine_vagrant()
            saved = Path(self.load()["actions"][0]["moves"][1]["quarantine_path"])
            real_stat = Path.stat
            def stat_owner(path, *args, **kw):
                actual = real_stat(path, *args, **kw)
                if path == saved and kw.get("follow_symlinks", True):
                    return unittest.mock.Mock(st_uid=0, st_mode=actual.st_mode)
                return actual
            def fake_sudo(cmd, check=False, cwd=None, **kw):
                if cmd == ["/usr/bin/sudo", "-n", "/usr/bin/true"]:
                    return unittest.mock.Mock(returncode=1)
                if cmd == ["/usr/bin/sudo", "-v"]:
                    return unittest.mock.Mock(returncode=0)
                self.assertTrue(check)
                self.assertEqual(cmd, ["/usr/bin/sudo", "-n", "/bin/rm", "./-file"])
                self.assertEqual(cwd, saved)
                (saved / "-file").unlink()
                return unittest.mock.Mock(returncode=0)
            args = ["rollback", "delete", "--quarantine-dir", str(self.root), "--sudo-vagrant"]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                    patch.object(q.os, "access", side_effect=lambda p, mode: p != saved), \
                    patch.object(Path, "stat", stat_owner), \
                    patch.object(q.subprocess, "run", side_effect=fake_sudo) as sudo:
                self.assertEqual(main(args), 2)
                self.assertEqual(main(args + ["--all"]), 2)
                args.extend(["--session", self.session.session_id])
                with patch("builtins.input", side_effect=["yes", "no"]):
                    self.assertEqual(main(args), 0)
                sudo.assert_not_called()
                self.assertTrue((saved / "-file").exists())
                with patch("builtins.input", side_effect=["yes", "yes"]):
                    self.assertEqual(main(args), 0)
                self.assertEqual(sudo.call_count, 3)
                self.assertFalse(self.session.session_dir.exists())

    def test_intel_homebrew_root_owned_parent_uses_scoped_sudo_for_dirs_only(self):
        usr_local = self.home / "usr_local"
        brew_dir = usr_local / "Homebrew"
        var_brew = usr_local / "var/homebrew"
        bin_dir = usr_local / "bin"
        (brew_dir / "bin").mkdir(parents=True)
        (brew_dir / "bin/brew").write_bytes(b"brew")
        var_brew.mkdir(parents=True)
        (var_brew / "lock").write_bytes(b"")
        bin_dir.mkdir(parents=True)
        brew_link = bin_dir / "brew"
        brew_link.symlink_to("../Homebrew/bin/brew")
        real_access = q.os.access
        real_lstat = Path.lstat
        real_move = q._move

        def fake_access(path, mode):
            if Path(path) == usr_local and (mode & q.os.W_OK):
                return False
            return real_access(path, mode)

        def fake_lstat(path):
            st = real_lstat(path)
            if path == usr_local:
                return unittest.mock.Mock(
                    st_mode=st.st_mode, st_ino=st.st_ino, st_dev=st.st_dev,
                    st_nlink=st.st_nlink, st_uid=0, st_gid=st.st_gid,
                    st_size=st.st_size, st_mtime_ns=st.st_mtime_ns, st_ctime_ns=st.st_ctime_ns,
                )
            return st

        sudo_calls = []

        def fake_sudo(cmd, check=False, **kw):
            sudo_calls.append(cmd)
            if cmd == ["/usr/bin/sudo", "-n", "/usr/bin/true"]:
                return unittest.mock.Mock(returncode=1)
            if cmd == ["/usr/bin/sudo", "-v"]:
                return unittest.mock.Mock(returncode=0)
            self.assertTrue(check)
            self.assertEqual(cmd[:3], ["/usr/bin/sudo", "/bin/mv", "-n"])
            q.os.rename(cmd[3], cmd[4])
            return unittest.mock.Mock(returncode=0)

        def fake_move(src, dest, sudo):
            if Path(src).parent == usr_local or Path(dest).parent == usr_local:
                if not sudo:
                    raise PermissionError("root-owned /usr/local")
                fake_sudo(["/usr/bin/sudo", "/bin/mv", "-n", str(src), str(dest)], check=True)
                return
            real_move(src, dest, sudo)

        brew_dirs = (str(brew_dir), str(var_brew))
        symlink_parents = (str(bin_dir),)
        with patch.object(q, "INTEL_BREW_DIRS", brew_dirs), \
                patch.object(q, "INTEL_BREW_SYMLINK_PARENTS", symlink_parents), \
                patch.object(q.os, "access", side_effect=fake_access), \
                patch.object(Path, "lstat", fake_lstat), \
                patch.object(q, "_move", side_effect=fake_move), \
                patch.object(q.subprocess, "run", side_effect=fake_sudo):
            self.assertTrue(self.session.preflight_intel_homebrew(usr_local))
            ok, summary = self.session.quarantine_intel_homebrew(brew_dirs, symlink_parents)
            self.assertTrue(ok)
            self.assertEqual(summary["symlink_count"], 1)
            actions = self.load()["actions"]
            self.assertEqual(len(actions), 2)
            # Symlinks and user-writable /usr/local/var/homebrew stay unprivileged
            self.assertFalse(actions[0]["requires_sudo"])
            self.assertEqual({m["original_path"] for m in actions[0]["moves"]}, {str(brew_link), str(var_brew)})
            # Only the root-parent Homebrew directory uses requires_sudo
            self.assertTrue(actions[1]["requires_sudo"])
            self.assertEqual([m["original_path"] for m in actions[1]["moves"]], [str(brew_dir)])
            # Manifest verifies cleanly and rejects sudo for arbitrary paths
            self.assertEqual(q.verify_quarantine_session(self.load(), self.root)[0], 0)
            # Rollback restores dirs via scoped sudo and links unprivileged
            rc, logs = q.restore_quarantine_session(self.load(), root=self.root)
            self.assertEqual(rc, 0, logs)
            self.assertTrue(brew_dir.is_dir() and brew_link.is_symlink() and var_brew.is_dir())
            self.assertIn(["/usr/bin/sudo", "-v"], sudo_calls)
            # Purge after restore needs zero sudo
            sudo_calls.clear()
            purged, msg = q.purge_quarantine_session(self.session.session_dir, root=self.root)
            self.assertTrue(purged, msg)
            self.assertEqual(sudo_calls, [])

        # Non-root unwritable parent still fails preflight
        other = q.QuarantineSession(self.root)
        other.initialize()
        with patch.object(q, "INTEL_BREW_DIRS", brew_dirs), \
                patch.object(q, "INTEL_BREW_SYMLINK_PARENTS", symlink_parents), \
                patch.object(q.os, "access", side_effect=fake_access):
            with self.assertRaisesRegex(ValueError, "Cannot move"):
                other.preflight_intel_homebrew(usr_local)
