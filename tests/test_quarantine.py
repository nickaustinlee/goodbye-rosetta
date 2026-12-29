"""Unit tests for rollback quarantine, restoration, and permanent purge."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mac_migration_buddy.quarantine import (  # noqa: E402
    QuarantineSession,
    atomic_write,
    list_quarantine_sessions,
    purge_quarantine_session,
    restore_quarantine_session,
)


class TestQuarantineAndRollback(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.qroot = self.root / "quarantine"
        self.fake_home = self.root / "home"
        self.fake_home.mkdir()
        home = patch.object(Path, "home", return_value=self.fake_home)
        home.start()
        self.addCleanup(home.stop)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_shell_and_deleted_item_roundtrip_rollback(self) -> None:
        zshrc = self.fake_home / ".zshrc"
        zshrc.write_text('export PATH="/usr/local/bin:$PATH"\n', encoding="utf-8")
        zprofile = self.fake_home / ".zprofile"  # did NOT exist before

        old_conda = self.fake_home / "anaconda2"
        (old_conda / "bin").mkdir(parents=True)
        (old_conda / "bin" / "python").write_text("fake intel python", encoding="utf-8")

        session = QuarantineSession(root=self.qroot, session_id="test-001")
        session.initialize()

        # 1. Record & modify shell files
        session.record_shell_change(zshrc, b'export PATH="/opt/homebrew/bin:$PATH"\n')
        zshrc.write_text('export PATH="/opt/homebrew/bin:$PATH"\n', encoding="utf-8")
        session.record_shell_change(zprofile, b'eval "$(/opt/homebrew/bin/brew shellenv)"\n')
        atomic_write(zprofile, b'eval "$(/opt/homebrew/bin/brew shellenv)"\n')

        # 2. Quarantine deleted folder
        ok = session.quarantine_path(old_conda, requires_sudo=False, reason="old conda")
        self.assertTrue(ok)
        self.assertFalse(old_conda.exists())

        # Verify session listing
        sessions = list_quarantine_sessions(self.qroot)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["session_id"], "test-001")
        self.assertEqual(sessions[0]["action_count"], 3)

        # 3. Execute rollback
        rc, logs = restore_quarantine_session(sessions[0]["manifest"], dry_run=False)
        self.assertEqual(rc, 0, msg=str(logs))

        # Everything should be back to exact pre-migration state!
        self.assertEqual(zshrc.read_text(encoding="utf-8"), 'export PATH="/usr/local/bin:$PATH"\n')
        self.assertFalse(zprofile.exists())
        self.assertTrue((old_conda / "bin" / "python").is_file())
        self.assertEqual((old_conda / "bin" / "python").read_text(encoding="utf-8"), "fake intel python")

    def test_intel_homebrew_quarantine_preserves_non_brew_files_and_restores_symlinks(self) -> None:
        fake_usr_local = self.root / "usr_local"
        brew_dir = fake_usr_local / "Homebrew"
        cellar_bin = fake_usr_local / "Cellar" / "foo" / "1.0" / "bin"
        usr_bin = fake_usr_local / "bin"
        brew_dir.mkdir(parents=True)
        cellar_bin.mkdir(parents=True)
        usr_bin.mkdir(parents=True)

        (brew_dir / "README.md").write_text("brew", encoding="utf-8")
        (cellar_bin / "foo").write_text("x86_64 binary", encoding="utf-8")
        # Homebrew-managed symlink
        os.symlink("../Cellar/foo/1.0/bin/foo", usr_bin / "foo")
        # Non-Homebrew standalone binary (MUST remain untouched!)
        (usr_bin / "custom-tool").write_text("keep me", encoding="utf-8")

        session = QuarantineSession(root=self.qroot, session_id="brew-001")
        session.initialize()
        ok, summary = session.quarantine_intel_homebrew(
            brew_dirs=(str(brew_dir), str(fake_usr_local / "Cellar")),
            symlink_parents=(str(usr_bin),),
        )
        self.assertTrue(ok)
        self.assertEqual(summary["symlink_count"], 1)

        # Intel Homebrew dirs & symlinks are gone; non-Homebrew tool is untouched
        self.assertFalse(brew_dir.exists())
        self.assertFalse((fake_usr_local / "Cellar").exists())
        self.assertFalse((usr_bin / "foo").is_symlink())
        self.assertTrue((usr_bin / "custom-tool").is_file())

        # Rollback restores Intel Homebrew dirs & exact symlink target
        rc, logs = restore_quarantine_session(session.manifest, dry_run=False)
        self.assertEqual(rc, 0, msg=str(logs))
        self.assertTrue((brew_dir / "README.md").is_file())
        self.assertTrue((cellar_bin / "foo").is_file())
        self.assertTrue((usr_bin / "foo").is_symlink())
        self.assertEqual(os.readlink(usr_bin / "foo"), "../Cellar/foo/1.0/bin/foo")

    def test_purge_deletes_quarantine_and_guards_non_quarantine_dirs(self) -> None:
        session = QuarantineSession(root=self.qroot, session_id="purge-001")
        session.initialize()
        self.assertTrue(session.session_dir.is_dir())

        # Dry run keeps directory
        ok, _ = purge_quarantine_session(session.session_dir, dry_run=True)
        self.assertTrue(ok)
        self.assertTrue(session.session_dir.is_dir())

        # Real purge removes directory forever
        ok, _ = purge_quarantine_session(session.session_dir, dry_run=False)
        self.assertTrue(ok)
        self.assertFalse(session.session_dir.exists())

        # Refuses to purge an arbitrary folder without manifest.json
        random_dir = self.root / "not_a_quarantine"
        random_dir.mkdir()
        ok, msg = purge_quarantine_session(random_dir, dry_run=False)
        self.assertFalse(ok)
        self.assertIn("manifest.json", msg)
        self.assertTrue(random_dir.is_dir())

    def test_cli_flags_default_rollback_and_delete(self) -> None:
        from mac_migration_buddy.cli import build_parser, normalize_argv

        parser = build_parser()

        # apply preserves rollback by default
        args_default = parser.parse_args(normalize_argv(["apply"]))
        self.assertFalse(args_default.no_rollback)

        # both --no-rollback and -no-rollback opt out cleanly
        args_optout_1 = parser.parse_args(normalize_argv(["apply", "--no-rollback"]))
        self.assertTrue(args_optout_1.no_rollback)
        args_optout_2 = parser.parse_args(normalize_argv(["apply", "-no-rollback"]))
        self.assertTrue(args_optout_2.no_rollback)

        # rollback defaults to restore; supports `delete` and `list`
        rb_restore = parser.parse_args(normalize_argv(["rollback"]))
        self.assertEqual(rb_restore.action, "restore")
        rb_delete = parser.parse_args(normalize_argv(["rollback", "delete", "--all"]))
        self.assertEqual(rb_delete.action, "delete")
        self.assertTrue(rb_delete.all)
        rb_list = parser.parse_args(normalize_argv(["rollback", "list"]))
        self.assertEqual(rb_list.action, "list")


if __name__ == "__main__":
    unittest.main()
