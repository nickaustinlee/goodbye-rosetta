"""Unit tests for bundle inspection, migration planner, bash export, and diffing."""

from __future__ import annotations

import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mac_migration_buddy.audit import diff_reports, inspect_app_bundle  # noqa: E402
from mac_migration_buddy.macho import FAT_MAGIC, MH_CIGAM_64  # noqa: E402
from mac_migration_buddy.planner import build_migration_plan, generate_bash_script  # noqa: E402
from mac_migration_buddy.utils import redact_home  # noqa: E402


def _thin_bytes(cputype: int) -> bytes:
    return struct.pack(">I", MH_CIGAM_64) + struct.pack("<IIII", cputype, 0, 2, 0) + b"\x00" * 32


def _fat_bytes(cputypes: list[int]) -> bytes:
    nfat = len(cputypes)
    header = struct.pack(">II", FAT_MAGIC, nfat)
    entries = bytearray()
    offset = 8 + nfat * 20
    for ct in cputypes:
        entries += struct.pack(">IIIII", ct, 0, offset, 16, 12)
        offset += 16
    return header + bytes(entries) + b"\x00" * (nfat * 16)


class TestBundleAndPlanner(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _create_app(
        self,
        name: str,
        exe_bytes: bytes,
        extra_plist: dict | None = None,
        login_item_bytes: bytes | None = None,
    ) -> Path:
        app = self.root / f"{name}.app"
        macos = app / "Contents" / "MacOS"
        macos.mkdir(parents=True)
        (macos / name).write_bytes(exe_bytes)
        plist = {
            "CFBundleName": name,
            "CFBundleIdentifier": f"com.example.{name.lower()}",
            "CFBundleShortVersionString": "1.2.3",
            "CFBundleExecutable": name,
        }
        if extra_plist:
            plist.update(extra_plist)
        with (app / "Contents" / "Info.plist").open("wb") as f:
            plistlib.dump(plist, f)
        if login_item_bytes is not None:
            li = app / "Contents" / "Library" / "LoginItems" / "Helper.app"
            (li / "Contents" / "MacOS").mkdir(parents=True)
            (li / "Contents" / "MacOS" / "Helper").write_bytes(login_item_bytes)
            with (li / "Contents" / "Info.plist").open("wb") as f:
                plistlib.dump({"CFBundleExecutable": "Helper"}, f)
        return app

    def test_inspect_universal_with_forced_rosetta_and_intel_helper(self) -> None:
        app = self._create_app(
            "HybridApp",
            _fat_bytes([0x01000007, 0x0100000C]),
            extra_plist={"LSArchitecturePriority": ["x86_64", "arm64"]},
            login_item_bytes=_thin_bytes(0x01000007),
        )
        info = inspect_app_bundle(app)
        self.assertEqual(info["status"], "universal")
        self.assertTrue(info["plist_forces_rosetta"])
        self.assertEqual(info["embedded_intel_helpers"], ["LoginItems/Helper.app"])

    def test_inspect_steam_shortcut_with_malformed_plist(self) -> None:
        app = self.root / "GameShortcut.app"
        (app / "Contents" / "MacOS").mkdir(parents=True)
        (app / "Contents" / "Info.plist").write_text("<not valid xml", encoding="utf-8")
        (app / "Contents" / "MacOS" / "run.sh").write_text("#!/bin/bash\nopen steam://run/12345\n", encoding="utf-8")
        info = inspect_app_bundle(app)
        self.assertEqual(info["status"], "steam_shortcut")

    def test_plan_clean_mac_has_zero_steps(self) -> None:
        clean_report = {
            "system": {"chip": "Apple M4", "macos_version": "26.6.2", "scanned_at": "2026-12-29T00:00:00+00:00"},
            "applications": {
                "primary_apps": [],
                "other_intel_apps": [],
                "support_intel_apps": [],
                "leftover_intel_apps": [],
                "steam_games": [],
                "counts": {"apple_silicon": 20, "universal": 30},
            },
            "forced_rosetta": {"forced_universal": [], "stale_entries": []},
            "running_rosetta": [],
            "launch_items": [],
            "plugins_and_drivers": {},
            "homebrew": {
                "intel_brew_present": False,
                "arm_brew_present": True,
                "arm_formula_count": 40,
                "intel_leaves": [],
                "intel_casks": [],
                "intel_path_opt_formulae": [],
                "intel_data_dirs": [],
                "shell_refs_usr_local": [],
            },
            "cli_and_runtimes": {"standalone_intel_bins": [], "intel_runtimes": []},
            "lift_assessment": {"level": "MINIMAL (Ready now!)", "score": 0, "reasons": [], "cleanup_notes": []},
        }
        plan = build_migration_plan(clean_report)
        self.assertFalse(plan["has_automated_work"])
        self.assertFalse(plan["has_manual_work"])

    def test_plan_separates_automated_and_manual_and_valid_bash(self) -> None:
        home = str(Path.home())
        report = {
            "system": {"chip": "Apple M4 Pro", "macos_version": "26.6.2", "scanned_at": "2026-12-29T00:00:00+00:00"},
            "applications": {
                "primary_apps": [
                    {"name": "OldApp", "path": "/Applications/Old App.app", "status": "intel_only", "is_game": False, "last_used": "2026-12-01"},
                ],
                "other_intel_apps": [
                    {"name": "MyTool", "path": f"{home}/dev/dist/MyTool.app", "status": "intel_only", "is_game": False, "last_used": "2026-11-01"},
                ],
                "support_intel_apps": [
                    {"name": "adobe_licutil", "path": "/Library/Application Support/Adobe/Acrobat/adobe_licutil.app", "status": "intel_only", "is_game": False, "last_used": ""},
                ],
                "leftover_intel_apps": [
                    {"name": "Qt", "path": "/Users/Shared/Previously Relocated Items/Security/anaconda3/bin/Qt.app", "status": "intel_only"},
                ],
                "steam_games": [
                    {"name": "OldGame", "path": f"{home}/Steam/OldGame.app", "status": "intel_only", "is_game": True},
                ],
                "counts": {"apple_silicon": 10, "universal": 20, "intel_only": 1},
            },
            "forced_rosetta": {
                "forced_universal": [
                    {"name": "MusicApp", "path": "/Applications/MusicApp.app", "source": "Finder Get Info"},
                ],
                "stale_entries": [],
            },
            "running_rosetta": [],
            "launch_items": [],
            "plugins_and_drivers": {
                "Kernel Extensions (Legacy)": [
                    {"name": "Legacy.kext", "path": "/Library/Extensions/Legacy.kext", "likely_obsolete": True, "mtime_year": 2020},
                ],
                "Third-Party Frameworks": [
                    {"name": "Ancient.framework", "path": f"{home}/Library/Frameworks/Ancient.framework", "likely_obsolete": True, "mtime_year": 2012},
                ],
            },
            "homebrew": {
                "intel_brew_present": True,
                "arm_brew_present": False,
                "intel_formula_count": 50,
                "intel_leaves": ["ffmpeg", "node@22", "p7zip", "sevenzip"],
                "intel_casks": ["gcloud-cli", "java8"],
                "intel_path_opt_formulae": ["python@3.14"],
                "intel_data_dirs": ["/usr/local/var/mysql"],
                "shell_refs_usr_local": [f"{home}/.zshrc"],
            },
            "cli_and_runtimes": {
                "standalone_intel_bins": [
                    {"name": "vagrant", "path": "/usr/local/bin/vagrant", "resolved": "/opt/vagrant/bin/vagrant"},
                ],
                "intel_runtimes": [
                    {"runtime": "Anaconda 2", "path": f"{home}/anaconda2/bin/python", "root_dir": f"{home}/anaconda2", "mtime_year": 2017},
                ],
            },
            "lift_assessment": {"level": "MODERATE", "score": 6, "reasons": [], "cleanup_notes": []},
        }

        plan = build_migration_plan(report)
        auto_ids = [s["id"] for s in plan["automated_steps"]]
        self.assertIn("backup", auto_ids)
        self.assertIn("install_arm_homebrew", auto_ids)
        self.assertIn("reinstall_homebrew_packages", auto_ids)
        self.assertIn("update_shell_configs", auto_ids)
        self.assertIn("migrate_vagrant", auto_ids)
        self.assertIn("uninstall_intel_homebrew", auto_ids)
        self.assertIn("cleanup_leftovers", auto_ids)

        # Verify deprecated formula/cask auto-skipping & PATH opt inclusion
        reinstall = next(s for s in plan["automated_steps"] if s["id"] == "reinstall_homebrew_packages")
        self.assertIn("python@3.14", reinstall["details"]["install_formulae"])
        self.assertNotIn("p7zip", reinstall["details"]["install_formulae"])
        self.assertIn("p7zip", reinstall["details"]["skip_formulae"])
        self.assertEqual(reinstall["details"]["install_casks"], ["gcloud-cli"])
        self.assertIn("java8", reinstall["details"]["skip_casks"])

        # Manual steps should include OldApp, MyTool, MusicApp (forced Rosetta), Adobe, and restart note
        manual_cats = [m["category"] for m in plan["manual_steps"]]
        self.assertIn("Intel-Only Desktop App", manual_cats)
        self.assertIn("Forced-Rosetta Universal App (5-second fix)", manual_cats)
        self.assertIn("Vendor-Managed Support Helpers", manual_cats)

        # Generated bash script must pass `bash -n` syntax validation
        script = generate_bash_script(report, plan)
        script_file = self.root / "generated.sh"
        script_file.write_text(script, encoding="utf-8")
        proc = subprocess.run(["/bin/bash", "-n", str(script_file)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, msg=f"bash -n failed: {proc.stderr}")

        # Default plan preserves rollback quarantine; opt-out uses Trash/uninstall
        rb_brew = next(s for s in plan["automated_steps"] if s["id"] == "uninstall_intel_homebrew")
        self.assertIn("Quarantine", rb_brew["title"])
        rb_clean = next(s for s in plan["automated_steps"] if s["id"] == "cleanup_leftovers")
        self.assertTrue(all("quarantine" in it["action"].lower() for it in rb_clean["details"]["items"]))

        no_rb_plan = build_migration_plan(report, preserve_rollback=False)
        no_rb_brew = next(s for s in no_rb_plan["automated_steps"] if s["id"] == "uninstall_intel_homebrew")
        self.assertIn("Uninstall", no_rb_brew["title"])

    def test_diff_reports_tracks_resolved_and_remaining(self) -> None:
        base = {
            "applications": {"primary_apps": [{"path": "/Applications/A.app", "status": "intel_only"}], "other_intel_apps": []},
            "forced_rosetta": {"forced_universal": []},
            "running_rosetta": [{"path": "/usr/local/Cellar/node/bin/node"}],
            "launch_items": [],
            "plugins_and_drivers": {},
            "homebrew": {"intel_brew_present": True},
            "cli_and_runtimes": {"standalone_intel_bins": [], "intel_runtimes": []},
            "lift_assessment": {"score": 6, "level": "MODERATE"},
        }
        after = {
            "applications": {"primary_apps": [{"path": "/Applications/A.app", "status": "intel_only"}], "other_intel_apps": []},
            "forced_rosetta": {"forced_universal": []},
            "running_rosetta": [],
            "launch_items": [],
            "plugins_and_drivers": {},
            "homebrew": {"intel_brew_present": False},
            "cli_and_runtimes": {"standalone_intel_bins": [], "intel_runtimes": []},
            "lift_assessment": {"score": 2, "level": "LOW"},
        }
        d = diff_reports(base, after)
        self.assertEqual(d["total_resolved"], 2)
        self.assertEqual(d["total_remaining"], 1)
        self.assertEqual(d["total_new"], 0)

    def test_redact_home(self) -> None:
        data = {"path": "/Users/alice/dev/app", "nested": ["/Users/alice/.zshrc"]}
        redacted = redact_home(data, home_str="/Users/alice")
        self.assertEqual(redacted["path"], "~/dev/app")
        self.assertEqual(redacted["nested"], ["~/.zshrc"])


if __name__ == "__main__":
    unittest.main()
