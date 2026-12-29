"""Synthetic scans and script validation. No scanner touches the host."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mac_migration_buddy import audit, cli, planner, report, utils


real_rosetta_scan = audit.audit_running_rosetta
real_brew_scan = audit.audit_homebrew


class ReportingTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        stack.enter_context(patch.object(Path, "home", return_value=self.home))
        self.app = {"path": str(self.home / 'Projects/A "quote"\nnew line.app'),
                    "name": 'A "quote"\nnew line', "status": "intel_only",
                    "last_used": "", "is_game": False}
        self.apps = {"primary_apps": [], "other_intel_apps": [self.app], "support_intel_apps": [],
                     "counts": {}, "leftover_intel_apps": [], "steam_games": []}
        self.scanners = stack.enter_context(patch.multiple(
            audit, **{key: unittest.mock.DEFAULT for key in (
                "get_system_info", "audit_applications", "audit_homebrew", "audit_running_rosetta",
                "audit_forced_rosetta", "audit_launch_items", "audit_plugins_and_drivers",
                "audit_cli_and_runtimes", "run_cmd")}))
        values = {
            "get_system_info": {"chip": "test", "arch": "arm64", "model": "test",
                                "macos_version": "test", "build_version": "1", "rosetta_installed": False},
            "audit_applications": self.apps,
            "audit_homebrew": {"intel_brew_present": False, "arm_brew_present": False},
            "audit_cli_and_runtimes": {"standalone_intel_bins": [], "intel_runtimes": []},
            "audit_running_rosetta": [], "audit_forced_rosetta": {"forced_universal": []},
            "audit_plugins_and_drivers": {}, "audit_launch_items": [],
        }
        for name, value in values.items():
            self.scanners[name].return_value = value
        self.scanners["run_cmd"].side_effect = AssertionError("unexpected command")

    def test_fast_and_failed_scans_are_unknown(self):
        base = copy.deepcopy(audit.run_full_audit())
        self.apps["other_intel_apps"] = []
        fast = audit.run_full_audit(False)
        self.scanners["audit_applications"].side_effect = OSError("unavailable")
        for current in (fast, audit.run_full_audit()):
            diff = audit.diff_reports(base, current)
            self.assertEqual(diff["total_resolved"], 0)
            self.assertIn("Intel Apps (Outside /Applications)", diff["unknown_categories"])
            self.assertIn("UNKNOWN", report.render_verify_diff(diff))
            self.assertNotIn("Zero Intel blockers", report.render_verify_diff(diff))
            self.assertIn("Partial scan", report.render_plan_terminal(current, planner.build_migration_plan(current)))
            self.assertIn("Scan coverage", report.render_plan_markdown(current, planner.build_migration_plan(current)))

    def test_profiler_command_errors_are_visible(self):
        self.scanners["run_cmd"].side_effect = None
        for response in ((-1, "", ""), (0, "{bad", ""), (0, "{}", "")):
            self.scanners["run_cmd"].return_value = response
            coverage = {}
            with utils.track_scan(coverage, "applications"):
                self.assertEqual(audit.query_system_profiler_intel_apps(), [])
            self.assertEqual(coverage["system_profiler"], "partial")

    def test_redacted_baseline(self):
        current = audit.run_full_audit()
        diff = audit.diff_reports(utils.redact_home(current), current)
        self.assertEqual((diff["total_new"], diff["total_remaining"], diff["total_resolved"]), (0, 1, 0))

    def test_cli_incomplete_verification(self):
        path = self.home / "baseline.json"
        path.write_text(json.dumps(audit.run_full_audit()))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["verify", "--fast", "--baseline", str(path)]), 2)
        self.assertIn("UNKNOWN", out.getvalue())

    def test_helper_and_macports_across_all_views(self):
        self.apps["other_intel_apps"] = []
        self.apps["primary_apps"] = [dict(self.app, status="universal", embedded_intel_helpers=["Helpers/Old"])]
        self.scanners["audit_homebrew"].return_value["macports_intel_present"] = True
        current = audit.run_full_audit()
        self.assertGreater(current["lift_assessment"]["score"], 3)
        cats = {step["category"] for step in planner.build_migration_plan(current)["manual_steps"]}
        self.assertEqual(cats, {"Embedded Intel helper", "Intel MacPorts"})
        self.assertEqual(audit.diff_reports(current, current)["total_remaining"], 2)

    def test_age_does_not_schedule_archive_runtime_or_helper_removal(self):
        self.apps["leftover_intel_apps"] = [dict(self.app,
            path="/Users/Shared/Previously Relocated Items/Security/A.app")]
        self.apps["support_intel_apps"] = [dict(self.app, last_used="2026-12-29",
            path=str(self.home / "Library/Application Support/Active.app"))]
        self.scanners["audit_cli_and_runtimes"].return_value["intel_runtimes"] = [
            {"runtime": "Conda", "mtime_year": 2017, "path": str(self.home / "anaconda/bin/python")}]
        plan = planner.build_migration_plan(audit.run_full_audit())
        self.assertFalse(plan["automated_steps"])
        self.assertIn("2026-12-29", str(plan["manual_steps"]))

    def test_bash_syntax_policy_and_embedded_sources(self):
        current = audit.run_full_audit()
        current["homebrew"]["intel_brew_present"] = True
        for preserve in (True, False):
            plan = planner.build_migration_plan(current, preserve_rollback=preserve)
            script = planner.generate_bash_script(current, plan)
            # Parse only. No exported script or migration workflow is run.
            checked = subprocess.run(["/bin/bash", "-n"], input=script, text=True, capture_output=True)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            launch, sources = script.split(" 3<<'MIGRATION_BUDDY_SOURCE_END'\n", 1)
            command = shlex.split(launch[launch.index("exec /usr/bin/python3"):])
            self.assertEqual("--no-rollback" in command, not preserve)
            self.assertIn("apply", command)
            self.assertNotIn(self.app["name"], launch)
            compile(command[5], "bootstrap", "exec")
            stream = io.StringIO(sources)
            count = 0
            for line in stream:
                if line.startswith("# MODULE "):
                    _, _, length, name = line.split()
                    content = stream.read(int(length))
                    self.assertEqual(content, Path(planner.__file__).with_name(name).read_text())
                    compile(content, name, "exec")
                    count += 1
            self.assertEqual(count, 10)

    def test_nested_permission_warning_limits_comparison_to_affected_paths(self):
        bundle = self.home / "blocked" / "Old.app"
        other = self.home / "visible" / "Other.app"
        self.apps["other_intel_apps"] = [dict(self.app, path=str(p)) for p in (bundle, other)]
        base = utils.redact_home(audit.run_full_audit())
        bundle.parent.mkdir()
        iterdir = Path.iterdir
        def scan(_):
            def limited(path):
                if path == bundle.parent:
                    raise PermissionError
                return iterdir(path)
            with patch.object(Path, "iterdir", limited):
                audit.find_app_bundles([self.home])
            return dict(self.apps, other_intel_apps=[])
        self.scanners["audit_applications"].side_effect = scan
        current = audit.run_full_audit()
        self.assertFalse(audit.incomplete_scans(current))
        self.assertTrue(current["lift_assessment"]["limited_coverage"])
        self.assertNotIn("PARTIAL", current["lift_assessment"]["level"])
        diff = audit.diff_reports(base, current)
        self.assertFalse(diff["unknown_categories"])
        self.assertEqual(diff["total_resolved"], 1)
        self.assertEqual(diff["unknown_items"]["Intel Apps (Outside /Applications)"], ["~/blocked/Old.app"])
        self.assertEqual(audit.diff_reports(current, base)["total_new"], 1)
        self.assertIn("[UNKNOWN]", report.render_verify_diff(diff, use_color=False))
        self.assertIn("PermissionError", report.render_plan_markdown(current, planner.build_migration_plan(current)))
        baseline = self.home / "before.json"
        baseline.write_text(json.dumps(base))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["verify", "--baseline", str(baseline)]), 2)

    def test_lost_pid_partial_dates_and_bad_plist_are_scoped(self):
        self.scanners["run_cmd"].side_effect = [(0, "123 1 20000", ""), (1, "", "")]
        bad = self.home / "broken.plist"
        bad.write_bytes(b"not a plist")
        coverage = {}
        warnings = []
        with utils.track_scan(coverage, "running_rosetta", warnings), \
                patch.object(audit.ctypes.util, "find_library", return_value="fake"), \
                patch.object(audit.ctypes, "CDLL") as proc:
            proc.return_value.proc_pidpath.return_value = 0
            self.assertEqual(real_rosetta_scan(), [])
        with utils.track_scan(coverage, "applications", warnings):
            self.assertFalse(audit.batch_last_used_dates([bad]))
        with utils.track_scan(coverage, "launch_items", warnings):
            self.assertIsNone(utils.read_plist(bad))
        self.assertEqual({w["scope"] for w in warnings}, {"pid", "path", "metadata"})
        self.assertEqual(set(coverage.values()), {"complete"})
        baseline = audit.run_full_audit()
        current = dict(baseline, scan_warnings=warnings)
        diff = audit.diff_reports(baseline, current)
        self.assertFalse(diff["unknown_categories"] or diff["unknown_items"])
        baseline["launch_items"] = [{"plist": str(bad)}]
        baseline["running_rosetta"] = [{"path": "/fake/tool"}]
        diff = audit.diff_reports(baseline, current)
        self.assertEqual(len(diff["unknown_items"]), 2)
        self.assertEqual(diff["total_resolved"], 0)

    def test_top_level_denial_and_ps_failure_remain_partial(self):
        coverage = {}
        with utils.track_scan(coverage, "applications"), patch.object(Path, "iterdir", side_effect=PermissionError):
            self.assertEqual(audit.find_app_bundles([self.home]), [])
        self.scanners["run_cmd"].side_effect = [(1, "", "")]
        with utils.track_scan(coverage, "running_rosetta"), \
                patch.object(audit.ctypes.util, "find_library", return_value=None):
            self.assertFalse(real_rosetta_scan())
        self.assertEqual(coverage, {"applications": "partial", "running_rosetta": "partial"})

    def test_archive_grouping_preserves_each_path_for_verbose_and_json(self):
        self.apps["other_intel_apps"] = []
        self.apps["leftover_intel_apps"] = [dict(self.app, path=str(self.home / folder / f"{name}.app"))
            for folder in ("Previously Relocated Items/Security/anaconda3", "anaconda2")
            for name in ("A", "B", "C")]
        data = audit.run_full_audit()
        plan = planner.build_migration_plan(data)
        self.assertEqual(len(plan["manual_steps"]), 2)
        self.assertFalse(plan["automated_steps"])
        for render in (report.render_plan_terminal, report.render_plan_markdown):
            self.assertNotIn("/A.app", render(data, plan))
            self.assertIn("/A.app", render(data, plan, verbose=True))
        self.assertEqual(audit.diff_reports(data, data)["total_remaining"], 6)

    def test_cli_exclusions_validate_and_round_trip_export(self):
        brew = self.scanners["audit_homebrew"].return_value
        brew.update(intel_brew_present=True, intel_casks=["java8", "app"],
                    intel_leaves=["org/repo/tool", "another"], intel_formula_count=2)
        script = self.home / "run.sh"
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["plan", "--json", "--skip-formula", "tool", "--skip-cask", "app",
                                       "--save-script", str(script)]), 0)
            data = json.loads(out.getvalue())
            self.assertEqual(data["plan"]["explicit_exclusions"]["--skip-formula"], ["org/repo/tool"])
            self.assertIn("apply --skip-formula org/repo/tool --skip-cask app", script.read_text())
            self.assertEqual(cli.main(["plan", "--skip-formula", "typo"]), 1)
            self.assertEqual(cli.main(["plan", "--skip-formula", "org/../tool"]), 1)
        brew["intel_leaves"].append("other/repo/tool")
        with self.assertRaises(ValueError):
            planner.build_migration_plan(audit.run_full_audit(), skip_formulae=["tool"])

    def test_brew_inventory_qualified_names_and_bad_json(self):
        info = {"formulae": [{"name": "a", "tap": "homebrew/core"}, {"name": "b", "tap": "org/repo"}],
                "casks": [{"token": "app", "tap": "org/repo"}]}
        packages = utils.brew_packages(json.dumps(info))
        self.assertEqual(utils.qualify_leaves(["a", "b"], packages), ["a", "org/repo/b"])
        self.assertEqual(packages["--cask"], ["org/repo/app"])
        info["formulae"][0]["full_name"] = "other/tap/a"
        for data in (info, {}, [], {"formulae": [None], "casks": []}):
            with self.assertRaises(ValueError):
                utils.brew_packages(json.dumps(data))

    def test_intel_scan_maps_taps_opt_and_qualified_leaves_in_synthetic_prefix(self):
        def fake_path(name):
            return self.home / str(name).lstrip("/")
        intel = fake_path("/usr/local/bin/brew")
        intel.parent.mkdir(parents=True)
        intel.write_bytes(b"fake")
        for path in ("Cellar/tool", "Cellar/node@22", "Caskroom/utility"):
            fake_path("/usr/local/" + path).mkdir(parents=True)
        rc = self.home / ".zshrc"
        rc.write_text('# ignore\nexport PATH="/usr/local/opt/node@22/bin:$PATH" # private detail\n')
        def run(cmd, **kw):
            self.assertEqual(cmd[0], str(intel))
            responses = {
                "config": "Rosetta 2: true", "leaves": "tool", "tap": "org/repo",
                "info": json.dumps({"formulae": [{"name": "tool", "tap": "org/repo"},
                                                {"name": "node@22", "tap": "homebrew/core"}],
                                    "casks": [{"token": "utility", "tap": "org/repo"}]})}
            return 0, responses[cmd[1]], ""
        self.scanners["run_cmd"].side_effect = run
        coverage = {}
        with utils.track_scan(coverage, "homebrew"), patch.object(audit, "Path", side_effect=fake_path) as paths, \
                patch.dict(audit.os.environ, {"PATH": ""}):
            paths.home.return_value = self.home
            data = real_brew_scan()
        self.assertEqual(coverage["homebrew"], "complete")
        self.assertEqual(data["intel_leaves"], ["org/repo/tool"])
        self.assertEqual(data["intel_path_opt_formulae"], ["node@22"])
        self.assertEqual(data["intel_taps"], ["org/repo"])
        self.assertEqual(data["intel_casks"], ["org/repo/utility"])
        self.assertEqual(data["path_references"][0]["line"], 2)
        self.assertNotIn("private detail", json.dumps(data))

    def test_intel_scan_handles_renamed_aliases_and_untapped_cellar_dirs(self):
        def fake_path(name):
            return self.home / str(name).lstrip("/")
        intel = fake_path("/usr/local/bin/brew")
        intel.parent.mkdir(parents=True)
        intel.write_bytes(b"fake")
        # Disk has renamed formula dir 'sdl2' + orphaned untapped dir 'heroku'
        for path in ("Cellar/sdl2", "Cellar/heroku", "Cellar/jq"):
            fake_path("/usr/local/" + path).mkdir(parents=True)
        def run(cmd, **kw):
            responses = {
                "config": "Rosetta 2: true",
                "leaves": "jq",
                "tap": "",
                "info": json.dumps({
                    "formulae": [
                        {"name": "jq", "tap": "homebrew/core"},
                        {"name": "sdl2-compat", "tap": "homebrew/core", "aliases": ["sdl2"], "oldnames": []},
                    ],
                    "casks": [],
                }),
            }
            return 0, responses[cmd[1]], ""
        self.scanners["run_cmd"].side_effect = run
        coverage, warnings = {}, []
        with utils.track_scan(coverage, "homebrew", warnings), patch.object(audit, "Path", side_effect=fake_path) as paths, \
                patch.dict(audit.os.environ, {"PATH": ""}):
            paths.home.return_value = self.home
            data = real_brew_scan()
        self.assertEqual(coverage["homebrew"], "complete")
        self.assertEqual(data["intel_leaves"], ["jq"])
        self.assertEqual(data["intel_untracked_cellar"], ["heroku"])
        self.assertTrue(any("heroku" in w["path"] for w in warnings))
        plan = planner.build_migration_plan({"homebrew": data, "applications": self.apps, "cli_and_runtimes": {"standalone_intel_bins": [], "intel_runtimes": []}})
        self.assertTrue(any(m["item"] == "heroku" and "Untracked" in m["category"] for m in plan["manual_steps"]))

    def test_baseline_protected_from_overwrite_and_malformed_input(self):
        path = self.home / "baseline.json"
        original = json.dumps(audit.run_full_audit())
        path.write_text(original)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["verify", "--baseline", str(path), "--json", str(path)]), 1)
            self.assertEqual(path.read_text(), original)
            path.write_text('{"applications": {}, "coverage": null}')
            self.assertEqual(cli.main(["verify", "--baseline", str(path)]), 1)

    def test_unreadable_application_wrapper_gets_individual_warning(self):
        app = self.home / "wrapped.app"
        (app / "Wrapper").mkdir(parents=True)
        coverage, warnings = {}, []
        with utils.track_scan(coverage, "applications", warnings), \
                patch.object(Path, "iterdir", side_effect=PermissionError):
            self.assertIsNone(audit._inspect_app(app))
        self.assertEqual(coverage["applications"], "complete")
        self.assertEqual(warnings[0]["path"], str(app))

    def test_intel_data_dirs_discovers_future_db_versions_dynamically(self):
        def fake_path(name):
            return self.home / str(name).lstrip("/")
        for rel in (
            "var/mysql",
            "var/mysql@8.4",
            "var/mariadb",
            "var/postgresql@18",
            "var/postgresql@21",
            "var/mongodb",
            "var/db/redis",
            "var/homebrew",
            "var/log",
        ):
            fake_path("/usr/local/" + rel).mkdir(parents=True)
        with patch.object(audit, "Path", side_effect=fake_path):
            found = audit._detect_intel_data_dirs()
        self.assertEqual(found, [
            "/usr/local/var/db/redis",
            "/usr/local/var/mariadb",
            "/usr/local/var/mongodb",
            "/usr/local/var/mysql",
            "/usr/local/var/mysql@8.4",
            "/usr/local/var/postgresql@18",
            "/usr/local/var/postgresql@21",
        ])

    def test_verify_diff_groups_archives_shows_brew_counts_and_next_steps(self):
        baseline = audit.run_full_audit()
        baseline["homebrew"] = dict(baseline["homebrew"], intel_brew_present=True, intel_formula_count=137, intel_cask_count=3)
        baseline["applications"] = dict(baseline["applications"], leftover_intel_apps=[
            dict(self.app, path=str(self.home / "anaconda2/bin" / f"{name}.app"))
            for name in ("Assistant", "Designer", "Linguist")
        ])
        current = audit.run_full_audit()
        current["homebrew"] = dict(current["homebrew"], intel_brew_present=False, intel_formula_count=0, intel_cask_count=0)
        current["applications"] = dict(current["applications"], leftover_intel_apps=list(baseline["applications"]["leftover_intel_apps"]))
        current["running_rosetta"] = [{
            "path": str(self.home / ".migration-buddy/quarantine/session1/deleted/000001-000001/node"),
            "name": "node", "binary_status": "intel_only", "rosetta_ancestor": "", "pids": [42],
        }]
        diff = audit.diff_reports(baseline, current)
        compact = report.render_verify_diff(diff, use_color=False, verbose=False)
        detailed = report.render_verify_diff(diff, use_color=False, verbose=True)
        self.assertIn("Intel Homebrew (137 formulae, 3 cask(s))", compact)
        self.assertIn("2 manual item(s) (incl. 1 archived folder with 3 bundles)", compact)
        self.assertIn("3 archived bundles; use --verbose to list", compact)
        self.assertNotIn("Assistant.app", compact)
        self.assertIn("Assistant.app", detailed)
        self.assertIn("pre-migration process still in memory", compact)
        self.assertIn("must be manually", compact.replace("delete them manually", "must be manually"))
        self.assertIn("not caused by files sitting in quarantine", compact)
        self.assertIn("migration-buddy rollback delete", compact)
