"""Remote-only integration suite. Requires the matching EC2 guest and SSM launcher."""
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import pwd
import shutil
import subprocess
import sys
import time
import traceback
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
PY = "/usr/bin/python3"
CLI = [PY, "-B", "goodbye-rosetta"]
INTEL = Path("/usr/local")
NATIVE = Path("/opt/homebrew")


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate_guest():
    check(platform.system()=="Darwin" and platform.machine()=="arm64"
          and pwd.getpwuid(os.getuid()).pw_name=="ec2-user" and Path.home()==Path("/Users/ec2-user")
          and Path.cwd()==ROOT and ROOT.parent==Path("/private/tmp") and ROOT.name.startswith("mb."),
          "Only permitted on a disposable EC2 Mac from the lab launcher")
    endpoint = "http://169.254.169.254/latest/"
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(endpoint+"api/token", method="PUT",
                                 headers={"X-aws-ec2-metadata-token-ttl-seconds":"60"})
    token = client.open(req,timeout=5).read().decode()
    for key, expected in (("instance-id",os.environ["LAB_INSTANCE"]),("instance-type",os.environ["LAB_INSTANCE_TYPE"])):
        req = urllib.request.Request(endpoint+"meta-data/"+key,headers={"X-aws-ec2-metadata-token":token})
        check(client.open(req,timeout=5).read().decode()==expected, "Wrong EC2 guest")
    check(hashlib.sha256(Path("lab.zip").read_bytes()).hexdigest()==os.environ["LAB_SHA"], "Wrong bundle")


def command(*args, ok=(0,), timeout=1800, input_text=None):
    print("+",*args,flush=True)
    if input_text is None:
        result = subprocess.run(list(map(str,args)),stdin=subprocess.DEVNULL,timeout=timeout)
    else:
        result = subprocess.run(list(map(str,args)),input=input_text,text=True,timeout=timeout)
    check(result.returncode in ok, f"Command exited {result.returncode}")
    return result.returncode


def checkpoint(label, status):
    data = {"run":os.environ["LAB_RUN"],"instance":os.environ["LAB_INSTANCE"],"suite":os.environ["LAB_MODE"],
            "source":os.environ["LAB_SHA"],"status":status,"stage":label,"files":{}}
    if label != "suite" and status=="PASS":
        data["status"]="IN_PROGRESS"
    key = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S%f")+uuid.uuid4().hex[:6]
    prefix = "results/"+key+"/"
    def send(name):
        subprocess.run([AWS,"s3api","put-object","--bucket",os.environ["LAB_BUCKET"],
                        "--key",prefix+name,"--body",str(OUT/name)], stdout=subprocess.DEVNULL,
                       timeout=90,check=True)
    history.append(f"| {label} | {status} | {int(time.monotonic()-started)} |")
    (OUT/"report.md").write_text(f"# Mac lab {data['suite']} — {data['status']}\n\n"
        f"Run {data['run']} on {data['instance']}\n\nSource SHA-256 \x60{data['source']}\x60\n\n"
        "| Stage | Outcome | Elapsed seconds |\n|---|---|---:|\n"+"\n".join(history)+"\n")
    sys.stdout.flush()
    sys.stderr.flush()
    for path in sorted(OUT.iterdir()):
        if path.name=="manifest.json":
            continue
        check(path.is_file() and not path.is_symlink(), "Invalid result file")
        data["files"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        send(path.name)
    (OUT/"manifest.json").write_text(json.dumps(data,indent=2))
    send("manifest.json")  # This is the commit record. Ignore partial uploads.


def compile_bin(src_text, dest, arch):
    src = ROOT / f"src_{dest.name}_{arch}.c"
    src.write_text(src_text)
    dest.parent.mkdir(parents=True, exist_ok=True)
    command("clang", "-arch", arch, src, "-o", dest)


def compile_universal(src_text, dest):
    arm_bin = ROOT / f"{dest.name}_arm64"
    x86_bin = ROOT / f"{dest.name}_x86_64"
    compile_bin(src_text, arm_bin, "arm64")
    compile_bin(src_text, x86_bin, "x86_64")
    dest.parent.mkdir(parents=True, exist_ok=True)
    command("lipo", "-create", arm_bin, x86_bin, "-output", dest)
    arm_bin.unlink(missing_ok=True)
    x86_bin.unlink(missing_ok=True)


def fixture():
    command("/usr/bin/sudo","-n","/usr/sbin/softwareupdate","--install-rosetta","--agree-to-license")
    command("arch","-x86_64","/usr/bin/true")
    marker = Path.home()/".migration-buddy-lab"
    if not marker.exists():
        check(not any(os.path.lexists(INTEL/p) for p in ("bin/brew","Homebrew","Cellar","Caskroom")),
              "Refusing an existing Intel installation")
        marker.write_text(os.environ["LAB_RUN"])
    check(marker.read_text()==os.environ["LAB_RUN"], "Prefix belongs to another run")
    # Ensure all standard Intel Homebrew prefix directories are writable by ec2-user
    # (runs idempotently even if a prior run already cloned /usr/local/Homebrew).
    brew_dirs = ["Homebrew", "Cellar", "Caskroom", "var/homebrew"]
    shared_dirs = [
        "bin", "etc", "Frameworks", "include", "lib", "lib/pkgconfig", "libexec",
        "opt", "sbin", "share", "share/doc", "share/man", "share/man/man1",
        "share/zsh", "share/zsh/site-functions", "var",
    ]
    command("/bin/ls", "-ld", INTEL)
    command("/usr/bin/sudo", "-n", "/bin/mkdir", "-p", *[INTEL/d for d in shared_dirs + brew_dirs])
    command("/usr/bin/sudo", "-n", "/usr/sbin/chown", "ec2-user:admin", *[INTEL/d for d in shared_dirs])
    command("/usr/bin/sudo", "-n", "/usr/sbin/chown", "-R", "ec2-user:admin", *[INTEL/d for d in brew_dirs])
    if not (INTEL/"bin/brew").exists():
        # Modern Homebrew install.sh rejects fresh x86_64 installs; bootstrap an
        # authentic /usr/local/Homebrew prefix directly via git clone.
        if not (INTEL/"Homebrew/.git").exists():
            command("git", "clone", "--depth=1", "https://github.com/Homebrew/brew", INTEL/"Homebrew")
        brew_link = INTEL/"bin/brew"
        if not os.path.lexists(brew_link):
            brew_link.symlink_to("../Homebrew/bin/brew")
        command("arch", "-x86_64", brew_link, "--version")
    command("arch","-x86_64",INTEL/"bin/brew","install","jq","tree")
    command("lipo",INTEL/"bin/jq","-verify_arch","x86_64")
    app = Path.home()/"Applications/MigrationBuddyFixture.app/Contents"
    (app/"MacOS").mkdir(parents=True,exist_ok=True)
    Path("fixture.c").write_text("int main(void){return 0;}\n")
    command("clang","-arch","x86_64","fixture.c","-o",app/"MacOS/fixture")
    (app/"Info.plist").write_bytes(plistlib.dumps(dict(CFBundleExecutable="fixture",
        CFBundleName="MigrationBuddyFixture",CFBundleIdentifier="test.lab.migrationfixture")))
    command(app/"MacOS/fixture")
    # EC2 macOS AMIs may create ec2-user shell dotfiles owned by root during AMI init.
    # Log their initial state and normalize ownership/write bits so both fixture setup
    # and shell_destination() safety checks operate on user-owned shell configs.
    from goodbye_rosetta.quarantine import SHELL_NAMES
    for name in SHELL_NAMES:
        dotfile = Path.home() / name
        if os.path.lexists(dotfile):
            command("/bin/ls", "-la", dotfile)
            check(not dotfile.is_symlink(), f"Unexpected shell alias: {dotfile}")
            info = dotfile.lstat()
            if info.st_uid != os.getuid() or not os.access(dotfile, os.W_OK):
                command("/usr/bin/sudo", "-n", "/usr/sbin/chown", "ec2-user:staff", dotfile)
                command("/usr/bin/sudo", "-n", "/bin/chmod", "u+w", dotfile)
    rc = Path.home()/".zshrc"
    check(not rc.is_symlink(), "Unexpected shell alias")
    line = 'export PATH="/usr/local/opt/jq/bin:$PATH"'
    rewritten = 'export PATH="/opt/homebrew/opt/jq/bin:$PATH"'
    text = rc.read_text() if rc.exists() else ""
    if rewritten in text and line not in text:
        rc.write_text(text.replace(rewritten, line))
    elif line not in text:
        with rc.open("a") as f:
            f.write("\n"+line+"\n")
    zprofile = Path.home()/".zprofile"
    if zprofile.is_file() and not zprofile.is_symlink() and zprofile.read_text() == (
        '\n# Apple Silicon Homebrew\neval "$(/opt/homebrew/bin/brew shellenv)"\n'
    ):
        zprofile.unlink()
    # Unrelated paths in the same prefix must survive quarantine.
    sentinel = INTEL/"var/mb-lab-record"
    sentinel.parent.mkdir(exist_ok=True)
    sentinel.write_bytes(b"synthetic data\n")
    link = INTEL/"share/mb-fixture/nested/jq"
    link.parent.mkdir(parents=True,exist_ok=True)
    if not link.is_symlink():
        link.symlink_to((INTEL/"bin/jq").resolve(strict=True))


def native_check():
    command("lipo",NATIVE/"bin/jq","-verify_arch","arm64")
    command(NATIVE/"bin/jq","-en","1+1==2")
    command(NATIVE/"bin/tree","--version")
    command("/bin/zsh","-lic",'[[ "$(command -v jq)" = /opt/homebrew/* ]] && jq -en "1+1==2"')


def snapshot():
    from goodbye_rosetta.quarantine import fingerprint, SHELL_NAMES, INTEL_BREW_DIRS
    paths = [Path.home()/name for name in SHELL_NAMES]
    paths += [Path(p) for p in INTEL_BREW_DIRS]
    paths += [INTEL/p for p in ("bin/brew","bin/jq","bin/tree","var/mb-lab-record","share/mb-fixture/nested/jq")]
    return {str(p):fingerprint(p) if os.path.lexists(p) else None for p in paths}


def run_stage(retire):
    from goodbye_rosetta.audit import run_full_audit
    from goodbye_rosetta.planner import build_migration_plan
    from goodbye_rosetta.executor import ApplyExecutor, Result
    audit = run_full_audit()
    check(audit["coverage"]["homebrew"]=="complete" and audit["homebrew"]["intel_brew_present"],
          "Missing usable Intel audit")
    plan = build_migration_plan(audit)
    check(set(audit["homebrew"]["intel_leaves"])=={"jq","tree"} and not audit["homebrew"]["intel_casks"]
          and not audit["homebrew"]["intel_taps"], "Unexpected Intel payload")
    check(all(step["id"] in {"backup","install_arm_homebrew","reinstall_homebrew_packages",
          "update_shell_configs","uninstall_intel_homebrew"} for step in plan["automated_steps"]),
          "Additional changes require manual review")
    exe = ApplyExecutor(quarantine_root=ROOT/"quarantine",use_color=False)
    def confirm(prompt):
        print(prompt)
        if prompt.startswith("Have you tested"):
            if retire:
                native_check()
            return retire
        if prompt.startswith("Stop Intel services and quarantine"):
            return retire
        if prompt.startswith(("Install native Apple Silicon Homebrew", "Install only the missing packages",
                              "Apply this change to ~/", "Have you checked the remaining Intel PATH")):
            return True
        raise RuntimeError("Unrecognized confirmation")
    exe._confirm = confirm
    check(exe.execute(plan)==0,"Apply failed")
    check(exe.results["uninstall_intel_homebrew"] == (Result.SUCCESS if retire else Result.SKIPPED),
          "Wrong retirement state")
    if retire:
        check(exe.results["reinstall_homebrew_packages"]==Result.SATISFIED,"Staged retry reinstalled packages")
    session = exe.quarantine
    shutil.copyfile(session.manifest_path, OUT/("retire.json" if retire else "install.json"))
    return session


def recovery_drill():
    """Exercise the host filesystem in a private workspace before touching brew."""
    from goodbye_rosetta.quarantine import (
        QuarantineSession, fingerprint, restore_quarantine_session, verify_quarantine_session,
    )
    tree = ROOT/"payload"
    tree.mkdir()
    for i in range(1000):
        (tree/f"entry{i}").write_bytes(str(i).encode())
    (tree/"relative").symlink_to("entry1")
    os.mkfifo(tree/"pipe")
    with (tree/"large").open("wb") as stream:
        for _ in range(128):
            stream.write(b"z"*1024*1024)
    initial = fingerprint(tree)
    session = QuarantineSession(ROOT/"drill")
    with session.applying():
        session.quarantine_path(tree)
    check(verify_quarantine_session(session.manifest,session.root)[0]==0, "Apply verification failed")
    tree.write_bytes(b"new work")
    code, logs = restore_quarantine_session(session.manifest,root=session.root)
    print(*logs,sep="\n")
    check(code!=0 and tree.read_bytes()==b"new work","Restore overwrote a conflict")
    tree.rename(ROOT/"saved-work")
    check(restore_quarantine_session(session.manifest,root=session.root)[0]==0
          and fingerprint(tree)==initial, "Conflict recovery failed")
    check(restore_quarantine_session(session.manifest,root=session.root)[0]==0,"Non-idempotent restore")


def detection_matrix():
    """Verify real macOS detection of Universal+Intel helper, forced Rosetta, LaunchAgent & live P_TRANSLATED."""
    uni_app = Path.home()/"Applications/MigrationBuddyUniversal.app"
    forced_app = Path.home()/"Applications/MigrationBuddyForcedRosetta.app"
    agent_dir = Path.home()/"Library/Application Support/MigrationBuddyLab"
    agent_bin = agent_dir/"intel_agent_sleep"
    agent_plist = Path.home()/"Library/LaunchAgents/test.lab.migrationbuddy.intel.plist"
    proc = None
    try:
        # 1. Universal .app containing an Intel-only LoginItem helper
        compile_universal("int main(void){return 0;}\n", uni_app/"Contents/MacOS/uni_main")
        (uni_app/"Contents/Info.plist").write_bytes(plistlib.dumps(dict(
            CFBundleExecutable="uni_main", CFBundleName="MigrationBuddyUniversal",
            CFBundleIdentifier="test.lab.universal")))
        helper = uni_app/"Contents/Library/LoginItems/IntelHelper.app/Contents"
        compile_bin("int main(void){return 0;}\n", helper/"MacOS/intel_helper", "x86_64")
        (helper/"Info.plist").write_bytes(plistlib.dumps(dict(
            CFBundleExecutable="intel_helper", CFBundleName="IntelHelper",
            CFBundleIdentifier="test.lab.intelhelper")))

        # 2. Universal .app forced to Rosetta via Info.plist LSArchitecturePriority
        compile_universal("int main(void){return 0;}\n", forced_app/"Contents/MacOS/forced_main")
        (forced_app/"Contents/Info.plist").write_bytes(plistlib.dumps(dict(
            CFBundleExecutable="forced_main", CFBundleName="MigrationBuddyForcedRosetta",
            CFBundleIdentifier="test.lab.forced", LSArchitecturePriority=["x86_64", "arm64"])))

        # 3. User LaunchAgent pointing to an x86_64 binary + live Rosetta process w/ Universal child
        sleep_c = (
            "#include <unistd.h>\n"
            "#include <sys/wait.h>\n"
            "int main(void){\n"
            "  pid_t c = fork();\n"
            "  if (c == 0) { execl(\"/bin/sleep\", \"sleep\", \"120\", (char*)0); _exit(1); }\n"
            "  sleep(120);\n"
            "  return 0;\n"
            "}\n"
        )
        compile_bin(sleep_c, agent_bin, "x86_64")
        agent_plist.parent.mkdir(parents=True, exist_ok=True)
        agent_plist.write_bytes(plistlib.dumps(dict(
            Label="test.lab.migrationbuddy.intel",
            ProgramArguments=[str(agent_bin)],
            RunAtLoad=False,
        )))

        proc = subprocess.Popen([str(agent_bin)], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5)  # allow fork+exec of Universal /bin/sleep child under Rosetta

        command(*CLI, "plan", "--fast", "--json", OUT/"detection-matrix.json")
        data = json.loads((OUT/"detection-matrix.json").read_text())
        aud, plan = data["audit"], data["plan"]

        # Verify Universal + embedded Intel helper detected
        uni_rec = [a for a in aud["applications"]["primary_apps"] if a["name"] == "MigrationBuddyUniversal"]
        check(len(uni_rec) == 1 and uni_rec[0]["status"] == "universal", "Universal app misclassified")
        check("LoginItems/IntelHelper.app" in uni_rec[0]["embedded_intel_helpers"],
              "Embedded Intel LoginItem not detected")
        check(any(m["category"] == "Embedded Intel helper" for m in plan["manual_steps"]),
              "Embedded helper missing from manual plan")

        # Verify Forced-Rosetta Universal app detected
        check(any(x["name"] == "MigrationBuddyForcedRosetta" for x in aud["forced_rosetta"]["forced_universal"]),
              "Forced-Rosetta Universal app not detected")

        # Verify LaunchAgent detected
        check(any(x["label"] == "test.lab.migrationbuddy.intel" for x in aud["launch_items"]),
              "Intel LaunchAgent not detected")

        # Verify live P_TRANSLATED process AND Rosetta parent inheritance on Universal /bin/sleep!
        running = aud["running_rosetta"]
        check(any(p["path"] == str(agent_bin.resolve()) and p["binary_status"] == "intel_only" for p in running),
              f"Live x86_64 process not detected via P_TRANSLATED: {running}")
        check(any(p["name"] == "sleep" and p["binary_status"] == "universal"
                  and p["rosetta_ancestor"] == str(agent_bin.resolve()) for p in running),
              f"Inherited Rosetta ancestor on Universal /bin/sleep not detected: {running}")
    finally:
        if proc is not None:
            subprocess.run(["/usr/bin/pkill", "-P", str(proc.pid)], check=False)
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for p in (uni_app, forced_app, agent_dir):
            if p.exists():
                shutil.rmtree(p)
        agent_plist.unlink(missing_ok=True)


def aged_homebrew_edge_cases():
    """Verify orphaned/untapped Cellar dir does not poison homebrew coverage & surfaces in manual plan."""
    orphan = INTEL/"Cellar/mb-untapped-legacy"
    try:
        compile_bin("int main(void){return 0;}\n", orphan/"1.0/bin/mb-legacy-tool", "x86_64")
        command(*CLI, "plan", "--fast", "--json", OUT/"aged-homebrew.json")
        data = json.loads((OUT/"aged-homebrew.json").read_text())
        aud, plan = data["audit"], data["plan"]
        check(aud["coverage"]["homebrew"] == "complete",
              f"Untapped Cellar dir broke homebrew coverage: {aud['coverage']}")
        check("mb-untapped-legacy" in aud["homebrew"].get("intel_untracked_cellar", []),
              "Untapped Cellar dir not recorded in intel_untracked_cellar")
        check(any(m["item"] == "mb-untapped-legacy" and "Untracked" in m["category"]
                  for m in plan["manual_steps"]),
              "Untapped Cellar dir missing from manual steps")
    finally:
        if orphan.exists():
            shutil.rmtree(orphan)


def export_and_exclusions(before_hashes):
    """Verify --skip-formula + exported Bash launcher (--save-script) --dry-run on real macOS."""
    script = ROOT/"exported-migrate.sh"
    script.unlink(missing_ok=True)
    command(*CLI, "plan", "--fast", "--skip-formula", "tree",
            "--save-script", script, "--json", OUT/"excluded-plan.json")
    data = json.loads((OUT/"excluded-plan.json").read_text())
    plan = data["plan"]
    check(plan["explicit_exclusions"]["--skip-formula"] == ["tree"], "Exclusion not recorded")
    reinstall = next(s for s in plan["automated_steps"] if s["id"] == "reinstall_homebrew_packages")
    check("tree" not in reinstall["details"]["install_formulae"] and "jq" in reinstall["details"]["install_formulae"],
          "tree was not excluded from install_formulae")
    command("/bin/bash", "-n", script)
    command("/bin/bash", script, "--dry-run")
    check(snapshot() == before_hashes, "Exported Bash script --dry-run modified fixture")


def plugin_full_lifecycle():
    """Exercise real CLI apply -> rollback list -> verify -> restore -> rollback delete on an older user plugin."""
    from goodbye_rosetta.audit import run_full_audit
    from goodbye_rosetta.planner import build_migration_plan
    from goodbye_rosetta.executor import ApplyExecutor, Result
    from goodbye_rosetta.quarantine import fingerprint

    fw = Path.home()/"Library/Frameworks/MigrationBuddyLegacy.framework"
    qroot = ROOT/"plugin-quarantine"
    try:
        compile_bin("int main(void){return 0;}\n", fw/"MigrationBuddyLegacy", "x86_64")
        old_ts = int(dt.datetime(2015, 1, 1, tzinfo=dt.timezone.utc).timestamp())
        os.utime(fw/"MigrationBuddyLegacy", (old_ts, old_ts))
        os.utime(fw, (old_ts, old_ts))
        initial_hash = fingerprint(fw)

        aud = run_full_audit(include_system_profiler=False)
        plan = build_migration_plan(aud)
        cleanup_steps = [s for s in plan["automated_steps"] if s["id"] == "cleanup_leftovers"]
        check(len(cleanup_steps) == 1 and any(str(fw) == it["path"] for it in cleanup_steps[0]["details"]["items"]),
              f"Legacy framework not offered for optional cleanup: {cleanup_steps}")

        # Execute ONLY cleanup_leftovers in an isolated quarantine root
        mini_plan = dict(plan, automated_steps=cleanup_steps)
        exe = ApplyExecutor(quarantine_root=qroot, use_color=False)
        exe._confirm = lambda prompt: str(fw) in prompt
        check(exe.execute(mini_plan) == 0, "Plugin quarantine apply failed")
        check(exe.results["cleanup_leftovers"] == Result.SUCCESS and not fw.exists(),
              "Plugin was not quarantined")
        sid = exe.quarantine.session_id
        scope = ["--quarantine-dir", str(qroot), "--session", sid]

        command(*CLI, "rollback", "list", "--quarantine-dir", str(qroot))
        command(*CLI, "rollback", "verify", *scope)
        command(*CLI, "rollback", "--dry-run", *scope)
        command(*CLI, "rollback", *scope, input_text="y\n")
        check(fw.exists() and fingerprint(fw) == initial_hash, "Restored plugin hash mismatch")
        command(*CLI, "rollback", "verify", *scope)
        command(*CLI, "rollback", "delete", *scope, input_text="y\n")
        check(not (qroot/sid).exists(), "rollback delete did not remove quarantine session")
    finally:
        if fw.exists():
            shutil.rmtree(fw)


def shell_conflict_preservation():
    """Verify real rollback preserves later edits to ~/.zshrc and blocks delete until resolved."""
    from goodbye_rosetta.quarantine import QuarantineSession, atomic_write

    rc = Path.home()/".zshrc"
    orig_bytes = rc.read_bytes()
    qroot = ROOT/"shell-conflict-q"
    try:
        migrated = orig_bytes + b"\n# goodbye-rosetta test marker\n"
        later_edit = migrated + b"# user later edit that must never be lost\n"
        session = QuarantineSession(root=qroot)
        with session.applying():
            session.record_shell_change(rc, migrated)
            atomic_write(rc, migrated, rc)
            session.record_step("update_shell_configs", "success")

        # Simulate user editing ~/.zshrc after apply
        atomic_write(rc, later_edit, rc)
        scope = ["--quarantine-dir", str(qroot), "--session", session.session_id]

        # Rollback MUST fail (conflict) AND preserve later_edit
        code = command(*CLI, "rollback", *scope, ok=(1,), input_text="y\n")
        check(code == 1 and rc.read_bytes() == later_edit, "Rollback overwrote later shell edit!")

        # rollback delete MUST refuse a conflicted session
        del_code = command(*CLI, "rollback", "delete", *scope, ok=(1,), input_text="y\n")
        check(del_code == 1 and session.session_dir.exists(), "rollback delete purged conflicted session!")

        # User resolves conflict -> rollback succeeds -> rollback delete succeeds
        atomic_write(rc, migrated, rc)
        command(*CLI, "rollback", *scope, input_text="y\n")
        check(rc.read_bytes() == orig_bytes, "Resolved shell rollback did not restore original ~/.zshrc")
        command(*CLI, "rollback", "delete", *scope, input_text="y\n")
        check(not session.session_dir.exists(), "rollback delete failed after clean restore")
    finally:
        if rc.read_bytes() != orig_bytes:
            atomic_write(rc, orig_bytes, rc)


def brew_services_check():
    """Verify Intel brew services JSON output parses cleanly with ApplyExecutor._services on macOS."""
    from goodbye_rosetta.executor import ApplyExecutor
    raw = subprocess.check_output([str(INTEL/"bin/brew"), "services", "list", "--json"], text=True, timeout=60)
    parsed = ApplyExecutor._services(raw)
    check(isinstance(parsed, list), "Expected list from brew services JSON parser")


def vagrant_full_lifecycle():
    """Exercise root-owned /opt/vagrant quarantine -> rollback -> restore -> --sudo-vagrant purge."""
    from unittest.mock import patch
    from goodbye_rosetta.audit import run_full_audit
    from goodbye_rosetta.planner import build_migration_plan
    from goodbye_rosetta.executor import ApplyExecutor, Result
    from goodbye_rosetta.quarantine import fingerprint

    vroot = Path("/opt/vagrant")
    vlink = Path("/usr/local/bin/vagrant")
    check(not os.path.lexists(vroot) and not os.path.lexists(vlink), "Unexpected pre-existing Vagrant")
    qroot = ROOT / "vagrant-quarantine"
    tmp_bin = ROOT / "vagrant_x86_64"
    try:
        compile_bin("int main(void){return 0;}\n", tmp_bin, "x86_64")
        command("/usr/bin/sudo", "-n", "/bin/mkdir", "-p", vroot / "bin")
        command("/usr/bin/sudo", "-n", "/bin/cp", tmp_bin, vroot / "bin/vagrant")
        command("/usr/bin/sudo", "-n", "/bin/chmod", "0755", vroot / "bin/vagrant")
        command("/usr/bin/sudo", "-n", "/usr/sbin/chown", "-R", "root:wheel", vroot)
        vlink.symlink_to(vroot / "bin/vagrant")
        initial_root_hash = fingerprint(vroot)
        initial_link_hash = fingerprint(vlink)

        aud = run_full_audit(include_system_profiler=False)
        plan = build_migration_plan(aud)
        vsteps = [s for s in plan["automated_steps"] if s["id"] == "migrate_vagrant"]
        check(len(vsteps) == 1, f"Intel Vagrant not detected in automated_steps: {plan['automated_steps']}")
        mini_plan = dict(plan, automated_steps=vsteps)

        # Pass 1: Quarantine -> verify -> restore -> verify -> rollback delete (restored)
        exe = ApplyExecutor(quarantine_root=qroot, use_color=False)
        exe._confirm = lambda prompt: "/opt/vagrant" in prompt
        with patch("builtins.input", return_value="2"):
            check(exe.execute(mini_plan) == 0, "Vagrant quarantine failed")
        check(exe.results["migrate_vagrant"] == Result.SUCCESS
              and not os.path.lexists(vroot) and not os.path.lexists(vlink),
              "Vagrant was not quarantined")
        sid = exe.quarantine.session_id
        scope = ["--quarantine-dir", str(qroot), "--session", sid]
        command(*CLI, "rollback", "verify", *scope)
        command(*CLI, "rollback", "--dry-run", *scope)
        command(*CLI, "rollback", *scope, input_text="y\n")
        check(fingerprint(vroot) == initial_root_hash and fingerprint(vlink) == initial_link_hash,
              "Restored Vagrant hash mismatch")
        command(*CLI, "rollback", "verify", *scope)
        command(*CLI, "rollback", "delete", *scope, input_text="y\n")
        check(not (qroot / sid).exists(), "Failed to delete restored Vagrant session")

        # Pass 2: Quarantine active session -> delete without --sudo-vagrant refuses -> --sudo-vagrant succeeds
        aud2 = run_full_audit(include_system_profiler=False)
        plan2 = build_migration_plan(aud2)
        mini_plan2 = dict(plan2, automated_steps=[s for s in plan2["automated_steps"] if s["id"] == "migrate_vagrant"])
        exe2 = ApplyExecutor(quarantine_root=qroot, use_color=False)
        exe2._confirm = lambda prompt: "/opt/vagrant" in prompt
        with patch("builtins.input", return_value="2"):
            check(exe2.execute(mini_plan2) == 0, "Second Vagrant quarantine failed")
        sid2 = exe2.quarantine.session_id
        scope2 = ["--quarantine-dir", str(qroot), "--session", sid2]
        rc_no_sudo = command(*CLI, "rollback", "delete", *scope2, ok=(1,), input_text="y\n")
        check(rc_no_sudo == 1 and (qroot / sid2).exists(),
              "rollback delete should refuse root-owned Vagrant without --sudo-vagrant")
        command(*CLI, "rollback", "delete", "--sudo-vagrant", *scope2, input_text="y\ny\n")
        check(not (qroot / sid2).exists(), "rollback delete --sudo-vagrant failed to remove Vagrant quarantine")
    finally:
        vlink.unlink(missing_ok=True)
        if os.path.lexists(vroot):
            command("/usr/bin/sudo", "-n", "/bin/rm", "-rf", vroot)


def active_git_quarantine_purge(restored_sessions):
    """Verify rollback delete removes restored brew sessions AND active sessions with 0444 git packfiles."""
    from goodbye_rosetta.quarantine import QuarantineSession

    # 1. Permanently clean up the restored Homebrew & shell sessions from Stage 7
    for session in restored_sessions:
        scope = ["--quarantine-dir", str(session.root), "--session", session.session_id]
        command(*CLI, "rollback", "delete", *scope, input_text="y\n")
        check(not session.session_dir.exists(), f"Failed to delete restored session {session.session_id}")

    # 2. Quarantine an active tree containing a packed Git repo (0444 pack/idx files) and purge without sudo
    repo = ROOT / "git-pack-payload"
    repo.mkdir()
    command("git", "-C", repo, "init", "-q")
    command("git", "-C", repo, "config", "user.email", "lab@example.com")
    command("git", "-C", repo, "config", "user.name", "Lab")
    (repo / "README.md").write_text("packed object test\n")
    command("git", "-C", repo, "add", "README.md")
    command("git", "-C", repo, "commit", "-q", "-m", "init")
    command("git", "-C", repo, "gc", "--aggressive", "--quiet")
    packs = list((repo / ".git/objects/pack").glob("*.pack"))
    check(bool(packs), "Expected git packfile with read-only permissions")

    qroot = ROOT / "git-purge-q"
    session = QuarantineSession(root=qroot)
    with session.applying():
        session.quarantine_path(repo, reason="active git repo with 0444 packfiles")
    scope = ["--quarantine-dir", str(qroot), "--session", session.session_id]
    command(*CLI, "rollback", "verify", *scope)
    command(*CLI, "rollback", "delete", *scope, input_text="y\n")
    check(not session.session_dir.exists(), "Active quarantine with 0444 git packfiles failed to delete")


def local_data_dir_protection():
    """Verify /usr/local/var/mysql & future postgresql@18 trigger warnings and stay excluded from quarantine."""
    from goodbye_rosetta.quarantine import QuarantineSession, INTEL_BREW_DIRS, INTEL_BREW_SYMLINK_PARENTS

    mysql_dir = INTEL / "var/mysql"
    pg18_dir = INTEL / "var/postgresql@18"
    check(not os.path.lexists(mysql_dir) and not os.path.lexists(pg18_dir),
          "Unexpected pre-existing local DB dirs")
    try:
        mysql_dir.mkdir(parents=True)
        (mysql_dir / "ibdata1").write_bytes(b"synthetic mysql table\n")
        pg18_dir.mkdir(parents=True)
        (pg18_dir / "PG_VERSION").write_text("18\n")
        command(*CLI, "plan", "--fast", "--json", OUT / "mysql-warning.json")
        data = json.loads((OUT / "mysql-warning.json").read_text())
        detected = set(data["audit"]["homebrew"]["intel_data_dirs"])
        check({"/usr/local/var/mysql", "/usr/local/var/postgresql@18"}.issubset(detected),
              f"Missing expected DB dirs in intel_data_dirs: {detected}")
        retire_step = next(s for s in data["plan"]["automated_steps"] if s["id"] == "uninstall_intel_homebrew")
        check({"/usr/local/var/mysql", "/usr/local/var/postgresql@18"}.issubset(set(retire_step["details"]["data_dirs"]))
              and "WARNING: local data dir(s) detected" in retire_step["summary"],
              "Missing database backup warning in uninstall_intel_homebrew step")
        session = QuarantineSession(root=ROOT / "data-dir-check", dry_run=True)
        links, dirs = session._intel_paths(INTEL_BREW_DIRS, INTEL_BREW_SYMLINK_PARENTS)
        for db_dir in (mysql_dir, pg18_dir):
            check(all(db_dir != p and db_dir not in p.parents for p in links + dirs),
                  f"{db_dir} was unexpectedly included in Intel Homebrew quarantine paths!")
    finally:
        for db_dir in (mysql_dir, pg18_dir):
            if db_dir.exists():
                shutil.rmtree(db_dir)


def cleanup_review_drill():
    """Exercise a real Intel bundle entirely inside this run's private work directory."""
    from unittest.mock import patch
    from goodbye_rosetta.audit import inspect_app_bundle
    from goodbye_rosetta.cleanup import CleanupExecutor, build_cleanup_plan
    from goodbye_rosetta.quarantine import fingerprint

    app = ROOT / "apps/Review.app"
    binary = app / "Contents/MacOS/Review"
    compile_bin("int main(void){return 0;}\n", binary, "x86_64")
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps(dict(
        CFBundleName="Review", CFBundleExecutable="Review", CFBundleIdentifier="test.lab.review")))
    alias = ROOT / "alias"
    alias.symlink_to(app.parent)
    qroot = ROOT / "review-quarantine"

    def plan():
        apps = [inspect_app_bundle(path) for path in (alias / app.name, app)]
        check(all(a["status"] == "intel_only" for a in apps), "Missed Intel fixture")
        result = build_cleanup_plan({"applications": {"primary_apps": apps}}, qroot)
        check([i["path"] for i in result["protected"]] == [str(alias / app.name)]
              and [i["path"] for i in result["quarantinable"]] == [str(app)],
              "Did not distinguish the alias from the real app")
        return result

    stale = plan()
    compile_bin("int main(void){return 1;}\n", binary, "x86_64")
    expected = fingerprint(app)
    check(expected != stale["quarantinable"][0]["sha256"], "Fixture did not change")
    with patch("builtins.input", side_effect=["y", "y"]):
        check(CleanupExecutor(quarantine_root=qroot).execute(stale) == 1
              and not qroot.exists() and fingerprint(app) == expected,
              "Stale approval caused changes")

    executor = CleanupExecutor(quarantine_root=qroot)
    with patch("builtins.input", side_effect=["y", "y"]):
        check(executor.execute(plan()) == 0 and not app.exists(), "Fresh approval failed")
    scope = ["--quarantine-dir", qroot, "--session", executor.quarantine.session_id]
    command(*CLI, "rollback", "verify", *scope)
    command(*CLI, "rollback", *scope, input_text="y\n")
    check(fingerprint(app) == expected, "Restored app hash mismatch")
    command(*CLI, "rollback", "verify", *scope)
    command(*CLI, "rollback", "delete", *scope, input_text="y\n")
    check(not executor.quarantine.session_dir.exists(), "Session still present")


def cleanup_full_lifecycle():
    """Exercise `goodbye-rosetta cleanup` (dry-run, zero-sudo quarantine, Finder-reveal routing, rollback & delete)."""
    from goodbye_rosetta.quarantine import fingerprint

    fake_conda = Path.home() / "anaconda2"
    fake_root_conda = Path("/opt/anaconda3")
    qroot = ROOT / "cleanup-quarantine"
    check(not os.path.lexists(fake_conda) and not os.path.lexists(fake_root_conda),
          "Unexpected pre-existing conda dirs on lab guest")
    try:
        # 1. User-owned Intel runtime (with nested app stub that must deduplicate)
        compile_bin("int main(void){return 0;}\n", fake_conda / "bin/python", "x86_64")
        compile_bin("int main(void){return 0;}\n",
                    fake_conda / "bin/Assistant.app/Contents/MacOS/Assistant", "x86_64")
        (fake_conda / "bin/Assistant.app/Contents/Info.plist").write_bytes(plistlib.dumps(dict(
            CFBundleExecutable="Assistant", CFBundleName="Assistant", CFBundleIdentifier="test.lab.assistant")))
        conda_hash = fingerprint(fake_conda)

        # 2. Root-owned /opt/anaconda3 (must route to Finder-reveal only, NEVER quarantined with sudo)
        tmp_py = ROOT / "root_conda_python_x86_64"
        compile_bin("int main(void){return 0;}\n", tmp_py, "x86_64")
        command("/usr/bin/sudo", "-n", "/bin/mkdir", "-p", fake_root_conda / "bin")
        command("/usr/bin/sudo", "-n", "/bin/cp", tmp_py, fake_root_conda / "bin/python")
        command("/usr/bin/sudo", "-n", "/usr/sbin/chown", "-R", "root:wheel", fake_root_conda)

        # Dry-run must exit 0 and leave everything untouched
        command(*CLI, "cleanup", "--fast", "--dry-run", "--no-color", "--quarantine-dir", qroot)
        check(fake_conda.exists() and fake_root_conda.exists() and not qroot.exists(),
              "cleanup --dry-run modified disk or created quarantine dir")

        # Interactive cleanup: start=y, select ~/anaconda2=y, select MigrationBuddyFixture=n,
        # confirm batch=y, reveal /opt/anaconda3 in Finder=n
        command(*CLI, "cleanup", "--fast", "--no-color", "--quarantine-dir", qroot,
                input_text="y\ny\nn\ny\nn\n")
        check(not fake_conda.exists(), "~/anaconda2 was not quarantined by cleanup")
        check(fake_root_conda.exists(), "Root-owned /opt/anaconda3 should NEVER be quarantined by cleanup")
        check((Path.home() / "Applications/MigrationBuddyFixture.app").exists(),
              "Declined MigrationBuddyFixture.app was unexpectedly removed")

        sessions = sorted(p.name for p in qroot.iterdir() if p.is_dir())
        check(len(sessions) == 1, f"Expected 1 cleanup quarantine session, got {sessions}")
        scope = ["--quarantine-dir", str(qroot), "--session", sessions[0]]
        command(*CLI, "rollback", "verify", *scope)
        command(*CLI, "rollback", *scope, input_text="y\n")
        check(fake_conda.exists() and fingerprint(fake_conda) == conda_hash,
              "Restored ~/anaconda2 hash mismatch")
        command(*CLI, "rollback", "verify", *scope)
        command(*CLI, "rollback", "delete", *scope, input_text="y\n")
        check(not (qroot / sessions[0]).exists(), "Failed to delete cleanup quarantine session")
    finally:
        if fake_conda.exists():
            shutil.rmtree(fake_conda)
        if os.path.lexists(fake_root_conda):
            command("/usr/bin/sudo", "-n", "/bin/rm", "-rf", fake_root_conda)


def suite():
    mode = os.environ["LAB_MODE"]
    command("sw_vers")
    command("uname","-m")
    command(PY,"-B","-m","unittest","discover","-s","tests","-v")
    checkpoint("isolated regression suite","PASS")
    command(*CLI,"plan","--json",OUT/"clean.json","--redact-home")
    if mode=="smoke":
        return
    check(mode in ("cleanup","migration","battery"),"Unknown suite: "+mode)
    recovery_drill()
    checkpoint("Large tree, conflict refusal, retry and repeated restore","PASS")
    if mode == "cleanup":
        cleanup_review_drill()
        checkpoint("Intel app alias, stale approval, quarantine, restore and purge", "PASS")
        return
    fixture()
    command(*CLI,"plan","--json",OUT/"baseline.json","--redact-home")
    apps = json.loads((OUT/"baseline.json").read_text())["audit"]["applications"]["primary_apps"]
    check(any(a["name"]=="MigrationBuddyFixture" and a["status"]=="intel_only" for a in apps),
          "Missed the real x86_64 app")
    before = snapshot()
    (OUT/"before-hashes.json").write_text(json.dumps(before,indent=2))
    checkpoint("Intel Homebrew and x86 app baseline","PASS")
    command(*CLI,"apply","--dry-run","--quarantine-dir",ROOT/"preview")
    check(snapshot()==before and not (ROOT/"preview").exists(),"Preview changed the fixture")
    checkpoint("dry run invariants","PASS")
    first = run_stage(False)
    native_check()
    check((INTEL/"bin/brew").exists(),"Premature retirement")
    checkpoint("side-by-side install and fresh login shell","PASS")
    second = run_stage(True)
    native_check()
    check(not os.path.lexists(INTEL/"share/mb-fixture/nested/jq") and
          (INTEL/"var/mb-lab-record").read_bytes()==b"synthetic data\n","Wrong cleanup scope")
    rc = command(*CLI,"verify","--baseline",OUT/"baseline.json","--json",OUT/"after.json",ok=(0,2))
    diff = json.loads((OUT/"after.json").read_text())
    check(diff["categories"].get("Intel Homebrew",{}).get("resolved"), "Homebrew was not verified resolved")
    checkpoint("staged quarantine and verification","UNKNOWN" if rc else "PASS")
    from goodbye_rosetta.quarantine import restore_quarantine_session
    for session in (second,first):
        scope = ["--quarantine-dir",session.root,"--session",session.session_id]
        command(*CLI,"rollback","verify",*scope)
        command(*CLI,"rollback","--dry-run",*scope)
        code,logs = restore_quarantine_session(session.manifest,root=session.root)
        print(*logs,sep="\n")
        check(code==0,"Restore failed")
        command(*CLI,"rollback","verify",*scope)
    after = snapshot()
    (OUT/"restored-hashes.json").write_text(json.dumps(after,indent=2))
    check(before==after,"Restoration hash mismatch")
    command("arch","-x86_64",INTEL/"bin/jq","-en","1+1==2")
    checkpoint("reverse-order recovery and byte comparison","PASS")
    check(rc==0,"Verification had unknowns. Inspect after.json before claiming success.")

    if mode == "battery":
        detection_matrix()
        checkpoint("Universal+Intel helper, forced Rosetta, LaunchAgent & live P_TRANSLATED","PASS")
        aged_homebrew_edge_cases()
        checkpoint("aged Homebrew untapped Cellar handling","PASS")
        export_and_exclusions(before)
        checkpoint("exported Bash launcher --dry-run & --skip-formula","PASS")
        plugin_full_lifecycle()
        checkpoint("user plugin apply -> rollback verify -> restore -> rollback delete","PASS")
        shell_conflict_preservation()
        checkpoint("shell conflict preservation & purge refusal","PASS")
        brew_services_check()
        checkpoint("Intel brew services JSON compatibility","PASS")
        vagrant_full_lifecycle()
        checkpoint("root-owned /opt/vagrant quarantine, rollback & --sudo-vagrant purge","PASS")
        active_git_quarantine_purge((second, first))
        checkpoint("rollback delete on restored brew & active 0444 git-pack quarantines","PASS")
        local_data_dir_protection()
        checkpoint("/usr/local/var/mysql backup warning & quarantine exclusion","PASS")
        cleanup_full_lifecycle()
        checkpoint("guided cleanup --dry-run, zero-sudo quarantine, rollback & delete","PASS")


def main():
    global OUT, AWS, history, started
    validate_guest()
    lock = (Path.home()/".mb-lab-lock").open("a")
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    os.environ.update(NONINTERACTIVE="1",HOMEBREW_NO_AUTO_UPDATE="1",HOMEBREW_NO_INSTALL_CLEANUP="1",
                      AWS_PAGER="",AWS_MAX_ATTEMPTS="5")
    AWS = str(Path(shutil.which("aws")).resolve(strict=True))
    check("/usr/local/Cellar/" not in AWS,"Need AWS CLI independent of Intel brew")
    sys.path.insert(0,str(ROOT/"src"))
    OUT = ROOT/"results"
    OUT.mkdir(mode=0o700)
    history,started = [],time.monotonic()
    with (OUT/"test.log").open("w") as log:
        os.dup2(log.fileno(),1)
        os.dup2(log.fileno(),2)
        try:
            checkpoint("connected","RUNNING")
            suite()
        except Exception:
            traceback.print_exc()
            checkpoint("suite","FAIL")
            raise
        checkpoint("suite","PASS")


if __name__=="__main__":
    main()
