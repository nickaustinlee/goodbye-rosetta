"""Explicit operator commands. No allocation during import, synthesis, status or testing."""
import argparse
import datetime as dt
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import time
import zipfile

from pricing import hourly, MODELS

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL = "mac2"
TAG = "MigrationBuddyRun"
STACK = "MigrationBuddyLab"


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bundle(dest):
    files = [ROOT / "goodbye-rosetta"]
    for area, pattern in (("src/goodbye_rosetta", "*.py"), ("tests", "test_*.py"),
                          ("integration-tests", "*.py"), ("integration-tests", "*.sh")):
        files.extend(sorted((ROOT / area).glob(pattern)))
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for path in files:
            require(path.resolve() == path and path.is_file(), "Unexpected source symlink")
            z.write(path, path.relative_to(ROOT))
    return digest(dest)


def launch_args(outputs, image, host):
    run = outputs["RunId"]
    instance_type = outputs["InstanceType"]
    tags = [{"ResourceType": kind, "Tags": [{"Key": TAG, "Value": run}]}
            for kind in ("instance", "volume", "network-interface")]
    return dict(ImageId=image["ImageId"], InstanceType=instance_type, ClientToken=run,
                MinCount=1, MaxCount=1, Placement=dict(Tenancy="host", HostId=host),
                MetadataOptions=dict(HttpTokens="required", HttpEndpoint="enabled"),
                IamInstanceProfile=dict(Name=outputs["ProfileName"]),
                NetworkInterfaces=[dict(SubnetId=outputs["Subnet"], Groups=[outputs["Group"]],
                                        DeviceIndex=0, AssociatePublicIpAddress=True, DeleteOnTermination=True)],
                BlockDeviceMappings=[dict(DeviceName=image["RootDeviceName"], Ebs=dict(
                    VolumeSize=200, VolumeType="gp3", Encrypted=True, DeleteOnTermination=True))],
                TagSpecifications=tags)


class Lab:
    def __init__(self, region):
        self.region = region
        self.account = self.aws("sts", "get-caller-identity")["Account"]
        stack = self.aws("cloudformation", "describe-stacks", "--stack-name", STACK)["Stacks"][0]
        self.out = {x["OutputKey"]: x["OutputValue"] for x in stack["Outputs"]}
        self.run = self.out["RunId"]
        self.bucket = self.out["Bucket"]
        self.model = self.out["HostModelName"]
        self.instance_type = self.out["InstanceType"]
        self.stack = stack
        require(self.run == stack["StackId"].split("/")[-1], "Wrong run ID")
        require(self.model in MODELS and self.instance_type == self.model + ".metal",
                f"Unsupported stack model: {self.model} / {self.instance_type}")

    def aws(self, *args):
        raw = subprocess.check_output(["aws", "--region", self.region, "--no-cli-pager",
                                       "--output", "json", *args], timeout=120)
        return json.loads(raw) if raw.strip() else {}

    def get(self, key, dest):
        self.aws("s3api", "get-object", "--bucket", self.bucket, "--key", key, str(dest))

    def status(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "status"
            self.get("guard/status.json", path)
            data = json.loads(path.read_bytes())
            require(data["run"] == self.run, "Stale status")
            return data

    def progress(self):
        state = self.status()
        print(json.dumps(state, indent=2))
        keys = self.aws("s3api","list-objects-v2","--bucket", self.bucket,"--prefix","results/")
        manifests = sorted(o["Key"] for o in keys.get("Contents", []) if o["Key"].endswith("/manifest.json"))
        if manifests:
            with tempfile.TemporaryDirectory() as work:
                path = Path(work) / "manifest"
                self.get(manifests[-1], path)
                data = json.loads(path.read_bytes())
                print("Last uploaded checkpoint:", data["suite"], data["stage"], data["status"])
        else:
            print("No completed uploads yet.")
        if state.get("host") and state["phase"] not in ("complete","leftovers"):
            reservations = self.aws("ec2","describe-instances","--filters",f"Name=tag:{TAG},Values={self.run}",
                                    "Name=instance-state-name,Values=running")["Reservations"]
            for r in reservations:
                for i in r["Instances"]:
                    iid = i["InstanceId"]
                    online = self.aws("ssm","describe-instance-information","--filters","Key=InstanceIds,Values="+iid)
                    print(iid,"SSM", [x["PingStatus"] for x in online["InstanceInformationList"]])
                    for cmd in self.aws("ssm","list-commands","--instance-id",iid)["Commands"][:3]:
                        print("Command",cmd["CommandId"],cmd["Status"])

    def health(self, phase):
        info = self.status()
        age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(info["checked"])
        require(0 <= age.total_seconds() < 150 and info["phase"] == phase,
                f"Require fresh watchdog phase {phase}. Got {info}")
        return info

    def preflight(self, ami):
        s = self.stack
        require(s.get("EnableTerminationProtection") and s["StackStatus"] in ("CREATE_COMPLETE","UPDATE_COMPLETE"),
                "Require a protected, stable safety stack")
        o = self.out
        timer = self.aws("scheduler","get-schedule","--name",o["Timer"])
        require(timer["State"] == "ENABLED" and timer["ScheduleExpression"] == "rate(1 minute)"
                and timer["Target"]["Arn"] == o["WatchdogArn"], "Invalid timer")
        subscribers = self.aws("sns","list-subscriptions-by-topic","--topic-arn",o["Topic"])["Subscriptions"]
        require(any(x["Protocol"] == "email" and x["SubscriptionArn"].startswith("arn:")
                    for x in subscribers), "Confirm the alert email subscription first")
        quota = self.aws("service-quotas","get-service-quota","--service-code","ec2",
                         "--quota-code",MODELS[self.model])["Quota"]["Value"]
        hosts = self.aws("ec2","describe-hosts","--filter","Name=state,Values=available,pending,under-assessment,configuring")["Hosts"]
        require(sum(h["HostProperties"].get("InstanceType") == self.instance_type for h in hosts) < quota,
                "No free quota")
        require(self.aws("ec2","describe-instance-type-offerings","--location-type","availability-zone",
                         "--filters","Name=instance-type,Values="+self.instance_type,
                         "Name=location,Values="+o["ZoneName"])["InstanceTypeOfferings"], "Unsupported zone")
        images = self.aws("ec2","describe-images","--owners","amazon","--image-ids",ami,
                          "--filters","Name=architecture,Values=arm64_mac","Name=state,Values=available")["Images"]
        require(len(images) == 1 and images[0]["Name"].startswith("amzn-ec2-macos-"), "Invalid Apple AMI")
        price = hourly(self.region, self.model)
        print(self.region, o["ZoneName"], self.instance_type, images[0]["Name"], f"USD {price*24:.2f} host minimum")
        self.health("ready")
        return images[0], price

    def rent(self, args):
        image, price = self.preflight(args.ami)
        require(args.account == self.account and price*24 <= args.max_host_usd,
                "Wrong account or 24-hour host price exceeds approved limit")
        o = self.out
        # Atomic and permanent for this stack. Even an ambiguous network failure
        # should lead to investigation, never another automatic allocation.
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "lab.zip"
            sha = bundle(path)
            self.aws("s3api","put-object","--bucket",self.bucket,"--key","input/lab.zip",
                     "--if-none-match","*","--body",str(path),"--metadata","sha256="+sha)
        self.health("ready")
        host = self.aws("ec2","allocate-hosts","--availability-zone",o["ZoneName"],
                        "--instance-type",self.instance_type,"--quantity","1","--auto-placement","off",
                        "--client-token",self.run,"--tag-specifications",
                        json.dumps([{"ResourceType":"dedicated-host","Tags":[{"Key":TAG,"Value":self.run}]}]))["HostIds"][0]
        print("Allocated", host, "The independent watchdog remains responsible for release.", flush=True)
        for _ in range(60):
            h = self.aws("ec2","describe-hosts","--host-ids",host)["Hosts"][0]
            if h["State"] == "available" and self.status().get("host") == host:
                break
            time.sleep(15)
        else:
            raise RuntimeError("Host not ready or watchdog has not acknowledged ownership. Check status.")
        self.health("testing")
        instance = self.aws("ec2","run-instances","--cli-input-json",
                            json.dumps(launch_args(o,image,host)))["Instances"][0]
        print("Instance",instance["InstanceId"],"Wait for SSM Online, then run the separate test command.")

    def test(self, mode, refresh=False):
        status = self.health("testing")
        require(status["age"] < 19*3600, "Insufficient time for a four-hour run")
        items = self.aws("ec2","describe-instances","--filters",f"Name=tag:{TAG},Values={self.run}",
                         "Name=instance-state-name,Values=running")["Reservations"]
        guests = [i for r in items for i in r["Instances"]]
        require(len(guests)==1 and guests[0]["Placement"]["HostId"] == status["host"]
                and guests[0]["InstanceType"] == self.instance_type, "Expected exactly one lab Mac")
        iid = guests[0]["InstanceId"]
        online = self.aws("ssm","describe-instance-information","--filters","Key=InstanceIds,Values="+iid)
        require(any(x["InstanceId"]==iid and x["PingStatus"]=="Online"
                    for x in online["InstanceInformationList"]), "Wait for SSM Online")
        key = "input/lab.zip"
        if refresh:
            with tempfile.TemporaryDirectory() as work:
                path = Path(work)/"revision.zip"
                sha = bundle(path)
                key = f"input/revisions/{sha}.zip"
                self.aws("s3api","put-object","--bucket",self.bucket,"--key",key,
                         "--body",str(path),"--metadata","sha256="+sha)
        else:
            sha = self.aws("s3api","head-object","--bucket",self.bucket,"--key",key)["Metadata"]["sha256"]
        print("Testing", key, sha)
        script = remote(self.bucket,self.region,self.run,iid,self.instance_type,sha,mode,key)
        cmd = self.aws("ssm","send-command","--instance-ids",iid,"--document-name","AWS-RunShellScript",
                       "--timeout-seconds","600","--parameters",
                       json.dumps({"commands":[script],"executionTimeout":["14400"]}))
        cid = cmd["Command"]["CommandId"]
        print("SSM command",cid,"instance",iid,flush=True)
        return cid, iid

    def wait_online(self, timeout_minutes=30, poll_seconds=20):
        deadline = time.monotonic() + timeout_minutes * 60
        while True:
            state = self.status()
            if state.get("phase") == "testing" and state.get("host"):
                items = self.aws("ec2","describe-instances","--filters",f"Name=tag:{TAG},Values={self.run}",
                                 "Name=instance-state-name,Values=running")["Reservations"]
                guests = [i for r in items for i in r["Instances"]]
                if len(guests) == 1 and guests[0]["Placement"]["HostId"] == state["host"]:
                    iid = guests[0]["InstanceId"]
                    online = self.aws("ssm","describe-instance-information","--filters","Key=InstanceIds,Values="+iid)
                    if any(x["InstanceId"] == iid and x["PingStatus"] == "Online"
                           for x in online["InstanceInformationList"]):
                        print("SSM Online:", iid, flush=True)
                        return iid
            if time.monotonic() >= deadline:
                raise RuntimeError("Timed out waiting for EC2 Mac instance SSM Online.")
            print("Waiting for instance & SSM Online...", flush=True)
            time.sleep(poll_seconds)

    def wait_command(self, cid, iid, poll_seconds=20):
        last_status = None
        last_cp = None
        while True:
            try:
                inv = self.aws("ssm","get-command-invocation","--command-id",cid,"--instance-id",iid)
                st = inv["Status"]
            except subprocess.CalledProcessError:
                st = "Pending"
            keys = self.aws("s3api","list-objects-v2","--bucket",self.bucket,"--prefix","results/")
            manifests = sorted(o["Key"] for o in keys.get("Contents", []) if o["Key"].endswith("/manifest.json"))
            cp = manifests[-1] if manifests else None
            if st != last_status or cp != last_cp:
                cp_note = ""
                if cp and cp != last_cp:
                    with tempfile.TemporaryDirectory() as work:
                        p = Path(work) / "manifest"
                        self.get(cp, p)
                        m = json.loads(p.read_bytes())
                        cp_note = f" | checkpoint: {m['suite']} / {m['stage']} -> {m['status']}"
                print(f"[{dt.datetime.now().strftime('%H:%M:%S')}] SSM {cid}: {st}{cp_note}", flush=True)
                last_status, last_cp = st, cp
            if st in ("Success", "Failed", "TimedOut", "Cancelled", "Cancelling"):
                return st
            time.sleep(poll_seconds)

    def auto(self, collect_dir, refresh=False, skip_smoke=False, wait_minutes=30):
        self.wait_online(timeout_minutes=wait_minutes)
        if not skip_smoke:
            cid, iid = self.test("smoke", refresh=refresh)
            st = self.wait_command(cid, iid)
            require(st == "Success", f"Smoke suite failed with SSM status {st}")
        cid, iid = self.test("battery", refresh=refresh)
        st = self.wait_command(cid, iid)
        try:
            self.collect(collect_dir)
        finally:
            if st != "Success":
                raise RuntimeError(f"Battery suite ended with SSM status {st}; partial evidence collected in {collect_dir}")

    def collect(self, dest):
        dest.mkdir(mode=0o700, parents=True, exist_ok=False)
        (dest/"watchdog.json").write_text(json.dumps(self.status(),indent=2))
        objects = self.aws("s3api","list-objects-v2","--bucket",self.bucket,"--prefix","results/")
        keys = {x["Key"] for x in objects.get("Contents",[])}
        manifests = sorted(k for k in keys if k.endswith("/manifest.json"))
        require(manifests, "No checkpoints uploaded. Check the SSM command output.")
        for key in manifests:
            _, checkpoint, name = key.split("/")
            require(checkpoint.isascii() and checkpoint.isalnum(), "Invalid checkpoint")
            local = dest / checkpoint
            local.mkdir()
            self.get(key, local/name)
            data = json.loads((local/name).read_bytes())
            require(data["run"]==self.run and data["files"].get("report.md"), "Unexpected manifest")
            for filename, sha in data["files"].items():
                require(Path(filename).name == filename and filename not in ("","..","manifest.json"),
                        "Invalid filename")
                self.get(f"results/{checkpoint}/{filename}", local/filename)
                require(digest(local/filename)==sha, "Checksum failed: "+filename)
            print(checkpoint, data["suite"], data["status"], local/"report.md")
        require(data["stage"]=="suite" and data["status"]=="PASS",
                "Downloaded verified evidence. The latest suite has no final PASS.")


def remote(bucket, region, run, iid, instance_type, sha, mode, key):
    env = " ".join(k+"="+shlex.quote(v) for k,v in dict(LAB_BUCKET=bucket,AWS_DEFAULT_REGION=region,
             LAB_RUN=run,LAB_INSTANCE=iid,LAB_INSTANCE_TYPE=instance_type,LAB_SHA=sha,LAB_MODE=mode,LAB_OBJECT=key).items())
    return """set -eu
export PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export """ + env + """
token=$(curl -fsS -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token)
[ "$(curl -fsS -H "X-aws-ec2-metadata-token: $token" http://169.254.169.254/latest/meta-data/instance-id)" = "$LAB_INSTANCE" ]
work=$(mktemp -d /private/tmp/mb.XXXXXXXX)
cd "$work"
aws s3api get-object --bucket "$LAB_BUCKET" --key "$LAB_OBJECT" lab.zip
echo "$LAB_SHA  lab.zip" | shasum -a 256 -c -
unzip -q lab.zip
chown -R ec2-user:staff "$work"
exec /usr/bin/sudo -H -u ec2-user /usr/bin/env """ + env + """ PATH="$PATH" /usr/bin/python3 -B integration-tests/run.py
"""


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--region", default="us-east-1")
    sub = p.add_subparsers(dest="action",required=True)
    sub.add_parser("status")
    sub.add_parser("collect").add_argument("directory", type=Path)
    sub.add_parser("preflight").add_argument("--ami", required=True)
    rent = sub.add_parser("rent")
    rent.add_argument("--ami",required=True)
    rent.add_argument("--account",required=True)
    rent.add_argument("--max-host-usd",type=Decimal,required=True)
    rent.add_argument("--accept-24-hour-charge",required=True,action="store_true")
    test = sub.add_parser("test")
    test.add_argument("mode",choices=("smoke","cleanup","migration","battery"))
    test.add_argument("--refresh",action="store_true",help="Upload and test the current local source")
    test.add_argument("--accept-rosetta-license",action="store_true")
    auto = sub.add_parser("auto", help="Wait for SSM Online, run smoke + full battery, then collect verified results.")
    auto.add_argument("--collect-dir", type=Path, required=True, help="New local directory for downloaded results")
    auto.add_argument("--refresh", action="store_true", help="Upload and test the current local source")
    auto.add_argument("--skip-smoke", action="store_true", help="Jump directly to the full battery")
    auto.add_argument("--wait-minutes", type=int, default=30, help="Minutes to wait for SSM Online (default 30)")
    auto.add_argument("--accept-rosetta-license", action="store_true", required=True)
    args = p.parse_args()
    if args.action=="test" and args.mode in ("migration","battery") and not args.accept_rosetta_license:
        p.error("Migration/battery installs Rosetta. Explicit license acceptance required.")
    lab = Lab(args.region)
    if args.action=="status":
        lab.progress()
    elif args.action=="preflight":
        lab.preflight(args.ami)
    elif args.action=="rent":
        lab.rent(args)
    elif args.action=="test":
        lab.test(args.mode,args.refresh)
    elif args.action=="auto":
        lab.auto(args.collect_dir.resolve(), refresh=args.refresh,
                 skip_smoke=args.skip_smoke, wait_minutes=args.wait_minutes)
    elif args.action=="collect":
        lab.collect(args.directory.resolve())
