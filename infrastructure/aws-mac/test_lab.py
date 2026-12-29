"""Offline only. No boto3 imports, AWS requests, launches or guest execution."""
import datetime as dt
import json
import importlib.util
import sys
import os
import time
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

import lab
import pricing
from guard import watchdog as w

NOW = dt.datetime(2026, 1, 2, tzinfo=dt.timezone.utc)
RUN = "test-run"
ZONE = "us-east-1a"
TAGS = [{"Key":w.TAG,"Value":RUN}]


class Offline(unittest.TestCase):
    def setUp(self):
        block = patch("subprocess.Popen", side_effect=AssertionError("No subprocesses in offline tests"))
        block.start()
        self.addCleanup(block.stop)
        self.ec2 = Mock()
        self.instance_type = "mac2.metal"
        self.host = dict(HostId="h-1", AvailabilityZone=ZONE, Tags=TAGS,
                         HostProperties=dict(InstanceType=self.instance_type), State="available", Instances=[])
        self.guest = dict(InstanceId="i-1",Placement=dict(HostId="h-1"),Tags=TAGS,State=dict(Name="running"))
        self.ec2.describe_hosts.return_value = dict(Hosts=[self.host])
        self.guests = []
        self.ec2.get_paginator.return_value.paginate.return_value = [{"Reservations":[{"Instances":self.guests}]}]
        self.ec2.release_hosts.return_value={"Successful":["h-1"]}
        self.ec2.describe_volumes.return_value={"Volumes":[]}
        self.ec2.describe_addresses.return_value={"Addresses":[]}
        self.ec2.describe_network_interfaces.return_value={"NetworkInterfaces":[]}
        self.ec2.describe_snapshots.return_value={"Snapshots":[]}

    def tick(self, seconds, previous=None):
        self.host["AllocationTime"] = NOW - dt.timedelta(seconds=seconds)
        return w.reconcile(self.ec2, RUN, ZONE, NOW, previous or {}, instance_type=self.instance_type)

    def test_schedule(self):
        self.guests.append(self.guest)
        self.assertEqual(self.tick(82799)["phase"],"testing")
        self.assertEqual(self.tick(82800)["phase"],"warning")
        self.assertEqual(self.tick(84599)["phase"],"warning")
        self.ec2.terminate_instances.assert_not_called()
        self.assertEqual(self.tick(84600)["phase"],"terminating")
        self.ec2.terminate_instances.assert_called_once_with(InstanceIds=["i-1"])
        self.guests.clear()
        self.assertEqual(self.tick(86459)["phase"],"waiting")
        self.ec2.release_hosts.assert_not_called()
        pending = self.tick(86460)
        self.assertEqual(pending["phase"],"confirming")
        self.ec2.release_hosts.assert_called_once_with(HostIds=["h-1"])
        self.host.update(State="released",Tags=[])
        self.assertEqual(self.tick(86520,pending)["phase"],"complete")
        self.ec2.describe_hosts.assert_called_with(HostIds=["h-1"])
        self.ec2.release_hosts.assert_called_once()

    def test_never_launched_still_released_and_per_host_errors_retried(self):
        self.host["State"]="pending"
        self.ec2.release_hosts.side_effect=[{"Unsuccessful":[{"HostId":"h-1"}]}, {"Successful":["h-1"]}]
        with self.assertRaises(RuntimeError):
            self.tick(86460)
        self.host["State"]="available"
        self.assertEqual(self.tick(86520)["phase"],"confirming")
        self.assertEqual(self.ec2.release_hosts.call_count,2)

    def test_disappeared_is_not_success(self):
        self.host["Tags"]=[]
        self.assertEqual(self.tick(87000)["phase"],"ready")
        self.ec2.describe_hosts.assert_called_once_with(Filter=[{"Name":"tag-key","Values":[w.TAG]}])
        with self.assertRaises(RuntimeError):
            self.tick(87000, {"host":"h-1"})
        self.ec2.release_hosts.assert_not_called()

    def test_foreign_guest(self):
        self.guests.append(self.guest)
        for change in ({"Tags":[]},{"Placement":{"HostId":"foreign"},"Tags":TAGS}):
            self.guest.update(change)
            with self.assertRaises(RuntimeError):
                self.tick(87000)
        self.ec2.release_hosts.assert_not_called()
        self.ec2.terminate_instances.assert_not_called()

    def test_occupied_and_multiple(self):
        self.host["Instances"]=[{"InstanceId":"unknown"}]
        with self.assertRaises(RuntimeError):
            self.tick(87000)
        self.ec2.describe_hosts.return_value["Hosts"].append(self.host)
        with self.assertRaises(RuntimeError):
            self.tick(87000)
        self.ec2.release_hosts.assert_not_called()

    def test_leftovers(self):
        self.host["State"]="released"
        self.ec2.describe_volumes.return_value={"Volumes":[{"VolumeId":"vol-a"}]}
        result=self.tick(87000)
        self.assertEqual(result["remaining"],["vol-a"])
        self.assertEqual(result["phase"],"leftovers")
        self.ec2.delete_volume.assert_not_called()

    def runner(self):
        spec=importlib.util.spec_from_file_location("guest",lab.ROOT/"integration-tests"/"run.py")
        guest=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guest)
        return guest

    def test_disposable_tree_drill(self):
        guest=self.runner()
        with tempfile.TemporaryDirectory() as folder, patch.object(sys,"path",[str(lab.ROOT/"src")]+sys.path):
            guest.ROOT=Path(folder).resolve()
            guest.recovery_drill()

    def test_checkpoint_round_trip_and_incomplete_run(self):
        guest=self.runner()
        objects={}
        def upload(args,**kwargs):
            objects[args[args.index("--key")+1]]=Path(args[-1]).read_bytes()
        env={"LAB_RUN":RUN,"LAB_INSTANCE":"i-1","LAB_MODE":"smoke","LAB_BUCKET":"bucket","LAB_SHA":"build"}
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ,env), patch("subprocess.run",upload):
            guest.OUT=Path(folder)/"upload"
            guest.OUT.mkdir()
            guest.AWS="fake"
            guest.history,guest.started=[],time.monotonic()
            (guest.OUT/"test.log").write_text("test")
            guest.checkpoint("one","PASS")
            self.assertTrue(list(objects)[-1].endswith("/manifest.json"))
            obj=object.__new__(lab.Lab)
            obj.bucket="bucket"
            obj.run=RUN
            obj.status=lambda:{"phase":"complete"}
            obj.aws=lambda *args:{"Contents":[{"Key":k} for k in objects]}
            obj.get=lambda k,p:p.write_bytes(objects[k])
            with self.assertRaisesRegex(RuntimeError,"no final PASS"):
                obj.collect(Path(folder)/"partial")
            guest.checkpoint("suite","PASS")
            obj.collect(Path(folder)/"complete")

    def test_launch_spec_only(self):
        for model in ("mac2", "mac2-m2", "mac-m4", "mac-m4pro"):
            itype = model + ".metal"
            out=dict(RunId=RUN, HostModelName=model, InstanceType=itype, Group="sg", ProfileName="profile", Subnet="subnet")
            spec=lab.launch_args(out,dict(ImageId="ami",RootDeviceName="/dev/sda1"),"h-1")
            self.assertEqual(spec["InstanceType"], itype)
            self.assertEqual(spec["Placement"],{"HostId":"h-1","Tenancy":"host"})
            self.assertEqual(spec["MaxCount"],1)
            self.assertEqual(spec["MetadataOptions"]["HttpTokens"],"required")
            for resource in spec["TagSpecifications"]:
                self.assertEqual(resource["Tags"],TAGS)
            disk=spec["BlockDeviceMappings"][0]["Ebs"]
            self.assertTrue(disk["DeleteOnTermination"] and disk["Encrypted"])

    def test_watchdog_rejects_wrong_instance_type(self):
        self.host["HostProperties"]["InstanceType"] = "mac-m4pro.metal"
        with self.assertRaisesRegex(RuntimeError, "Host identity mismatch"):
            self.tick(100)
        self.instance_type = "mac-m4pro.metal"
        self.assertEqual(self.tick(100)["phase"], "testing")

    def test_stale_heartbeat_denied(self):
        obj=object.__new__(lab.Lab)
        obj.status=lambda:dict(phase="ready",checked="2000-01-01T00:00:00+00:00")
        with self.assertRaises(RuntimeError):
            obj.health("ready")

    def test_price_must_be_host(self):
        with patch.object(pricing,"read",return_value={"PriceList":[]}) as query:
            with self.assertRaises(ValueError):
                pricing.hourly("us-east-1","mac2")
            self.assertIn("Type=TERM_MATCH,Field=productFamily,Value=Dedicated Host",query.call_args.args)
            self.assertIn("Type=TERM_MATCH,Field=instanceType,Value=mac2",query.call_args.args)
        self.assertIn("mac2-m2", pricing.MODELS)

    def test_payload_allowlist(self):
        with tempfile.TemporaryDirectory() as folder:
            archive=Path(folder)/"lab.zip"
            lab.bundle(archive)
            with zipfile.ZipFile(archive) as z:
                self.assertIn("integration-tests/run.py",z.namelist())
                for name in z.namelist():
                    self.assertTrue(name=="migration-buddy" or name.endswith(".py"))
                    compile(z.read(name),name,"exec")

    def test_collector_verifies_downloads_and_final_status(self):
        obj=object.__new__(lab.Lab)
        obj.bucket="bucket"
        obj.run=RUN
        obj.status=lambda: {"phase":"testing"}
        obj.aws=Mock(return_value={"Contents":[{"Key":"results/a/manifest.json"}]})
        data={"run":RUN,"suite":"smoke","stage":"suite","status":"PASS",
              "files":{"report.md":lab.hashlib.sha256(b"report").hexdigest()}}
        obj.get=lambda k,p: p.write_bytes(b"report" if k.endswith(".md") else json.dumps(data).encode())
        with tempfile.TemporaryDirectory() as folder:
            obj.collect(Path(folder)/"success")
            data["status"]="FAIL"
            with self.assertRaisesRegex(RuntimeError,"no final PASS"):
                obj.collect(Path(folder)/"failed")
            data["files"]["report.md"]="bad"
            with self.assertRaisesRegex(RuntimeError,"Checksum failed"):
                obj.collect(Path(folder)/"changed")
            data["files"]["../escape"]="bad"
            data["files"]["report.md"]=lab.hashlib.sha256(b"report").hexdigest()
            with self.assertRaisesRegex(RuntimeError,"Invalid filename"):
                obj.collect(Path(folder)/"unsafe")

    def test_auto_chains_online_smoke_battery_and_collect(self):
        obj = object.__new__(lab.Lab)
        calls = []
        obj.wait_online = lambda timeout_minutes=30: calls.append(("online", timeout_minutes)) or "i-1"
        obj.test = lambda mode, refresh=False: calls.append(("test", mode, refresh)) or (f"cmd-{mode}", "i-1")
        obj.wait_command = lambda cid, iid: calls.append(("wait", cid, iid)) or "Success"
        obj.collect = lambda dest: calls.append(("collect", str(dest)))
        obj.auto(Path("/tmp/fake-results"), refresh=True, skip_smoke=False, wait_minutes=20)
        self.assertEqual(calls, [
            ("online", 20),
            ("test", "smoke", True),
            ("wait", "cmd-smoke", "i-1"),
            ("test", "battery", True),
            ("wait", "cmd-battery", "i-1"),
            ("collect", "/tmp/fake-results"),
        ])

    def test_remote_script_propagates_instance_type_and_battery_mode(self):
        script = lab.remote("bkt", "us-east-1", RUN, "i-1", "mac2.metal", "abc", "battery", "input/lab.zip")
        self.assertIn("LAB_INSTANCE_TYPE=mac2.metal", script)
        self.assertIn("LAB_MODE=battery", script)


if __name__=="__main__":
    unittest.main()
