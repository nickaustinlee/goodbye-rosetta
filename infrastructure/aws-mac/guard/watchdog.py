"""Every invocation reconciles EC2 state from the fixed stack ID, never event input."""
import datetime as dt
import json
import os

TAG = "MigrationBuddyRun"
STOP = 23 * 3600 + 1800
RELEASE = 24 * 3600 + 60
WARNING = 23 * 3600


def owns(resource, run):
    return any(t["Key"] == TAG and t["Value"] == run for t in resource.get("Tags", []))


def reconcile(ec2, run, zone, now, previous, instance_type="mac2.metal"):
    filters = [{"Name": "tag-key", "Values": [TAG]}]
    params = {"HostIds": [previous["host"]]} if previous.get("host") else {"Filter": filters}
    hosts = []
    while True:
        page = ec2.describe_hosts(**params)
        for host in page["Hosts"]:
            if owns(host, run) or (host["State"] == "released" and host["HostId"] == previous.get("host")):
                hosts.append(host)
        if not page.get("NextToken"):
            break
        params["NextToken"] = page["NextToken"]
    if not hosts:
        if previous.get("phase") == "complete":
            return previous
        if previous.get("host"):
            raise RuntimeError("Host disappeared before release was verified. Check host tags.")
        return {"phase": "ready"}
    if len(hosts) != 1:
        raise RuntimeError("Unexpected number of hosts for this run")
    host = hosts[0]
    hid = host["HostId"]
    if (previous.get("host", hid) != hid or host["AvailabilityZone"] != zone
            or host["HostProperties"].get("InstanceType") != instance_type):
        raise RuntimeError("Host identity mismatch")
    age = int((now - host["AllocationTime"]).total_seconds())
    result = dict(host=hid, allocated=host["AllocationTime"].isoformat(), age=age, state=host["State"])
    if age < STOP and host["State"] != "released":
        return dict(result, phase="warning" if age >= WARNING else "testing")

    match = [{"Name": "tag:" + TAG, "Values": [run]}]
    guests = [i for page in ec2.get_paginator("describe_instances").paginate(Filters=match)
              for r in page["Reservations"] for i in r["Instances"] if i["State"]["Name"] != "terminated"]
    if guests:
        if len(guests) != 1 or not owns(guests[0], run) or guests[0]["Placement"].get("HostId") != hid:
            raise RuntimeError("Instance identity mismatch")
        guest = guests[0]
        if guest["State"]["Name"] != "shutting-down":
            ec2.terminate_instances(InstanceIds=[guest["InstanceId"]])
        if age > RELEASE + 600:
            raise RuntimeError("Instance termination overdue")
        return dict(result, phase="terminating")
    if host.get("Instances"):
        raise RuntimeError("Unexpected occupant. No release attempted.")
    if host["State"] == "released":
        # Network interfaces and disks are set to delete on termination. Report
        # unexpected leftovers without silently deleting additional data.
        checks = [(ec2.describe_volumes, "Volumes", "VolumeId", {}),
                  (ec2.describe_snapshots, "Snapshots", "SnapshotId", {"OwnerIds": ["self"]}),
                  (ec2.describe_addresses, "Addresses", "AllocationId", {}),
                  (ec2.describe_network_interfaces, "NetworkInterfaces", "NetworkInterfaceId", {})]
        remaining = [item[key] for api, field, key, opts in checks
                     for item in api(Filters=match, **opts)[field]]
        return dict(result, phase="leftovers" if remaining else "complete", remaining=remaining)
    if age < RELEASE:
        return dict(result, phase="waiting")
    response = ec2.release_hosts(HostIds=[hid])
    if response.get("Unsuccessful") or hid not in response.get("Successful", []):
        raise RuntimeError(f"Release unconfirmed for {hid}: {response.get('Unsuccessful')}")
    return dict(result, phase="confirming")


def handler(event, context):
    import boto3
    bucket, run = os.environ["BUCKET"], os.environ["RUN_ID"]
    s3 = boto3.client("s3")
    location = {"Bucket": bucket, "Key": "guard/status.json"}
    try:
        previous = json.loads(s3.get_object(**location)["Body"].read())
    except s3.exceptions.NoSuchKey:
        previous = {}
    except Exception as exc:
        # A reporting outage must not strand a billable host. Recover the
        # unique host by tag. A failed status write still triggers the alarm.
        print("Cannot retrieve status", type(exc).__name__)
        previous = {}
    now = dt.datetime.now(dt.timezone.utc)
    if previous.get("phase") == "complete":
        return previous
    result = reconcile(
        boto3.client("ec2"), run, os.environ["ZONE"], now, previous,
        instance_type=os.environ.get("INSTANCE_TYPE", "mac2.metal"),
    )
    result.update(checked=now.isoformat(), run=run)
    phase = result["phase"]
    if previous.get("phase") != phase and phase in ("warning","terminating","complete","leftovers"):
        boto3.client("sns").publish(TopicArn=os.environ["TOPIC"], Subject="Mac lab " + phase,
                                   Message=json.dumps(result) + f"\nResults: s3://{bucket}/results/")
    s3.put_object(**location, Body=json.dumps(result).encode())
    if phase == "leftovers":
        raise RuntimeError("Tagged resources remain after host release")
    return result
