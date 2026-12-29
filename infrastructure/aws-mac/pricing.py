"""Read-only AWS CLI inventory. Never calls allocation or instance launch APIs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import json
import subprocess

MODELS = {
    "mac2": "L-5D8DADF5",
    "mac2-m2": "L-B90B5B66",
    "mac-m4": "L-2CBA8B92",
    "mac2-m2pro": "L-14F120D1",
    "mac-m4pro": "L-6919FC30",
}


def read(region, service, command, *args):
    raw = subprocess.check_output(["aws", "--region", region, "--no-cli-pager", "--output", "json",
                                   service, command, *args], timeout=90)
    return json.loads(raw)


def rate(region, family, unit, suffix="", **attrs):
    filters = [f"Type=TERM_MATCH,Field={k},Value={v}" for k, v in
               dict(regionCode=region, productFamily=family, **attrs).items()]
    prices = read("us-east-1", "pricing", "get-products", "--service-code", "AmazonEC2",
                  "--filters", *filters)["PriceList"]
    rates = {Decimal(d["pricePerUnit"]["USD"]) for item in prices
             if json.loads(item)["product"]["attributes"]["usagetype"].endswith(suffix)
             for term in json.loads(item)["terms"]["OnDemand"].values()
             for d in term["priceDimensions"].values() if d["unit"] == unit}
    if len(rates) != 1 or min(rates) <= 0:
        raise ValueError(f"Expected one positive {family} price for {attrs}, got {rates}")
    return rates.pop()


def hourly(region, model):
    return rate(region, "Dedicated Host", "Hrs", instanceType=model, capacitystatus="AllocatedHost")


def inventory(region):
    offers = read(region, "ec2", "describe-instance-type-offerings", "--location-type",
                  "availability-zone", "--filters", "Name=instance-type,Values=" +
                  ",".join(m + ".metal" for m in MODELS))["InstanceTypeOfferings"]
    hosts = read(region, "ec2", "describe-hosts", "--filter",
                 "Name=state,Values=available,pending,under-assessment,configuring",
                 "--query", "Hosts[].HostProperties.InstanceType")
    gb = rate(region, "Storage", "GB-Mo", suffix="EBS:VolumeUsage.gp3", volumeApiName="gp3")
    extras = gb*200*24/730 + Decimal("0.005")*24
    for model, code in MODELS.items():
        az = sorted(x["Location"] for x in offers if x["InstanceType"] == model + ".metal")
        if not az:
            print(region, model, "not offered")
            continue
        quota = read(region, "service-quotas", "get-service-quota", "--service-code", "ec2",
                     "--quota-code", code)["Quota"]["Value"]
        usd = hourly(region, model)
        print(region, model, f"${usd:.4f}/hr, ${usd*24:.2f}/24h, ${usd*(24+Decimal(1)/60):.2f}/24h01",
              f"~${usd*(24+Decimal(1)/60)+extras:.2f} incl disk+IPv4, hosts {hosts.count(model+'.metal')}/{quota:g}, zones {','.join(az)}", flush=True)
    print(region, f"200 GiB gp3 prorated at 730h/month: ${gb*200*24/730:.2f}/24h")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("regions", nargs="*", default=["us-east-1", "us-west-2"])
    print("AWS account ending", read("us-east-1", "sts", "get-caller-identity")["Account"][-4:])
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(inventory, p.parse_args().regions))
