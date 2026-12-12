#!/usr/bin/env python3
"""Print the ordered host roster from the AWS EC2 control plane."""
import argparse
import json
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", required=True)
    parser.add_argument("--phase", choices=("phase2", "kzg"), default="phase2")
    parser.add_argument("instances", nargs="+", metavar="INSTANCE_ID")
    args = parser.parse_args()
    required = 1 if args.phase == "kzg" else 4
    if len(args.instances) != required or len(set(args.instances)) != required:
        parser.error(f"{args.phase} requires {required} distinct EC2 instance ID(s) in contribution order")

    def ec2(*command):
        return json.loads(subprocess.check_output(
            ["aws", "ec2", *command, "--region", args.region, "--output", "json"]
        ))

    reservations = ec2("describe-instances", "--instance-ids", *args.instances)["Reservations"]
    instances = {i["InstanceId"]: i for r in reservations for i in r["Instances"]}
    zones = {z["ZoneName"]: z["ZoneId"] for z in ec2("describe-availability-zones")["AvailabilityZones"]
             if z["ZoneType"] == "availability-zone"}
    hosts = []
    for instance_id in args.instances:
        instance = instances[instance_id]
        if not instance["EnclaveOptions"]["Enabled"]:
            parser.error(f"{instance_id} has Nitro Enclaves disabled")
        zone = instance["Placement"]["AvailabilityZone"]
        if zone not in zones:
            parser.error(f"{instance_id} is outside a standard Availability Zone")
        hosts.append({"instance_id": instance_id, "zone_id": zones[zone]})
    if args.phase == "phase2" and len({h["zone_id"] for h in hosts}) < 3:
        parser.error("the four instances must span at least three distinct AZ IDs")
    print(json.dumps(hosts, indent=2))


if __name__ == "__main__":
    main()
