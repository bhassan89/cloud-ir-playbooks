"""EC2 containment: isolation, volume snapshots, metadata capture."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from .context import Context

TAG_INCIDENT = "cloudir:incident"
TAG_STATUS = "cloudir:status"
TAG_ISOLATED_AT = "cloudir:isolated-at"
DEFAULT_QUARANTINE_NAME = "cloudir-quarantine"


class CloudIRError(Exception):
    """Something the operator has to look at before cloudir can continue."""


def describe_instance(ctx: Context, instance_id: str) -> dict[str, Any]:
    resp = ctx.client("ec2").describe_instances(InstanceIds=[instance_id])
    for res in resp.get("Reservations", []):
        for inst in res.get("Instances", []):
            if inst["InstanceId"] == instance_id:
                return inst
    raise CloudIRError(f"instance {instance_id} not found")


def termination_protection(ctx: Context, instance_id: str) -> bool:
    attr = ctx.client("ec2").describe_instance_attribute(
        InstanceId=instance_id, Attribute="disableApiTermination"
    )
    return bool(attr["DisableApiTermination"]["Value"])


def eni_groups(inst: dict[str, Any]) -> dict[str, list[str]]:
    return {
        eni["NetworkInterfaceId"]: sorted(g["GroupId"] for g in eni.get("Groups", []))
        for eni in inst.get("NetworkInterfaces", [])
    }


def asg_membership(ctx: Context, instance_id: str) -> str | None:
    resp = ctx.client("autoscaling").describe_auto_scaling_instances(InstanceIds=[instance_id])
    for item in resp.get("AutoScalingInstances", []):
        return item["AutoScalingGroupName"]
    return None


def target_memberships(ctx: Context, instance_id: str, vpc_id: str) -> list[dict[str, Any]]:
    elb = ctx.client("elbv2")
    found = []
    for page in elb.get_paginator("describe_target_groups").paginate():
        for tg in page.get("TargetGroups", []):
            if tg.get("TargetType", "instance") != "instance" or tg.get("VpcId") != vpc_id:
                continue
            health = elb.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])
            for desc in health.get("TargetHealthDescriptions", []):
                target = desc["Target"]
                if target["Id"] == instance_id:
                    found.append({"target_group": tg["TargetGroupArn"], "port": target.get("Port")})
    return found


def find_quarantine_sg(ctx: Context, vpc_id: str, name: str) -> dict[str, Any] | None:
    resp = ctx.client("ec2").describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "group-name", "Values": [name]},
        ]
    )
    groups = resp.get("SecurityGroups", [])
    return groups[0] if groups else None


def ensure_quarantine_sg(ctx: Context, vpc_id: str, name: str) -> str:
    """Return the id of an empty security group in the VPC, creating it if needed.

    In dry-run mode with no existing group, returns a placeholder id.
    """
    ec2 = ctx.client("ec2")
    sg = find_quarantine_sg(ctx, vpc_id, name)
    if sg:
        if sg.get("IpPermissions"):
            raise CloudIRError(
                f"quarantine group {sg['GroupId']} ({name}) has inbound rules; "
                "remove them or pass a different --quarantine-sg-name"
            )
        if sg.get("IpPermissionsEgress"):
            ctx.change(
                "ec2:RevokeSecurityGroupEgress",
                sg["GroupId"],
                before={"egress": sg["IpPermissionsEgress"]},
                after={"egress": []},
                fn=lambda: ec2.revoke_security_group_egress(
                    GroupId=sg["GroupId"], IpPermissions=sg["IpPermissionsEgress"]
                ),
                detail="strip egress rules from quarantine group",
            )
        else:
            ctx.skip("ec2:CreateSecurityGroup", sg["GroupId"], f"reusing empty group {name}")
        return sg["GroupId"]

    def create() -> str:
        created = ec2.create_security_group(
            GroupName=name,
            Description="cloudir quarantine: no inbound, no outbound",
            VpcId=vpc_id,
            TagSpecifications=[
                {
                    "ResourceType": "security-group",
                    "Tags": [
                        {"Key": "Name", "Value": name},
                        {"Key": "cloudir:quarantine", "Value": "true"},
                    ],
                }
            ],
        )
        group_id = created["GroupId"]
        desc = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
        if desc.get("IpPermissionsEgress"):
            ec2.revoke_security_group_egress(
                GroupId=group_id, IpPermissions=desc["IpPermissionsEgress"]
            )
        return group_id

    group_id = ctx.change(
        "ec2:CreateSecurityGroup",
        vpc_id,
        before=None,
        after={"name": name, "ingress": [], "egress": []},
        fn=create,
        detail=f"create {name}, revoke default egress",
    )
    return group_id or f"<new:{name}>"


def isolate_instance(
    ctx: Context,
    instance_id: str,
    quarantine_name: str = DEFAULT_QUARANTINE_NAME,
    detach_asg: bool = False,
    deregister_targets: bool = False,
) -> None:
    ec2 = ctx.client("ec2")
    inst = describe_instance(ctx, instance_id)
    vpc_id = inst.get("VpcId")
    if not vpc_id:
        raise CloudIRError(f"{instance_id} is not in a VPC; EC2-Classic is not supported")
    state = inst["State"]["Name"]
    if state in ("terminated", "shutting-down"):
        raise CloudIRError(f"{instance_id} is {state}; nothing to isolate")

    groups = eni_groups(inst)
    protected = termination_protection(ctx, instance_id)
    asg = asg_membership(ctx, instance_id)
    targets = target_memberships(ctx, instance_id, vpc_id) if deregister_targets else []
    ctx.observe(
        "ec2:DescribeInstances",
        instance_id,
        {
            "vpc": vpc_id,
            "state": state,
            "enis": groups,
            "termination_protection": protected,
            "asg": asg,
            "target_groups": targets,
            "tags": {t["Key"]: t["Value"] for t in inst.get("Tags", [])},
        },
        detail="state before isolation",
    )
    ctx.say(f"{instance_id} ({state}) in {vpc_id}, {len(groups)} network interface(s)")

    # 1. keep the evidence: nobody terminates it by accident
    if protected:
        ctx.skip(
            "ec2:ModifyInstanceAttribute",
            instance_id,
            "termination protection already on",
            before={"termination_protection": True},
        )
    else:
        ctx.change(
            "ec2:ModifyInstanceAttribute",
            instance_id,
            before={"instance": instance_id, "termination_protection": False},
            after={"termination_protection": True},
            fn=lambda: ec2.modify_instance_attribute(
                InstanceId=instance_id, DisableApiTermination={"Value": True}
            ),
            detail="enable termination protection",
        )

    # 2. leave the ASG before health checks start failing, or it gets replaced and terminated
    if asg and detach_asg:
        ctx.change(
            "autoscaling:DetachInstances",
            instance_id,
            before={"instance": instance_id, "asg": asg},
            after={"asg": None},
            fn=lambda: ctx.client("autoscaling").detach_instances(
                InstanceIds=[instance_id],
                AutoScalingGroupName=asg,
                ShouldDecrementDesiredCapacity=False,
            ),
            detail=f"detach from {asg}",
        )
    elif asg:
        ctx.say(
            f"  warning  {instance_id} is in auto scaling group {asg}; failing health checks "
            "will terminate it. Re-run with --detach-asg."
        )

    for tg in targets:
        ctx.change(
            "elasticloadbalancing:DeregisterTargets",
            instance_id,
            before={"instance": instance_id, **tg},
            after={"target_group": None},
            fn=lambda tg=tg: ctx.client("elbv2").deregister_targets(
                TargetGroupArn=tg["target_group"],
                Targets=[{"Id": instance_id, **({"Port": tg["port"]} if tg["port"] else {})}],
            ),
            detail=f"deregister from {tg['target_group'].rsplit(':', 1)[-1]}",
        )

    # 3. cut the network
    quarantine = ensure_quarantine_sg(ctx, vpc_id, quarantine_name)
    for eni, current in groups.items():
        if current == [quarantine]:
            ctx.skip(
                "ec2:ModifyNetworkInterfaceAttribute",
                eni,
                "already quarantined",
                before={"instance": instance_id, "groups": current},
            )
            continue
        ctx.change(
            "ec2:ModifyNetworkInterfaceAttribute",
            eni,
            before={"instance": instance_id, "groups": current},
            after={"groups": [quarantine]},
            fn=lambda eni=eni: ec2.modify_network_interface_attribute(
                NetworkInterfaceId=eni, Groups=[quarantine]
            ),
            detail=f"{','.join(current) or '-'} -> {quarantine}",
        )

    # 4. tell everyone else what happened
    existing = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
    wanted = {
        TAG_INCIDENT: ctx.incident,
        TAG_STATUS: "isolated",
        TAG_ISOLATED_AT: ctx.now().isoformat(),
    }
    if existing.get(TAG_INCIDENT) == ctx.incident and existing.get(TAG_STATUS) == "isolated":
        ctx.skip("ec2:CreateTags", instance_id, "already tagged isolated")
    else:
        ctx.change(
            "ec2:CreateTags",
            instance_id,
            before={"instance": instance_id, "tags": {k: existing.get(k) for k in wanted}},
            after={"tags": wanted},
            fn=lambda: ec2.create_tags(
                Resources=[instance_id], Tags=[{"Key": k, "Value": v} for k, v in wanted.items()]
            ),
            detail=f"{TAG_STATUS}=isolated",
        )
    ctx.say(
        "  note     security group changes do not drop tracked connections that are already "
        "open; see README"
    )


def _existing_snapshot(ec2: Any, incident: str, tag: str, value: str) -> str | None:
    resp = ec2.describe_snapshots(
        OwnerIds=["self"],
        Filters=[
            {"Name": f"tag:{TAG_INCIDENT}", "Values": [incident]},
            {"Name": f"tag:{tag}", "Values": [value]},
        ],
    )
    for snap in resp.get("Snapshots", []):
        if snap.get("State") != "error":
            return snap["SnapshotId"]
    return None


def snapshot_volumes(
    ctx: Context,
    instance_id: str,
    kms_key_id: str | None = None,
    copy_region: str | None = None,
    wait: bool = False,
) -> list[str]:
    ec2 = ctx.client("ec2")
    inst = describe_instance(ctx, instance_id)
    volumes = [
        (bdm["DeviceName"], bdm["Ebs"]["VolumeId"])
        for bdm in inst.get("BlockDeviceMappings", [])
        if "Ebs" in bdm
    ]
    if not volumes:
        ctx.say(f"{instance_id} has no EBS volumes attached")
        return []
    vol_info = {
        v["VolumeId"]: v
        for v in ec2.describe_volumes(VolumeIds=[v for _, v in volumes]).get("Volumes", [])
    }
    ctx.observe(
        "ec2:DescribeVolumes",
        instance_id,
        {
            vid: {
                "device": dev,
                "size": vol_info.get(vid, {}).get("Size"),
                "encrypted": vol_info.get(vid, {}).get("Encrypted"),
                "kms_key": vol_info.get(vid, {}).get("KmsKeyId"),
            }
            for dev, vid in volumes
        },
        detail="volumes attached at snapshot time",
    )
    ctx.say(f"{instance_id}: {len(volumes)} volume(s)")

    snapshots: list[str] = []
    for device, volume_id in volumes:
        existing = _existing_snapshot(ec2, ctx.incident, "cloudir:volume", volume_id)
        if existing:
            ctx.skip("ec2:CreateSnapshot", volume_id, f"already snapshotted as {existing}")
            snapshots.append(existing)
            continue
        tags = [
            {"Key": TAG_INCIDENT, "Value": ctx.incident},
            {"Key": "cloudir:instance", "Value": instance_id},
            {"Key": "cloudir:volume", "Value": volume_id},
            {"Key": "cloudir:device", "Value": device},
            {"Key": "Name", "Value": f"{ctx.incident} {instance_id} {device}"},
        ]

        def create(volume_id: str = volume_id, device: str = device, tags: list = tags) -> str:
            snap = ec2.create_snapshot(
                VolumeId=volume_id,
                Description=f"cloudir {ctx.incident}: {instance_id} {device}",
                TagSpecifications=[{"ResourceType": "snapshot", "Tags": tags}],
            )
            return snap["SnapshotId"]

        snap_id = ctx.change(
            "ec2:CreateSnapshot",
            volume_id,
            before={"instance": instance_id, "device": device},
            after={"tags": {t["Key"]: t["Value"] for t in tags}},
            fn=create,
            detail=f"{device}",
        )
        if snap_id:
            ctx.record("ec2:CreateSnapshot", volume_id, "created", after={"snapshot": snap_id})
            snapshots.append(snap_id)

    if wait or kms_key_id:
        real = [s for s in snapshots if s.startswith("snap-")]
        if real and ctx.execute:
            ctx.say(f"  waiting  for {len(real)} snapshot(s) to complete")
            ec2.get_waiter("snapshot_completed").wait(
                SnapshotIds=real, WaiterConfig={"Delay": 15, "MaxAttempts": 240}
            )

    if kms_key_id:
        source_region = ctx.session.region_name
        dest = ctx.client("ec2", region=copy_region) if copy_region else ec2
        sources = list(snapshots) if ctx.execute else [f"<new snapshot of {v}>" for _, v in volumes]
        for src in sources:
            existing = (
                _existing_snapshot(dest, ctx.incident, "cloudir:source-snapshot", src)
                if src.startswith("snap-")
                else None
            )
            if existing:
                ctx.skip("ec2:CopySnapshot", src, f"already copied as {existing}")
                continue

            def copy(src: str = src) -> str:
                resp = dest.copy_snapshot(
                    SourceSnapshotId=src,
                    SourceRegion=source_region,
                    Encrypted=True,
                    KmsKeyId=kms_key_id,
                    Description=f"cloudir {ctx.incident}: copy of {src}",
                    TagSpecifications=[
                        {
                            "ResourceType": "snapshot",
                            "Tags": [
                                {"Key": TAG_INCIDENT, "Value": ctx.incident},
                                {"Key": "cloudir:source-snapshot", "Value": src},
                            ],
                        }
                    ],
                )
                return resp["SnapshotId"]

            copy_id = ctx.change(
                "ec2:CopySnapshot",
                src,
                before={"source_region": source_region},
                after={"kms_key": kms_key_id, "region": copy_region or source_region},
                fn=copy,
                detail=f"re-encrypt with {kms_key_id}",
            )
            if copy_id:
                ctx.record("ec2:CopySnapshot", src, "created", after={"snapshot": copy_id})
                snapshots.append(copy_id)
    return snapshots


def _write(path: Path, data: bytes) -> str:
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def _json(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, default=str) + "\n").encode()


def instance_role(ctx: Context, inst: dict[str, Any]) -> list[str]:
    arn = inst.get("IamInstanceProfile", {}).get("Arn")
    if not arn:
        return []
    name = arn.split(":instance-profile/", 1)[-1].rsplit("/", 1)[-1]
    try:
        prof = ctx.client("iam").get_instance_profile(InstanceProfileName=name)
    except ClientError as exc:
        ctx.say(f"  warning  could not read instance profile {name}: {exc}")
        return []
    return [r["RoleName"] for r in prof["InstanceProfile"].get("Roles", [])]


def capture_metadata(ctx: Context, instance_id: str, out_dir: str | Path) -> dict[str, str]:
    """Write instance state to out_dir with a sha256 manifest. Read-only against AWS."""
    ec2 = ctx.client("ec2")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    inst = describe_instance(ctx, instance_id)
    files: dict[str, str] = {}

    files["instance.json"] = _write(out / "instance.json", _json(inst))
    files["metadata-options.json"] = _write(
        out / "metadata-options.json", _json(inst.get("MetadataOptions", {}))
    )

    try:
        console = ec2.get_console_output(InstanceId=instance_id, Latest=True)
    except ClientError:
        console = ec2.get_console_output(InstanceId=instance_id)
    raw = console.get("Output") or ""
    try:
        text = base64.b64decode(raw, validate=True)
    except ValueError:
        text = raw.encode()
    files["console-output.txt"] = _write(out / "console-output.txt", text)

    user_data = ec2.describe_instance_attribute(InstanceId=instance_id, Attribute="userData")
    ud = user_data.get("UserData", {}).get("Value")
    files["user-data.txt"] = _write(out / "user-data.txt", base64.b64decode(ud) if ud else b"")

    sg_ids = sorted({g["GroupId"] for g in inst.get("SecurityGroups", [])})
    sgs = ec2.describe_security_groups(GroupIds=sg_ids)["SecurityGroups"] if sg_ids else []
    files["security-groups.json"] = _write(out / "security-groups.json", _json(sgs))

    vol_ids = [b["Ebs"]["VolumeId"] for b in inst.get("BlockDeviceMappings", []) if "Ebs" in b]
    vols = ec2.describe_volumes(VolumeIds=vol_ids)["Volumes"] if vol_ids else []
    files["volumes.json"] = _write(out / "volumes.json", _json(vols))

    manifest = {
        "incident": ctx.incident,
        "instance": instance_id,
        "captured_at": ctx.now().isoformat(),
        "files": files,
    }
    (out / "manifest.json").write_bytes(_json(manifest))
    for name, digest in files.items():
        ctx.record(
            "capture", instance_id, "captured", after={"file": str(out / name), "sha256": digest}
        )
        ctx.say(f"  wrote    {out / name}  sha256:{digest[:16]}")

    opts = inst.get("MetadataOptions", {})
    roles = instance_role(ctx, inst)
    if opts.get("HttpEndpoint") != "disabled" and opts.get("HttpTokens") != "required":
        ctx.say(
            f"  finding  IMDSv1 is enabled (HttpTokens={opts.get('HttpTokens')}); instance "
            "credentials can be read through SSRF"
        )
    for role in roles:
        ctx.say(
            f"  hint     instance role {role}: if its credentials may have left the box, run "
            f"cloudir revoke-role-sessions {role} after isolating"
        )
    return files
