"""EC2 containment: isolation, volume snapshots, metadata capture."""

from __future__ import annotations

from typing import Any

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
