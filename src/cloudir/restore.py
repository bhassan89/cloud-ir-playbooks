"""Undo an isolation using the before-state recorded in the action log."""

from __future__ import annotations

from typing import Any

from .context import Context
from .ec2 import (
    TAG_ISOLATED_AT,
    TAG_STATUS,
    CloudIRError,
    describe_instance,
    eni_groups,
    termination_protection,
)


def isolation_records(ctx: Context, instance_id: str) -> list[dict[str, Any]]:
    """Executed isolate-instance changes for this instance and incident, oldest first."""
    out = []
    for rec in ctx.log.records():
        if (
            rec.get("command") == "isolate-instance"
            and rec.get("incident") == ctx.incident
            and rec.get("mode") == "execute"
            and rec.get("status") == "done"
            and (rec.get("before") or {}).get("instance") == instance_id
        ):
            out.append(rec)
    return out


def _first(records: list[dict[str, Any]], action: str) -> dict[str, dict[str, Any]]:
    """Earliest record per target (and target group) for an action.

    The earliest one holds the original state; later runs were either skipped
    or started from an already isolated instance.
    """
    first: dict[str, dict[str, Any]] = {}
    for rec in records:
        if rec["action"] != action:
            continue
        key = rec["target"] + "|" + str(rec["before"].get("target_group", ""))
        first.setdefault(key, rec)
    return first


def restore_instance(
    ctx: Context,
    instance_id: str,
    keep_termination_protection: bool = False,
    reattach_asg: bool = False,
    force: bool = False,
) -> None:
    check = ctx.log.verify()
    if not check.ok:
        raise CloudIRError(
            f"action log {ctx.log.path} failed verification at line {check.line}: {check.error}"
        )
    records = isolation_records(ctx, instance_id)
    if not records:
        raise CloudIRError(
            f"no executed isolate-instance records for {instance_id} under incident "
            f"{ctx.incident} in {ctx.log.path}"
        )
    ec2 = ctx.client("ec2")
    inst = describe_instance(ctx, instance_id)
    current = eni_groups(inst)
    ctx.observe(
        "ec2:DescribeInstances",
        instance_id,
        {"enis": current, "from_log": [r["seq"] for r in records]},
        detail="state before restore",
    )
    ctx.say(f"{instance_id}: restoring from {len(records)} log record(s)")

    for rec in _first(records, "ec2:ModifyNetworkInterfaceAttribute").values():
        eni = rec["target"]
        original = rec["before"]["groups"]
        quarantined = rec["after"]["groups"]
        now = current.get(eni)
        if now is None:
            ctx.skip("ec2:ModifyNetworkInterfaceAttribute", eni, "no longer attached")
            continue
        if now == original:
            ctx.skip("ec2:ModifyNetworkInterfaceAttribute", eni, "already has original groups")
            continue
        if now != quarantined and not force:
            ctx.skip(
                "ec2:ModifyNetworkInterfaceAttribute",
                eni,
                f"groups changed since isolation ({','.join(now)}); not touching without --force",
                before={"groups": now},
            )
            continue
        ctx.change(
            "ec2:ModifyNetworkInterfaceAttribute",
            eni,
            before={"instance": instance_id, "groups": now},
            after={"groups": original},
            fn=lambda eni=eni, original=original: ec2.modify_network_interface_attribute(
                NetworkInterfaceId=eni, Groups=original
            ),
            detail=f"{','.join(now)} -> {','.join(original)} (log seq {rec['seq']})",
        )

    for rec in _first(records, "elasticloadbalancing:DeregisterTargets").values():
        tg, port = rec["before"]["target_group"], rec["before"].get("port")
        ctx.change(
            "elasticloadbalancing:RegisterTargets",
            instance_id,
            before={"instance": instance_id, "target_group": None},
            after={"target_group": tg, "port": port},
            fn=lambda tg=tg, port=port: ctx.client("elbv2").register_targets(
                TargetGroupArn=tg,
                Targets=[{"Id": instance_id, **({"Port": port} if port else {})}],
            ),
            detail=f"register with {tg.rsplit(':', 1)[-1]}",
        )

    for rec in _first(records, "autoscaling:DetachInstances").values():
        asg = rec["before"]["asg"]
        if not reattach_asg:
            ctx.say(
                f"  note     was detached from {asg}; it has launched a replacement. "
                "--reattach-asg adds it back and raises desired capacity by one"
            )
            continue
        ctx.change(
            "autoscaling:AttachInstances",
            instance_id,
            before={"instance": instance_id, "asg": None},
            after={"asg": asg},
            fn=lambda asg=asg: ctx.client("autoscaling").attach_instances(
                InstanceIds=[instance_id], AutoScalingGroupName=asg
            ),
            detail=f"attach to {asg}",
        )

    for _rec in _first(records, "ec2:ModifyInstanceAttribute").values():
        if keep_termination_protection:
            ctx.say("  note     keeping termination protection on")
            continue
        if not termination_protection(ctx, instance_id):
            ctx.skip(
                "ec2:ModifyInstanceAttribute", instance_id, "termination protection already off"
            )
            continue
        ctx.change(
            "ec2:ModifyInstanceAttribute",
            instance_id,
            before={"instance": instance_id, "termination_protection": True},
            after={"termination_protection": False},
            fn=lambda: ec2.modify_instance_attribute(
                InstanceId=instance_id, DisableApiTermination={"Value": False}
            ),
            detail="disable termination protection (was off before isolation)",
        )

    tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
    if tags.get(TAG_STATUS) == "isolated":
        ctx.change(
            "ec2:CreateTags",
            instance_id,
            before={"instance": instance_id, "tags": {TAG_STATUS: "isolated"}},
            after={"tags": {TAG_STATUS: "restored", "cloudir:restored-at": ctx.now().isoformat()}},
            fn=lambda: (
                ec2.delete_tags(Resources=[instance_id], Tags=[{"Key": TAG_ISOLATED_AT}]),
                ec2.create_tags(
                    Resources=[instance_id],
                    Tags=[
                        {"Key": TAG_STATUS, "Value": "restored"},
                        {"Key": "cloudir:restored-at", "Value": ctx.now().isoformat()},
                    ],
                ),
            ),
            detail=f"{TAG_STATUS}=restored",
        )
