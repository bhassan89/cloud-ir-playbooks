import pytest
from conftest import groups_of, read_log, registered, tags_of

from cloudir.ec2 import CloudIRError, find_quarantine_sg, isolate_instance, termination_protection


def quarantine(ec2, ctx):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    return find_quarantine_sg(ctx, vpc, "cloudir-quarantine")


def test_dry_run_changes_nothing(make_ctx, ec2, instance, log_path):
    before = groups_of(ec2, instance)
    ctx = make_ctx()
    isolate_instance(ctx, instance)

    assert groups_of(ec2, instance) == before
    assert quarantine(ec2, ctx) is None
    assert not termination_protection(ctx, instance)
    assert "cloudir:status" not in tags_of(ec2, instance)

    recs = read_log(log_path)
    assert {r["mode"] for r in recs} == {"dry-run"}
    planned = [r["action"] for r in recs if r["status"] == "planned"]
    assert planned == [
        "ec2:ModifyInstanceAttribute",
        "ec2:CreateSecurityGroup",
        "ec2:ModifyNetworkInterfaceAttribute",
        "ec2:CreateTags",
    ]
    assert ctx.planned == 4 and ctx.done == 0
    assert "<new:cloudir-quarantine>" in ctx.out.getvalue()


def test_execute_isolates(make_ctx, ec2, instance, web_sg, log_path):
    original = groups_of(ec2, instance)
    ctx = make_ctx(execute=True)
    isolate_instance(ctx, instance)

    sg = quarantine(ec2, ctx)
    assert sg is not None
    assert sg["IpPermissions"] == [] and sg["IpPermissionsEgress"] == []
    for groups in groups_of(ec2, instance).values():
        assert groups == [sg["GroupId"]]
    assert termination_protection(ctx, instance)
    tags = tags_of(ec2, instance)
    assert tags["cloudir:incident"] == "IR-2026-042"
    assert tags["cloudir:status"] == "isolated"
    assert tags["cloudir:isolated-at"] == "2026-12-01T14:30:00+00:00"

    eni_recs = [
        r
        for r in read_log(log_path)
        if r["action"] == "ec2:ModifyNetworkInterfaceAttribute" and r["status"] == "done"
    ]
    assert len(eni_recs) == 1
    eni = eni_recs[0]["target"]
    assert eni_recs[0]["before"] == {"instance": instance, "groups": original[eni]}
    assert web_sg in eni_recs[0]["before"]["groups"]


def test_second_run_is_a_no_op(make_ctx, ec2, instance):
    isolate_instance(make_ctx(execute=True), instance)
    ctx = make_ctx(execute=True)
    isolate_instance(ctx, instance)
    assert ctx.done == 0
    assert ctx.skipped == 4


def test_reuses_existing_quarantine_group(make_ctx, ec2, instance):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="cloudir-quarantine", Description="q", VpcId=vpc)
    ctx = make_ctx(execute=True)
    isolate_instance(ctx, instance)
    # default egress rule was stripped
    assert quarantine(ec2, ctx)["IpPermissionsEgress"] == []
    for groups in groups_of(ec2, instance).values():
        assert groups == [sg["GroupId"]]
    sgs = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": ["cloudir-quarantine"]}]
    )["SecurityGroups"]
    assert len(sgs) == 1


def test_refuses_quarantine_group_with_inbound_rules(make_ctx, ec2, instance):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="cloudir-quarantine", Description="q", VpcId=vpc)
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            }
        ],
    )
    before = groups_of(ec2, instance)
    with pytest.raises(CloudIRError, match="inbound rules"):
        isolate_instance(make_ctx(execute=True), instance)
    assert groups_of(ec2, instance) == before


def test_termination_protection_already_on(make_ctx, ec2, instance, log_path):
    ec2.modify_instance_attribute(InstanceId=instance, DisableApiTermination={"Value": True})
    ctx = make_ctx(execute=True)
    isolate_instance(ctx, instance)
    recs = [r for r in read_log(log_path) if r["action"] == "ec2:ModifyInstanceAttribute"]
    assert [r["status"] for r in recs] == ["skipped"]


def test_custom_quarantine_name(make_ctx, ec2, instance):
    ctx = make_ctx(execute=True)
    isolate_instance(ctx, instance, quarantine_name="ir-jail")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    assert find_quarantine_sg(ctx, vpc, "ir-jail") is not None


def test_every_eni_is_quarantined(make_ctx, ec2, instance):
    inst = ec2.describe_instances(InstanceIds=[instance])["Reservations"][0]["Instances"][0]
    eni = ec2.create_network_interface(
        SubnetId=inst["SubnetId"], Groups=[inst["SecurityGroups"][0]["GroupId"]]
    )
    ec2.attach_network_interface(
        NetworkInterfaceId=eni["NetworkInterface"]["NetworkInterfaceId"],
        InstanceId=instance,
        DeviceIndex=1,
    )
    ctx = make_ctx(execute=True)
    isolate_instance(ctx, instance)
    groups = groups_of(ec2, instance)
    assert len(groups) == 2
    q = quarantine(ec2, ctx)["GroupId"]
    assert all(g == [q] for g in groups.values())


def test_terminated_instance_is_refused(make_ctx, ec2, instance):
    ec2.terminate_instances(InstanceIds=[instance])
    with pytest.raises(CloudIRError, match="terminated"):
        isolate_instance(make_ctx(execute=True), instance)


def test_unknown_instance(make_ctx, ec2):
    from botocore.exceptions import ClientError

    with pytest.raises((CloudIRError, ClientError)):
        isolate_instance(make_ctx(), "i-0123456789abcdef0")


def test_asg_member_warns_without_flag(make_ctx, session, asg_instance):
    ctx = make_ctx(execute=True)
    isolate_instance(ctx, asg_instance)
    assert "auto scaling group web-asg" in ctx.out.getvalue()
    asc = session.client("autoscaling")
    members = asc.describe_auto_scaling_instances(InstanceIds=[asg_instance])
    assert members["AutoScalingInstances"]


def test_detach_asg(make_ctx, session, asg_instance, log_path):
    ctx = make_ctx(execute=True)
    isolate_instance(ctx, asg_instance, detach_asg=True)
    asc = session.client("autoscaling")
    members = asc.describe_auto_scaling_instances(InstanceIds=[asg_instance])
    assert members["AutoScalingInstances"] == []
    rec = next(r for r in read_log(log_path) if r["action"] == "autoscaling:DetachInstances")
    assert rec["before"] == {"instance": asg_instance, "asg": "web-asg"}


def test_deregister_targets(make_ctx, session, instance, target_group, log_path):
    isolate_instance(make_ctx(execute=True), instance, deregister_targets=True)
    assert registered(session, target_group) == []
    rec = next(
        r for r in read_log(log_path) if r["action"] == "elasticloadbalancing:DeregisterTargets"
    )
    assert rec["before"]["port"] == 8080


def test_targets_left_alone_without_flag(make_ctx, session, instance, target_group):
    isolate_instance(make_ctx(execute=True), instance)
    assert registered(session, target_group) == [(instance, 8080)]
