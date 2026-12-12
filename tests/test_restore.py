import json

import pytest
from conftest import groups_of, read_log, registered, tags_of

from cloudir.ec2 import CloudIRError, isolate_instance, termination_protection
from cloudir.restore import restore_instance


def isolate(make_ctx, instance, **kw):
    isolate_instance(make_ctx(execute=True), instance, **kw)


def test_restore_puts_everything_back(make_ctx, ec2, instance):
    original = groups_of(ec2, instance)
    isolate(make_ctx, instance)
    ctx = make_ctx(command="restore", execute=True)
    restore_instance(ctx, instance)

    assert groups_of(ec2, instance) == original
    assert not termination_protection(ctx, instance)
    tags = tags_of(ec2, instance)
    assert tags["cloudir:status"] == "restored"
    assert "cloudir:isolated-at" not in tags
    assert tags["cloudir:incident"] == "IR-2026-042"


def test_restore_dry_run_changes_nothing(make_ctx, ec2, instance):
    isolate(make_ctx, instance)
    isolated = groups_of(ec2, instance)
    ctx = make_ctx(command="restore")
    restore_instance(ctx, instance)
    assert groups_of(ec2, instance) == isolated
    assert ctx.planned == 3


def test_restore_uses_the_first_isolation(make_ctx, ec2, instance):
    original = groups_of(ec2, instance)
    isolate(make_ctx, instance)
    isolate(make_ctx, instance)  # second run only skips
    restore_instance(make_ctx(command="restore", execute=True), instance)
    assert groups_of(ec2, instance) == original


def test_restore_is_idempotent(make_ctx, ec2, instance):
    isolate(make_ctx, instance)
    restore_instance(make_ctx(command="restore", execute=True), instance)
    ctx = make_ctx(command="restore", execute=True)
    restore_instance(ctx, instance)
    assert ctx.done == 0


def test_restore_keeps_protection_that_was_already_on(make_ctx, ec2, instance):
    ec2.modify_instance_attribute(InstanceId=instance, DisableApiTermination={"Value": True})
    isolate(make_ctx, instance)
    ctx = make_ctx(command="restore", execute=True)
    restore_instance(ctx, instance)
    assert termination_protection(ctx, instance)


def test_keep_termination_protection_flag(make_ctx, ec2, instance):
    isolate(make_ctx, instance)
    ctx = make_ctx(command="restore", execute=True)
    restore_instance(ctx, instance, keep_termination_protection=True)
    assert termination_protection(ctx, instance)


def test_groups_changed_after_isolation_are_left_alone(make_ctx, ec2, instance, web_sg):
    original = groups_of(ec2, instance)
    isolate(make_ctx, instance)
    eni = next(iter(original))
    ec2.modify_network_interface_attribute(NetworkInterfaceId=eni, Groups=[web_sg])

    ctx = make_ctx(command="restore", execute=True)
    restore_instance(ctx, instance)
    assert groups_of(ec2, instance)[eni] == [web_sg]
    assert "groups changed since isolation" in ctx.out.getvalue()

    restore_instance(make_ctx(command="restore", execute=True), instance, force=True)
    assert groups_of(ec2, instance) == original


def test_no_isolation_in_log(make_ctx, instance):
    with pytest.raises(CloudIRError, match="no executed isolate-instance"):
        restore_instance(make_ctx(command="restore", execute=True), instance)


def test_dry_run_isolation_is_not_restorable(make_ctx, instance):
    isolate_instance(make_ctx(), instance)
    with pytest.raises(CloudIRError, match="no executed isolate-instance"):
        restore_instance(make_ctx(command="restore", execute=True), instance)


def test_other_incident_is_not_used(make_ctx, instance):
    isolate(make_ctx, instance)
    with pytest.raises(CloudIRError, match="IR-OTHER"):
        restore_instance(make_ctx(command="restore", execute=True, incident="IR-OTHER"), instance)


def test_refuses_tampered_log(make_ctx, ec2, instance, log_path, web_sg):
    isolate(make_ctx, instance)
    lines = log_path.read_text().splitlines()
    for i, line in enumerate(lines):
        rec = json.loads(line)
        if rec["action"] == "ec2:ModifyNetworkInterfaceAttribute":
            rec["before"]["groups"] = ["sg-attacker"]
            lines[i] = json.dumps(rec)
    log_path.write_text("\n".join(lines) + "\n")
    with pytest.raises(CloudIRError, match="failed verification"):
        restore_instance(make_ctx(command="restore", execute=True), instance)


def test_reregisters_targets(make_ctx, session, instance, target_group):
    isolate(make_ctx, instance, deregister_targets=True)
    restore_instance(make_ctx(command="restore", execute=True), instance)
    assert registered(session, target_group) == [(instance, 8080)]


def test_asg_reattach_is_opt_in(make_ctx, session, asg_instance, log_path):
    isolate(make_ctx, asg_instance, detach_asg=True)
    asc = session.client("autoscaling")

    ctx = make_ctx(command="restore", execute=True)
    restore_instance(ctx, asg_instance)
    assert (
        asc.describe_auto_scaling_instances(InstanceIds=[asg_instance])["AutoScalingInstances"]
        == []
    )
    assert "--reattach-asg" in ctx.out.getvalue()

    restore_instance(make_ctx(command="restore", execute=True), asg_instance, reattach_asg=True)
    members = asc.describe_auto_scaling_instances(InstanceIds=[asg_instance])
    assert members["AutoScalingInstances"][0]["AutoScalingGroupName"] == "web-asg"
    actions = [r["action"] for r in read_log(log_path) if r["status"] == "done"]
    assert "autoscaling:AttachInstances" in actions
