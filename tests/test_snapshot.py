from conftest import read_log

from cloudir.ec2 import snapshot_volumes


def incident_snapshots(ec2, incident="IR-2026-042"):
    resp = ec2.describe_snapshots(
        OwnerIds=["self"], Filters=[{"Name": "tag:cloudir:incident", "Values": [incident]}]
    )
    return resp["Snapshots"]


def tags(snap):
    return {t["Key"]: t["Value"] for t in snap.get("Tags", [])}


def attach_data_volume(ec2, instance):
    inst = ec2.describe_instances(InstanceIds=[instance])["Reservations"][0]["Instances"][0]
    az = inst["Placement"]["AvailabilityZone"]
    vol = ec2.create_volume(AvailabilityZone=az, Size=20)["VolumeId"]
    ec2.attach_volume(VolumeId=vol, InstanceId=instance, Device="/dev/sdf")
    return vol


def test_dry_run_creates_no_snapshots(make_ctx, ec2, instance, log_path):
    ctx = make_ctx(command="snapshot-volumes")
    assert snapshot_volumes(ctx, instance) == []
    assert incident_snapshots(ec2) == []
    assert [r["status"] for r in read_log(log_path)] == ["observed", "planned"]


def test_snapshots_every_volume_with_tags(make_ctx, ec2, instance):
    data = attach_data_volume(ec2, instance)
    ctx = make_ctx(command="snapshot-volumes", execute=True)
    ids = snapshot_volumes(ctx, instance)
    assert len(ids) == 2
    snaps = incident_snapshots(ec2)
    by_volume = {tags(s)["cloudir:volume"]: tags(s) for s in snaps}
    assert data in by_volume
    assert by_volume[data]["cloudir:device"] == "/dev/sdf"
    assert by_volume[data]["cloudir:instance"] == instance
    assert all(s["Description"].startswith("cloudir IR-2026-042") for s in snaps)


def test_snapshot_is_idempotent(make_ctx, ec2, instance):
    first = snapshot_volumes(make_ctx(command="snapshot-volumes", execute=True), instance)
    ctx = make_ctx(command="snapshot-volumes", execute=True)
    second = snapshot_volumes(ctx, instance)
    assert first == second
    assert ctx.done == 0 and ctx.skipped == 1
    assert len(incident_snapshots(ec2)) == 1


def test_new_incident_gets_new_snapshots(make_ctx, ec2, instance):
    snapshot_volumes(make_ctx(command="snapshot-volumes", execute=True), instance)
    snapshot_volumes(
        make_ctx(command="snapshot-volumes", execute=True, incident="IR-2026-043"), instance
    )
    assert len(incident_snapshots(ec2, "IR-2026-043")) == 1


def test_log_records_snapshot_ids(make_ctx, instance, log_path):
    ids = snapshot_volumes(make_ctx(command="snapshot-volumes", execute=True), instance)
    created = [r for r in read_log(log_path) if r["status"] == "created"]
    assert [r["after"]["snapshot"] for r in created] == ids


def test_kms_copy(make_ctx, ec2, session, instance):
    key = session.client("kms").create_key(Description="ir evidence")["KeyMetadata"]["KeyId"]
    ctx = make_ctx(command="snapshot-volumes", execute=True)
    ids = snapshot_volumes(ctx, instance, kms_key_id=key)
    assert len(ids) == 2
    source, copy = ids
    snap = ec2.describe_snapshots(SnapshotIds=[copy])["Snapshots"][0]
    assert tags(snap)["cloudir:source-snapshot"] == source
    assert snap["Encrypted"]

    again = make_ctx(command="snapshot-volumes", execute=True)
    snapshot_volumes(again, instance, kms_key_id=key)
    assert again.done == 0


def test_kms_copy_dry_run(make_ctx, ec2, instance):
    ctx = make_ctx(command="snapshot-volumes")
    snapshot_volumes(ctx, instance, kms_key_id="alias/ir-evidence")
    assert ctx.planned == 2
    assert "<new snapshot of vol-" in ctx.out.getvalue()
    assert incident_snapshots(ec2) == []


def test_instance_without_volumes(make_ctx, ec2, instance, monkeypatch):
    from cloudir import ec2 as mod

    real = mod.describe_instance

    def no_volumes(ctx, instance_id):
        inst = real(ctx, instance_id)
        inst["BlockDeviceMappings"] = []
        return inst

    monkeypatch.setattr(mod, "describe_instance", no_volumes)
    ctx = make_ctx(command="snapshot-volumes", execute=True)
    assert snapshot_volumes(ctx, instance) == []
    assert "no EBS volumes" in ctx.out.getvalue()
