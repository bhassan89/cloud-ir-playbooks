"""docs/iam-policy.json must allow every call cloudir makes, and nothing it does not need."""

import json
from pathlib import Path

import pytest

from cloudir.ec2 import capture_metadata, isolate_instance, snapshot_volumes
from cloudir.iam import revoke_iam_key, revoke_role_sessions
from cloudir.permissions import PERMISSIONS, all_actions
from cloudir.restore import restore_instance

POLICY = Path(__file__).parent.parent / "docs" / "iam-policy.json"


def policy_actions():
    doc = json.loads(POLICY.read_text())
    actions = set()
    for stmt in doc["Statement"]:
        assert stmt["Effect"] == "Allow"
        acts = stmt["Action"]
        actions.update([acts] if isinstance(acts, str) else acts)
    return actions


def test_policy_has_no_wildcards():
    for action in policy_actions():
        assert "*" not in action, action


def test_policy_matches_permissions_table():
    assert policy_actions() == all_actions()


def test_mutating_actions_are_scoped():
    doc = json.loads(POLICY.read_text())
    for stmt in doc["Statement"]:
        acts = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
        writes = [
            a
            for a in acts
            if a.split(":")[1].startswith(("Put", "Update", "Modify", "Detach", "Deregister"))
        ]
        if writes:
            assert stmt["Resource"] != "*" or "Condition" in stmt, stmt["Sid"]


def iam_action(call):
    service, op = call.split(":")
    return f"{service}:{op}"


@pytest.fixture
def everything(make_ctx, session, iam, instance, target_group):
    iam.create_user(UserName="dev")
    key = iam.create_access_key(UserName="dev")["AccessKey"]["AccessKeyId"]
    iam.create_role(RoleName="app", AssumeRolePolicyDocument="{}")
    kms = session.client("kms").create_key()["KeyMetadata"]["KeyId"]
    return {"key": key, "kms": kms}


def test_calls_made_are_in_permissions(make_ctx, calls, instance, everything, tmp_path):
    calls.calls.clear()
    seen: dict[str, set[str]] = {}

    def run(command, fn, *args, **kw):
        before = len(calls.calls)
        fn(make_ctx(command=command, execute=True), *args, **kw)
        seen.setdefault(command, set()).update(iam_action(c) for c in calls.calls[before:])

    run("isolate-instance", isolate_instance, instance, deregister_targets=True)
    run("snapshot-volumes", snapshot_volumes, instance, kms_key_id=everything["kms"])
    run("capture-metadata", capture_metadata, instance, tmp_path)
    run("revoke-iam-key", revoke_iam_key, everything["key"])
    run("revoke-role-sessions", revoke_role_sessions, "app")
    run("restore", restore_instance, instance)

    for command, actions in seen.items():
        missing = actions - set(PERMISSIONS[command])
        assert not missing, f"{command} calls {sorted(missing)} not listed in permissions.py"
