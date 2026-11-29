import json
from datetime import UTC, datetime

import pytest
from conftest import FIXED_NOW, FIXTURES, read_log

from cloudir.ec2 import CloudIRError
from cloudir.iam import deny_before_policy, policy_name, revoke_iam_key

POLICY = "cloudir-revoke-sessions-IR-2026-042"


@pytest.fixture
def leaked_key(iam):
    iam.create_user(UserName="ci-deployer")
    return iam.create_access_key(UserName="ci-deployer")["AccessKey"]["AccessKeyId"]


def key_status(iam, user, key):
    keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    return next(k["Status"] for k in keys if k["AccessKeyId"] == key)


def test_deny_before_policy_shape():
    doc = deny_before_policy(datetime(2026, 12, 1, 14, 30, 5, tzinfo=UTC))
    stmt = doc["Statement"][0]
    assert stmt["Effect"] == "Deny"
    assert stmt["Action"] == "*" and stmt["Resource"] == "*"
    assert stmt["Condition"] == {"DateLessThan": {"aws:TokenIssueTime": "2026-12-01T14:30:05Z"}}


def test_deny_policy_matches_fixture():
    expected = json.loads((FIXTURES / "deny-before-policy.json").read_text())
    assert deny_before_policy(FIXED_NOW) == expected


def test_policy_name_is_safe():
    assert policy_name("IR 2026/042") == "cloudir-revoke-sessions-IR-2026-042"
    assert len(policy_name("x" * 300)) == 128


def test_revoke_key_dry_run(make_ctx, iam, leaked_key, log_path):
    ctx = make_ctx(command="revoke-iam-key")
    revoke_iam_key(ctx, leaked_key)
    assert key_status(iam, "ci-deployer", leaked_key) == "Active"
    assert iam.list_user_policies(UserName="ci-deployer")["PolicyNames"] == []
    assert ctx.planned == 2


def test_revoke_key_execute(make_ctx, iam, leaked_key, log_path):
    ctx = make_ctx(command="revoke-iam-key", execute=True)
    revoke_iam_key(ctx, leaked_key)
    assert key_status(iam, "ci-deployer", leaked_key) == "Inactive"
    doc = iam.get_user_policy(UserName="ci-deployer", PolicyName=POLICY)["PolicyDocument"]
    if isinstance(doc, str):
        doc = json.loads(doc)
    assert doc == deny_before_policy(FIXED_NOW)

    recs = read_log(log_path)
    observed = next(r for r in recs if r["action"] == "iam:GetAccessKeyLastUsed")
    assert observed["before"]["status"] == "Active"
    update = next(r for r in recs if r["action"] == "iam:UpdateAccessKey")
    assert update["before"]["status"] == "Active" and update["after"]["status"] == "Inactive"


def test_revoke_key_is_idempotent(make_ctx, iam, leaked_key):
    revoke_iam_key(make_ctx(command="revoke-iam-key", execute=True), leaked_key)
    ctx = make_ctx(command="revoke-iam-key", execute=True)
    revoke_iam_key(ctx, leaked_key)
    assert ctx.done == 0 and ctx.skipped == 2


def test_refresh_moves_cutoff(make_ctx, iam, leaked_key, log_path):
    revoke_iam_key(make_ctx(command="revoke-iam-key", execute=True), leaked_key)
    later = datetime(2026, 12, 2, 9, 0, 0, tzinfo=UTC)
    ctx = make_ctx(command="revoke-iam-key", execute=True)
    ctx.clock = lambda: later
    revoke_iam_key(ctx, leaked_key, refresh=True)
    doc = iam.get_user_policy(UserName="ci-deployer", PolicyName=POLICY)["PolicyDocument"]
    if isinstance(doc, str):
        doc = json.loads(doc)
    assert doc == deny_before_policy(later)
    put = [r for r in read_log(log_path) if r["action"] == "iam:PutUserPolicy"]
    assert put[-1]["before"]["previous_document"] == deny_before_policy(FIXED_NOW)


def test_wrong_user_is_refused(make_ctx, iam, leaked_key):
    iam.create_user(UserName="someone-else")
    with pytest.raises(CloudIRError, match="belongs to ci-deployer"):
        revoke_iam_key(make_ctx(execute=True), leaked_key, user="someone-else")
    assert key_status(iam, "ci-deployer", leaked_key) == "Active"


def test_hints_other_active_key_and_password(make_ctx, iam, leaked_key):
    other = iam.create_access_key(UserName="ci-deployer")["AccessKey"]["AccessKeyId"]
    iam.create_login_profile(UserName="ci-deployer", Password="Correct-Horse-9")
    ctx = make_ctx(command="revoke-iam-key")
    revoke_iam_key(ctx, leaked_key)
    out = ctx.out.getvalue()
    assert f"another active key {other}" in out
    assert "console password" in out


def test_no_hints_for_clean_user(make_ctx, leaked_key):
    ctx = make_ctx(command="revoke-iam-key")
    revoke_iam_key(ctx, leaked_key)
    out = ctx.out.getvalue()
    assert "another active key" not in out
    assert "console password" not in out
