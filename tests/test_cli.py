import io
import shutil

import pytest
from conftest import FIXED_NOW, FIXTURES, groups_of, read_log

from cloudir import __version__
from cloudir.cli import EXIT_ERROR, EXIT_LOG_BROKEN, EXIT_OK, EXIT_USAGE, main


@pytest.fixture
def run(session, log_path):
    def run(*argv):
        out, err = io.StringIO(), io.StringIO()
        code = main(
            [*argv, "--log", str(log_path)] if argv[0] != "log" else [*argv],
            session_factory=lambda profile, region: session,
            out=out,
            err=err,
            clock=lambda: FIXED_NOW,
        )
        return code, out.getvalue(), err.getvalue()

    return run


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_incident_is_required(run, instance):
    code, _, err = run("isolate-instance", instance)
    assert code == EXIT_USAGE
    assert "--incident" in err


def test_incident_from_env(run, instance, monkeypatch, log_path):
    monkeypatch.setenv("CLOUDIR_INCIDENT", "IR-ENV-1")
    code, _, _ = run("isolate-instance", instance)
    assert code == EXIT_OK
    assert {r["incident"] for r in read_log(log_path)} == {"IR-ENV-1"}


def test_dry_run_is_default(run, ec2, instance):
    before = groups_of(ec2, instance)
    code, out, _ = run("isolate-instance", instance, "--incident", "IR-1")
    assert code == EXIT_OK
    assert out.startswith("[dry-run] isolate-instance as arn:aws:")
    assert "re-run with --execute" in out
    assert groups_of(ec2, instance) == before


def test_execute_then_restore(run, ec2, instance, log_path):
    before = groups_of(ec2, instance)
    code, out, _ = run("isolate-instance", instance, "--incident", "IR-1", "--execute")
    assert code == EXIT_OK, out
    assert groups_of(ec2, instance) != before
    code, out, _ = run("restore", instance, "--incident", "IR-1", "--execute")
    assert code == EXIT_OK, out
    assert groups_of(ec2, instance) == before

    recs = read_log(log_path)
    assert recs[0]["action"] == "sts:GetCallerIdentity"
    assert recs[0]["before"]["account"] == "123456789012"
    code, out, _ = run("log", "verify", "--log", str(log_path))
    assert code == EXIT_OK
    assert f"ok: {len(recs)} record(s)" in out


def test_expect_account_mismatch(run, ec2, instance):
    before = groups_of(ec2, instance)
    code, _, err = run(
        "isolate-instance",
        instance,
        "--incident",
        "IR-1",
        "--execute",
        "--expect-account",
        "999999999999",
    )
    assert code == EXIT_ERROR
    assert "expected 999999999999" in err
    assert groups_of(ec2, instance) == before


def test_expect_account_match(run, instance):
    code, _, _ = run(
        "isolate-instance", instance, "--incident", "IR-1", "--expect-account", "123456789012"
    )
    assert code == EXIT_OK


def test_refuses_to_append_to_broken_log(run, instance, log_path):
    shutil.copy(FIXTURES / "actions-tampered.jsonl", log_path)
    code, _, err = run("isolate-instance", instance, "--incident", "IR-1")
    assert code == EXIT_LOG_BROKEN
    assert "refusing to append" in err


def test_unknown_instance_is_an_error(run):
    code, _, err = run("isolate-instance", "i-0123456789abcdef0", "--incident", "IR-1")
    assert code == EXIT_ERROR
    assert "cloudir:" in err


def test_restore_without_isolation(run, instance):
    code, _, err = run("restore", instance, "--incident", "IR-1", "--execute")
    assert code == EXIT_ERROR
    assert "no executed isolate-instance" in err


def test_capture_metadata_default_dir(run, instance, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, out, _ = run("capture-metadata", instance, "--incident", "IR-1")
    assert code == EXIT_OK
    assert (tmp_path / "evidence" / "IR-1" / instance / "manifest.json").exists()


def test_snapshot_and_revoke_commands(run, iam, instance):
    iam.create_user(UserName="dev")
    key = iam.create_access_key(UserName="dev")["AccessKey"]["AccessKeyId"]
    iam.create_role(RoleName="app", AssumeRolePolicyDocument="{}")
    for argv in (
        ("snapshot-volumes", instance, "--execute", "--wait"),
        ("revoke-iam-key", key, "--execute"),
        ("revoke-role-sessions", "app", "--execute"),
    ):
        code, out, err = run(*argv, "--incident", "IR-1")
        assert code == EXIT_OK, err
        assert "change(s) made" in out


def test_log_show_filters_by_incident(run, instance, log_path):
    run("isolate-instance", instance, "--incident", "IR-1")
    run("isolate-instance", instance, "--incident", "IR-2")
    code, out, _ = run("log", "show", "--log", str(log_path), "--incident", "IR-2")
    assert code == EXIT_OK
    lines = out.strip().splitlines()
    assert lines and all("dry-run" in line for line in lines)
    assert len(lines) == len([r for r in read_log(log_path) if r["incident"] == "IR-2"])


@pytest.mark.parametrize(
    ("fixture", "code", "message"),
    [
        ("actions-isolation.jsonl", EXIT_OK, "ok: 10 record(s)"),
        ("actions-tampered.jsonl", EXIT_LOG_BROKEN, "line 5: hash mismatch"),
        ("actions-line-deleted.jsonl", EXIT_LOG_BROKEN, "line 4: seq 5 where 4 expected"),
    ],
)
def test_log_verify_fixtures(run, fixture, code, message):
    got, out, err = run("log", "verify", "--log", str(FIXTURES / fixture))
    assert got == code
    assert message in out + err
