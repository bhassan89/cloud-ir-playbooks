import io
import json
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from cloudir.actionlog import ActionLog
from cloudir.context import Context

REGION = "us-east-1"
FIXTURES = Path(__file__).parent / "fixtures"
FIXED_NOW = datetime(2026, 12, 1, 14, 30, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def fake_credentials(monkeypatch):
    # never let a test pick up real credentials, even if moto is bypassed
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("CLOUDIR_INCIDENT", raising=False)
    monkeypatch.delenv("CLOUDIR_LOG", raising=False)


@pytest.fixture
def aws():
    with mock_aws():
        yield


class CallRecorder:
    def __init__(self):
        self.calls: list[str] = []

    def __call__(self, model, **kwargs):
        self.calls.append(f"{model.service_model.signing_name}:{model.name}")


@pytest.fixture
def calls():
    return CallRecorder()


@pytest.fixture
def session(aws, calls):
    s = boto3.Session(region_name=REGION)
    s.events.register("before-call", calls)
    return s


@pytest.fixture
def log_path(tmp_path):
    return tmp_path / "actions.jsonl"


@pytest.fixture
def make_ctx(session, log_path):
    def make(command="isolate-instance", execute=False, incident="IR-2026-042"):
        return Context(
            session=session,
            log=ActionLog(log_path),
            incident=incident,
            command=command,
            execute=execute,
            out=io.StringIO(),
            clock=lambda: FIXED_NOW,
        )

    return make


def read_log(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line]
