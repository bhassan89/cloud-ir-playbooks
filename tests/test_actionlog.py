import json
import shutil
from datetime import UTC, datetime

import pytest
from conftest import FIXTURES

from cloudir.actionlog import GENESIS, ActionLog, record_hash


def test_empty_log_verifies(tmp_path):
    res = ActionLog(tmp_path / "missing.jsonl").verify()
    assert res.ok and res.records == 0


def test_append_chains_hashes(tmp_path):
    log = ActionLog(tmp_path / "a.jsonl")
    first = log.append(ts="t1", action="a", target="x", status="done")
    second = log.append(ts="t2", action="b", target="y", status="done")
    assert first["seq"] == 1 and first["prev"] == GENESIS
    assert second["seq"] == 2 and second["prev"] == first["hash"]
    assert second["hash"] == record_hash(second)
    assert log.verify().ok


def test_append_is_one_line_per_record(tmp_path):
    path = tmp_path / "a.jsonl"
    log = ActionLog(path)
    log.append(ts="t", action="a", target="x", detail="has\nnewline")
    log.append(ts="t", action="b", target="y")
    assert len(path.read_text().splitlines()) == 2


def test_datetimes_and_sets_are_serialised(tmp_path):
    log = ActionLog(tmp_path / "a.jsonl")
    when = datetime(2026, 12, 1, tzinfo=UTC)
    rec = log.append(ts="t", before={"at": when, "groups": {"sg-b", "sg-a"}})
    assert rec["before"] == {"at": "2026-12-01T00:00:00+00:00", "groups": ["sg-a", "sg-b"]}
    assert log.verify().ok


def test_none_fields_are_dropped(tmp_path):
    rec = ActionLog(tmp_path / "a.jsonl").append(ts="t", before=None, detail=None)
    assert "before" not in rec and "detail" not in rec


def test_unknown_field_rejected(tmp_path):
    with pytest.raises(ValueError, match="unknown log fields"):
        ActionLog(tmp_path / "a.jsonl").append(ts="t", seq=7)


def test_fixture_log_verifies():
    res = ActionLog(FIXTURES / "actions-isolation.jsonl").verify()
    assert res.ok and res.records == 10


def test_edit_is_detected():
    res = ActionLog(FIXTURES / "actions-tampered.jsonl").verify()
    assert not res.ok
    assert res.line == 5 and res.records == 4
    assert "hash mismatch" in res.error


def test_deleted_line_is_detected():
    res = ActionLog(FIXTURES / "actions-line-deleted.jsonl").verify()
    assert not res.ok and res.line == 4


def test_reorder_is_detected(tmp_path):
    lines = (FIXTURES / "actions-isolation.jsonl").read_text().splitlines()
    lines[2], lines[3] = lines[3], lines[2]
    path = tmp_path / "a.jsonl"
    path.write_text("\n".join(lines) + "\n")
    res = ActionLog(path).verify()
    assert not res.ok and res.line == 3


def test_rehashed_edit_breaks_the_next_link(tmp_path):
    # recomputing the edited record's own hash is not enough
    lines = (FIXTURES / "actions-isolation.jsonl").read_text().splitlines()
    rec = json.loads(lines[4])
    rec["before"]["groups"] = ["sg-0badc0ffee0000000"]
    rec["hash"] = record_hash(rec)
    lines[4] = json.dumps(rec)
    path = tmp_path / "a.jsonl"
    path.write_text("\n".join(lines) + "\n")
    res = ActionLog(path).verify()
    assert not res.ok and res.line == 6
    assert "prev does not match" in res.error


def test_garbage_line(tmp_path):
    path = tmp_path / "a.jsonl"
    shutil.copy(FIXTURES / "actions-isolation.jsonl", path)
    with path.open("a") as fh:
        fh.write("{not json\n")
    res = ActionLog(path).verify()
    assert not res.ok and "invalid JSON" in res.error


def test_append_continues_existing_chain(tmp_path):
    path = tmp_path / "a.jsonl"
    shutil.copy(FIXTURES / "actions-isolation.jsonl", path)
    rec = ActionLog(path).append(ts="t", action="restore")
    assert rec["seq"] == 11
    assert ActionLog(path).verify().ok
