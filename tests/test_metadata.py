import hashlib
import json

from conftest import read_log

from cloudir.ec2 import capture_metadata


def test_writes_files_and_manifest(make_ctx, instance, tmp_path, log_path):
    out = tmp_path / "evidence"
    ctx = make_ctx(command="capture-metadata")
    files = capture_metadata(ctx, instance, out)

    assert set(files) == {
        "instance.json",
        "metadata-options.json",
        "console-output.txt",
        "user-data.txt",
        "security-groups.json",
        "volumes.json",
    }
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["instance"] == instance
    assert manifest["captured_at"] == "2026-12-01T14:30:00+00:00"
    for name, digest in manifest["files"].items():
        assert hashlib.sha256((out / name).read_bytes()).hexdigest() == digest

    assert (out / "user-data.txt").read_text() == "#!/bin/bash\necho hello\n"
    assert json.loads((out / "instance.json").read_text())["InstanceId"] == instance
    assert len(json.loads((out / "security-groups.json").read_text())) == 2

    captured = [r for r in read_log(log_path) if r["status"] == "captured"]
    assert len(captured) == 6
    assert {r["after"]["sha256"] for r in captured} == set(files.values())


def test_capture_is_read_only(make_ctx, instance, tmp_path, calls):
    calls.calls.clear()
    capture_metadata(make_ctx(command="capture-metadata"), instance, tmp_path)
    ops = {c.split(":", 1)[1] for c in calls.calls}
    assert all(op.startswith(("Describe", "Get")) for op in ops), ops
