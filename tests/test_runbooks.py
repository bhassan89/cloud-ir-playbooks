"""Runbooks are only useful if the commands in them still parse."""

import re
import shlex
from pathlib import Path

import pytest

from cloudir.cli import build_parser

ROOT = Path(__file__).parent.parent
RUNBOOKS = sorted((ROOT / "runbooks").glob("*.md"))
DOCS = [*RUNBOOKS, ROOT / "README.md"]


def cloudir_commands(path):
    in_code = False
    for line in path.read_text().splitlines():
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        stripped = line.strip()
        if in_code and re.match(r"^(\$ )?cloudir \S", stripped):
            stripped = stripped.removeprefix("$ ")
            yield stripped.split("#", 1)[0].strip()


def test_there_are_four_runbooks():
    assert {p.stem for p in RUNBOOKS} == {
        "compromised-ec2",
        "leaked-access-key",
        "compromised-iam-role",
        "s3-data-exposure",
    }


@pytest.mark.parametrize("path", RUNBOOKS, ids=lambda p: p.stem)
def test_runbook_sections(path):
    text = path.read_text()
    for heading in ("## Decision tree", "## Steps", "## Evidence checklist", "## Recovery"):
        assert heading in text, f"{path.name} missing {heading}"
    assert "- [ ]" in text


@pytest.mark.parametrize("path", DOCS, ids=lambda p: p.name)
def test_documented_commands_parse(path):
    parser = build_parser()
    commands = list(cloudir_commands(path))
    if path.name != "s3-data-exposure.md":
        assert commands, f"no cloudir commands in {path.name}"
    for cmd in commands:
        argv = shlex.split(cmd)[1:]
        if argv in (["--version"], ["--help"]):
            continue
        try:
            parser.parse_args(argv)
        except SystemExit as exc:  # argparse exits on bad input
            pytest.fail(f"{path.name}: `{cmd}` does not parse ({exc})")


def test_cloudir_commands_found_in_ec2_runbook():
    cmds = [c.split()[1] for c in cloudir_commands(ROOT / "runbooks" / "compromised-ec2.md")]
    for expected in ("capture-metadata", "snapshot-volumes", "isolate-instance", "restore"):
        assert expected in cmds
