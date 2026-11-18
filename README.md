# cloud-ir-playbooks

`cloudir`, a small AWS incident response containment tool, and the runbooks that use it.
It does the first, time-critical steps of an incident the same way every time, and writes
down what it did and what things looked like before.

Every command is a dry run unless you pass `--execute`.

## Usage

```
python3 -m venv .venv && .venv/bin/pip install -e .

export CLOUDIR_INCIDENT=IR-2026-042
export CLOUDIR_LOG=$HOME/ir/IR-2026-042/actions.jsonl

cloudir isolate-instance i-0abc123def4567890
cloudir isolate-instance i-0abc123def4567890 --detach-asg --deregister-targets --execute
cloudir log verify
```

`isolate-instance` turns on termination protection, optionally takes the instance out of its
auto scaling group and target groups, moves every network interface onto an empty
`cloudir-quarantine` security group and tags the instance. Each step is written to the action
log with the state before it, and the log is hash-chained so `cloudir log verify` notices
edits.

## Development

```
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/ruff check .
.venv/bin/pytest
```

Tests run against moto. Nothing talks to AWS.
