"""Append-only JSONL action log with a hash chain.

Every record carries the hash of the record before it, so deleting, reordering
or editing a line breaks verification from that point on. This does not stop
someone with write access from rewriting the whole file; ship the log somewhere
append-only (S3 with object lock, a ticket) if that matters.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64

# Fields a caller may set. seq, prev and hash are filled in by the log.
RECORD_FIELDS = (
    "ts",
    "incident",
    "command",
    "action",
    "target",
    "mode",
    "status",
    "before",
    "after",
    "detail",
)


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=_default).encode()


def _default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, (set, frozenset)):
        return sorted(obj)
    raise TypeError(f"not JSON serializable: {type(obj).__name__}")


def record_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


@dataclass
class VerifyResult:
    ok: bool
    records: int
    error: str = ""
    line: int = 0


class ActionLog:
    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)

    def records(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    yield json.loads(line)

    def _tail(self) -> tuple[int, str]:
        seq, prev = 0, GENESIS
        for rec in self.records():
            seq, prev = rec["seq"], rec["hash"]
        return seq, prev

    def append(self, **fields: Any) -> dict[str, Any]:
        unknown = set(fields) - set(RECORD_FIELDS)
        if unknown:
            raise ValueError(f"unknown log fields: {sorted(unknown)}")
        seq, prev = self._tail()
        record: dict[str, Any] = {"seq": seq + 1}
        for name in RECORD_FIELDS:
            if name in fields and fields[name] is not None:
                record[name] = fields[name]
        record["prev"] = prev
        # round-trip so datetimes and sets are stored exactly as hashed
        record = json.loads(_canonical(record))
        record["hash"] = record_hash(record)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return record

    def verify(self) -> VerifyResult:
        prev, expected_seq, n = GENESIS, 1, 0
        if not self.path.exists():
            return VerifyResult(ok=True, records=0)
        with self.path.open(encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError as exc:
                    return VerifyResult(False, n, f"invalid JSON: {exc.msg}", lineno)
                if rec.get("seq") != expected_seq:
                    return VerifyResult(
                        False, n, f"seq {rec.get('seq')} where {expected_seq} expected", lineno
                    )
                if rec.get("prev") != prev:
                    return VerifyResult(False, n, "prev does not match previous hash", lineno)
                if rec.get("hash") != record_hash(rec):
                    return VerifyResult(False, n, "hash mismatch, record was modified", lineno)
                prev, expected_seq, n = rec["hash"], expected_seq + 1, n + 1
        return VerifyResult(ok=True, records=n)
