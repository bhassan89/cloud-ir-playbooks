"""Shared state for one command run: session, mode, log, output."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, TextIO

from .actionlog import ActionLog


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


@dataclass
class Context:
    session: Any
    log: ActionLog
    incident: str
    command: str
    execute: bool = False
    out: TextIO = field(default_factory=lambda: sys.stdout)
    clock: Callable[[], datetime] = utcnow
    planned: int = 0
    done: int = 0
    skipped: int = 0
    _clients: dict[str, Any] = field(default_factory=dict)

    @property
    def mode(self) -> str:
        return "execute" if self.execute else "dry-run"

    def client(self, service: str, region: str | None = None) -> Any:
        key = f"{service}@{region or ''}"
        if key not in self._clients:
            kw = {"region_name": region} if region else {}
            self._clients[key] = self.session.client(service, **kw)
        return self._clients[key]

    def now(self) -> datetime:
        return self.clock()

    def say(self, msg: str) -> None:
        print(msg, file=self.out)

    def record(self, action: str, target: str, status: str, **kw: Any) -> dict[str, Any]:
        return self.log.append(
            ts=self.now().isoformat(),
            incident=self.incident,
            command=self.command,
            action=action,
            target=target,
            mode=self.mode,
            status=status,
            **kw,
        )

    def observe(self, action: str, target: str, state: Any, detail: str = "") -> None:
        """Record read-only state. Logged in both modes."""
        self.record(action, target, "observed", before=state, detail=detail or None)

    def skip(self, action: str, target: str, reason: str, before: Any = None) -> None:
        self.skipped += 1
        self.say(f"  skip     {action} {target}: {reason}")
        self.record(action, target, "skipped", before=before, detail=reason)

    def change(
        self,
        action: str,
        target: str,
        before: Any,
        after: Any,
        fn: Callable[[], Any],
        detail: str = "",
    ) -> Any:
        """Run fn if executing, otherwise only plan it. Both are logged.

        before/after describe the state change for humans and for restore.
        If fn raises, a failed record is written and the error re-raised.
        """
        label = f"{action} {target}" + (f": {detail}" if detail else "")
        if not self.execute:
            self.planned += 1
            self.say(f"  plan     {label}")
            self.record(
                action, target, "planned", before=before, after=after, detail=detail or None
            )
            return None
        try:
            result = fn()
        except Exception as exc:
            self.record(
                action, target, "failed", before=before, after=after, detail=f"{label}: {exc}"
            )
            raise
        self.done += 1
        self.say(f"  done     {label}")
        self.record(action, target, "done", before=before, after=after, detail=detail or None)
        return result

    def summary(self) -> str:
        if self.execute:
            return f"{self.done} change(s) made, {self.skipped} already in place"
        return (
            f"dry run: {self.planned} change(s) planned, {self.skipped} already in place; "
            "re-run with --execute to apply"
        )
