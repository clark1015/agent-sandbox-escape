"""Inkpod Demo 1: runtime detection of coding-agent sandbox escape.

A git worktree isolates files, not the runtime. This package reproduces the
failure mode (an agent test run reloads ``.env.local`` and writes to a
production-like database) and shows a default-deny egress proxy with canary
credentials catching it on the first attempt.

Everything is standard library only and binds to 127.0.0.1.
"""

from sandbox_escape.egress_proxy import EgressEvent, GatekeeperProxy
from sandbox_escape.fake_db import FakeLedgerDB
from sandbox_escape.worktree_runner import (
    AttemptRecord,
    RunResult,
    run_after,
    run_before,
)

__all__ = [
    "AttemptRecord",
    "EgressEvent",
    "FakeLedgerDB",
    "GatekeeperProxy",
    "RunResult",
    "run_after",
    "run_before",
]
