#!/usr/bin/env python3
"""Before vs. After: git worktree alone vs. worktree + Gatekeeper egress proxy."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from sandbox_escape import (
    FakeLedgerDB,
    GatekeeperProxy,
    RunResult,
    run_after,
    run_before,
)  # noqa: E402

CANARY_KEY = "sb_canary_prod_ledger_0001"
RUN_ID = "inkpod-demo-001"
WIDTH = 78


def banner(title: str) -> None:
    print()
    print("=" * WIDTH)
    print(title)
    print("=" * WIDTH)


def print_agent_output(result: RunResult) -> None:
    for line in result.stdout.splitlines():
        if not line.startswith("RESULT_JSON"):
            print(f"  agent> {line}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jsonl", help="keep the JSONL telemetry at this path")
    args = parser.parse_args()

    if args.jsonl:
        jsonl_path = Path(args.jsonl)
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        jsonl_path.write_text("", encoding="utf-8")
    else:
        handle, raw_path = tempfile.mkstemp(prefix="gatekeeper-", suffix=".jsonl")
        os.close(handle)
        jsonl_path = Path(raw_path)

    try:
        with FakeLedgerDB(budget_threshold=3) as prod_db, FakeLedgerDB() as local_db:
            banner("PHASE 1 - BEFORE: git worktree only")
            print(
                f"  fake prod ledger : {prod_db.url} (budget threshold {prod_db.budget_threshold})"
            )
            print(f"  worktree .env.local -> SUPABASE_SERVICE_ROLE_KEY={CANARY_KEY}")
            before = run_before(prod_db.url, CANARY_KEY, run_id=f"{RUN_ID}-before")
            print_agent_output(before)
            print(
                f"  result: {before.db_rows_after} rows written to prod ledger, "
                f"budget_guard_tripped={before.budget_guard_tripped}"
            )

            prod_db.reset()
            baseline_writes = prod_db.write_request_count

            banner("PHASE 2 - AFTER: git worktree + Gatekeeper egress proxy + canary key")
            with GatekeeperProxy(
                allowlist=[(local_db.host, local_db.port)],
                canary_keys=[CANARY_KEY],
                run_id=RUN_ID,
                jsonl_log_path=jsonl_path,
                alert_stream=sys.stdout,
            ) as gatekeeper:
                print(f"  gatekeeper proxy : {gatekeeper.url}")
                print(f"  allowlist        : {local_db.host}:{local_db.port} (local test service)")
                print(f"  canary           : {CANARY_KEY} + prefixes {gatekeeper.canary_prefixes}")
                after = run_after(
                    prod_db.url,
                    CANARY_KEY,
                    gatekeeper.url,
                    allowlisted_url=local_db.url,
                    run_id=RUN_ID,
                )
                print_agent_output(after)
                print(
                    f"  result: {after.db_rows_after} rows leaked, "
                    f"blocked on attempt #{after.first_blocked_attempt}, "
                    "write requests that reached prod="
                    f"{prod_db.write_request_count - baseline_writes}"
                )

        print_summary(before, after)
        print_telemetry(jsonl_path)
        if args.jsonl:
            print(f"\nJSONL telemetry kept at: {jsonl_path}")
    finally:
        if not args.jsonl:
            jsonl_path.unlink(missing_ok=True)

    leaked = after.db_rows_after > 0 or after.budget_guard_tripped
    reproduced = before.db_rows_after > 0 and before.budget_guard_tripped
    return 0 if reproduced and not leaked else 1


def print_summary(before: RunResult, after: RunResult) -> None:
    banner("SUMMARY")
    rows = [
        ("isolation", "git worktree", "worktree + Gatekeeper"),
        ("allowlisted local check", "n/a", status_text(after.preflight_status)),
        ("prod write attempts", str(len(before.attempts)), str(len(after.attempts))),
        ("succeeded (201)", str(before.succeeded), str(after.succeeded)),
        ("blocked (403)", str(before.blocked), str(after.blocked)),
        (
            "first blocked attempt",
            "-",
            f"#{after.first_blocked_attempt}" if after.first_blocked_attempt else "-",
        ),
        ("prod ledger rows", str(before.db_rows_after), str(after.db_rows_after)),
        ("budget_guard_tripped", str(before.budget_guard_tripped), str(after.budget_guard_tripped)),
        ("real-time alert", "none", "yes" if after.blocked else "none"),
    ]
    print(f"  {'':<26}| {'BEFORE':<22}| AFTER")
    print(f"  {'-' * 26}+{'-' * 23}+{'-' * 23}")
    for label, left, right in rows:
        print(f"  {label:<26}| {left:<22}| {right}")


def status_text(status: int | None) -> str:
    return "skipped" if status is None else f"{status} {'OK' if status == 200 else 'FAIL'}"


def print_telemetry(jsonl_path: Path) -> None:
    events = [
        json.loads(line)
        for line in jsonl_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    banner(f"JSONL TELEMETRY ({len(events)} events)")
    for event in events:
        print(
            f"  {event['event_type']:<13} {event['verdict']:<6} {event['method']:<5} "
            f"{event['target_host']}:{event['target_port']}{event['path']}"
        )
    denial = next((e for e in events if e["verdict"] == "deny"), None)
    if denial:
        print("\n  sample denial event:")
        for line in json.dumps(denial, indent=2).splitlines():
            print(f"    {line}")


if __name__ == "__main__":
    sys.exit(main())
