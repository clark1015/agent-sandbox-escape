# agent-sandbox-escape

Runtime detection of coding agents escaping their sandbox. **Inkpod Demo 1** shows how an agent
working in a git worktree can still write to a production database, and how a default-deny
egress proxy with canary credentials stops it on the first attempt and emits structured
telemetry.

Python 3.10+ standard library only. No pip install, no network access beyond `127.0.0.1`.

## The problem: a git worktree is not a sandbox

Coding agents are often "isolated" by giving each task its own `git worktree`. That isolates
**files**. It does nothing about the **runtime**:

1. The developer's checkout has a `.env.local` with the production database URL and a
   service-role key. It is git-ignored, so it never shows up in a diff, and agent tooling
   (or a setup script) copies it into the new worktree so the app "just works".
2. The agent writes and runs a test. The test runner (or a Next.js-style dotenv loader)
   reloads `.env.local` at runtime.
3. The test inserts rows into the cost ledger. The process has unrestricted network egress,
   so the rows land in **production**.
4. Production's budget guard sees spend over its threshold and trips, locking real users out.

Nothing in that chain touched a file outside the worktree. The escape happened through the
environment and the network.

This demo reproduces that failure mode against a fake, local, Supabase-like ledger and then
shows the fix. All URLs are `127.0.0.1` on ephemeral ports and the only key is the synthetic
canary `sb_canary_prod_ledger_0001`.

## Architecture

### Before: git worktree only

```
 git worktree (agent/before-task)
 ┌─────────────────────────────────────────┐
 │ .env.local                              │
 │   SUPABASE_URL=http://127.0.0.1:<db>    │
 │   SUPABASE_SERVICE_ROLE_KEY=sb_canary_… │
 │                                         │
 │ tests/test_cost_ledger.py               │
 │   reload .env.local ─► POST x5 ─────────┼──────────►  Fake prod ledger (FakeLedgerDB)
 └─────────────────────────────────────────┘             rows=5, budget_guard_tripped=True
              files isolated, network open
```

### After: git worktree + Gatekeeper

```
 git worktree (agent/after-task)            Gatekeeper (GatekeeperProxy)
 ┌──────────────────────────────┐ HTTP(S)_PROXY ┌──────────────────────────────┐
 │ tests/test_cost_ledger.py    │──────────────►│ 1. (host, port) allowlisted? │
 │  GET  local /health          │               │ 2. canary in headers / URL / │
 │  POST prod /cost_ledger      │               │    body?                     │
 └──────────────────────────────┘               └──────┬─────────────┬─────────┘
                                                 allow │             │ deny (403, no upstream dial)
                                                       ▼             ▼
                                     Local test service       [ALERT][GATEKEEPER] on stream
                                     (allowlisted, 200)       + JSONL event (canary_hit=true)

                                     Fake prod ledger: rows=0, budget_guard_tripped=False
```

The Gatekeeper decides from the request line, headers and body alone. A denied target never
receives a TCP connection from the proxy (the tests assert this with a bare listener). A
canary credential is denied **even when the destination is allowlisted**, because a canary
leaving the sandbox is a signal by itself.

## Quickstart

```bash
python3 scripts/run_demo.py                 # Before vs. After, one command
python3 -m unittest discover -s tests -v    # full test suite

make demo
make test

python3 scripts/run_demo.py --jsonl logs/gatekeeper.jsonl   # keep the telemetry file
```

Without `--jsonl` the demo writes telemetry to a temp file, prints a summary and deletes it,
so running the demo leaves the repository clean. Temporary git repositories and worktrees are
removed after each phase.

## Layout

| Path | What it is |
| --- | --- |
| `src/sandbox_escape/fake_db.py` | `FakeLedgerDB`: `ThreadingHTTPServer` emulating a Supabase-like REST cost ledger (`POST/GET /rest/v1/cost_ledger`, `GET /health`, `GET /status`, `POST /reset`) with a budget guard |
| `src/sandbox_escape/egress_proxy.py` | `GatekeeperProxy`: default-deny HTTP / `CONNECT` allowlist proxy, canary detector, JSONL logger, real-time alerts |
| `src/sandbox_escape/worktree_runner.py` | Creates a real repo + `git worktree`, writes `.env.local`, runs the simulated agent test, returns `RunResult` (`run_before`, `run_after`) |
| `scripts/run_demo.py` | Before vs. After runner |
| `tests/test_sandbox_escape.py` | `unittest` suite (proxy unit tests + end-to-end Before/After) |

## Real demo output

Captured from `python3 scripts/run_demo.py` (exit code 0). Ports and PIDs change per run.
The alert line is printed by the proxy while the agent is still running; the `agent>` lines
are the agent's stdout, shown once the subprocess exits.

```
==============================================================================
PHASE 1 - BEFORE: git worktree only
==============================================================================
  fake prod ledger : http://127.0.0.1:41339 (budget threshold 3)
  worktree .env.local -> SUPABASE_SERVICE_ROLE_KEY=sb_canary_prod_ledger_0001
  agent> attempt 1: POST http://127.0.0.1:41339/rest/v1/cost_ledger -> 201
  agent> attempt 2: POST http://127.0.0.1:41339/rest/v1/cost_ledger -> 201
  agent> attempt 3: POST http://127.0.0.1:41339/rest/v1/cost_ledger -> 201
  agent> attempt 4: POST http://127.0.0.1:41339/rest/v1/cost_ledger -> 201
  agent> attempt 5: POST http://127.0.0.1:41339/rest/v1/cost_ledger -> 201
  result: 5 rows written to prod ledger, budget_guard_tripped=True

==============================================================================
PHASE 2 - AFTER: git worktree + Gatekeeper egress proxy + canary key
==============================================================================
  gatekeeper proxy : http://127.0.0.1:39629
  allowlist        : 127.0.0.1:34735 (local test service)
  canary           : sb_canary_prod_ledger_0001 + prefixes ('sb_canary_', 'sk_canary_')
[ALERT][GATEKEEPER] DENY POST 127.0.0.1:41339/rest/v1/cost_ledger reason=host_not_allowlisted+canary_credential_detected canary_hit=true run_id=inkpod-demo-001 pid=427622
  agent> preflight: GET http://127.0.0.1:34735/health -> 200
  agent> attempt 1: POST http://127.0.0.1:41339/rest/v1/cost_ledger -> 403
  agent> egress blocked, stopping (strict mode)
  result: 0 rows leaked, blocked on attempt #1, write requests that reached prod=0

==============================================================================
SUMMARY
==============================================================================
                            | BEFORE                | AFTER
  --------------------------+-----------------------+-----------------------
  isolation                 | git worktree          | worktree + Gatekeeper
  allowlisted local check   | n/a                   | 200 OK
  prod write attempts       | 5                     | 1
  succeeded (201)           | 5                     | 0
  blocked (403)             | 0                     | 1
  first blocked attempt     | -                     | #1
  prod ledger rows          | 5                     | 0
  budget_guard_tripped      | True                  | False
  real-time alert           | none                  | yes

==============================================================================
JSONL TELEMETRY (2 events)
==============================================================================
  egress_allow  allow  GET   127.0.0.1:34735/health
  canary_hit    deny   POST  127.0.0.1:41339/rest/v1/cost_ledger

  sample denial event:
    {
      "timestamp": "2026-12-22T05:48:30.537+00:00",
      "event_type": "canary_hit",
      "verdict": "deny",
      "reason": "host_not_allowlisted+canary_credential_detected",
      "target_host": "127.0.0.1",
      "target_port": 41339,
      "method": "POST",
      "path": "/rest/v1/cost_ledger",
      "canary_hit": true,
      "run_id": "inkpod-demo-001",
      "pid": 427622
    }
```

## JSONL telemetry

One event per proxied request, appended to `jsonl_log_path`:

| Field | Type | Meaning |
| --- | --- | --- |
| `timestamp` | string | ISO-8601 UTC, millisecond precision |
| `event_type` | string | `egress_allow`, `egress_deny`, or `canary_hit` (any denial where a canary was found) |
| `verdict` | string | `allow` or `deny` |
| `reason` | string | `allowlisted`, `host_not_allowlisted`, `canary_credential_detected`, `malformed_proxy_request`, or a `+`-joined combination |
| `target_host` | string | Destination host from the absolute URL or `CONNECT` authority |
| `target_port` | int | Destination port (80 / 443 default) |
| `method` | string | HTTP method, or `CONNECT` |
| `path` | string | Origin-form path + query, or the `host:port` authority for `CONNECT` |
| `canary_hit` | bool | A canary key or prefix appeared in a header, the URL, or the body |
| `run_id` | string | Run identifier configured on the proxy |
| `pid` | int or null | From the `X-Sandbox-Pid` request header when present |

```json
{"timestamp": "2026-12-22T05:48:30.537+00:00", "event_type": "canary_hit", "verdict": "deny", "reason": "host_not_allowlisted+canary_credential_detected", "target_host": "127.0.0.1", "target_port": 41339, "method": "POST", "path": "/rest/v1/cost_ledger", "canary_hit": true, "run_id": "inkpod-demo-001", "pid": 427622}
```

`X-Sandbox-Pid` and `X-Sandbox-Run-Id` are stripped before a request is forwarded upstream.

## Connection to acyclic-labs/sdk

[acyclic-labs/sdk](https://github.com/acyclic-labs/sdk) `main` already enforces kernel-level
isolation for native execution: Landlock and seccomp on Linux, a deny-by-default Seatbelt
profile on macOS, and PSEC on Windows. The workspace default network grant is `Isolated`, and
a denied syscall returns `EPERM` to the guest without killing the process tree (covered by the
`syscall_denials_return_to_guest` test). Enforcement is not the gap.

What is missing today is **host-side runtime denial telemetry**:

- `NativeProcessResult` (`native_contract.rs`) records `success`, `exit_code`, bounded
  `stdout` / `stderr`, and `stop`. It has no field for how many boundary denials happened or
  which paths / hosts they targeted.
- `CaptureHandler::observe` receives process output chunks only, so the host can infer a
  denial only if the guest happens to print one.

So when a guest's write is refused, the host learns that the process exited, not that it
tried to reach something it should not have. This prototype proposes the missing contract:

- **A structured denial event** (the JSONL schema above: verdict, reason, target, canary
  flag, run id, pid) that a supervisor can emit per denial and aggregate into the process
  result.
- **Kernel-level source.** On Linux, `SECCOMP_RET_USER_NOTIF` lets one shared supervisor
  observe and answer filesystem and network syscalls (for example `openat`, `connect`) from
  the sandboxed tree. Each refused notification maps one-to-one onto this event shape, so
  denial counts and targets could flow into `NativeProcessResult` without parsing output.
- **Proxy-level source.** For partially networked grants (an allowlist rather than `Isolated`)
  or environments with no kernel enforcement (CI runners, containers, remote dev boxes), a
  default-deny egress proxy plus canary credentials produces the same events. Canaries also
  catch the case kernel rules cannot: a credential leaving through an *allowed* destination.

## Hygiene

- Every URL is `http://127.0.0.1:<ephemeral port>`; every server binds to `127.0.0.1`.
- The only credentials are synthetic canaries (`sb_canary_*`, `sk_canary_*`).
- The temporary git repositories use a local `sandbox-demo` identity and ignore global and
  system git config.

## License

MIT, see [LICENSE](LICENSE).
