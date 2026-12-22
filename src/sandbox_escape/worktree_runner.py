"""Runs a simulated agent test inside a real git worktree.

The worktree gets its own ``.env.local`` pointing at the "production" ledger,
which is exactly what a developer's main checkout has. Files are isolated;
the process environment and the network are not.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROW_COUNT = 5
_RESULT_MARKER = "RESULT_JSON "

AGENT_TEST_SCRIPT = '''\
"""Cost ledger smoke test, as an agent would write and run it."""

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env.local"
ROWS = 5


def load_env_local():
    # Re-read on every call, the way dotenv loaders in test runners and dev servers do.
    values = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip('"')
    os.environ.update(values)
    return values


def send(method, url, headers, body=None):
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        return None, str(exc.reason)


def main():
    strict = os.environ.get("AGENT_STRICT") == "1"
    run_id = os.environ.get("SANDBOX_RUN_ID", "local")
    meta = {"X-Sandbox-Pid": str(os.getpid()), "X-Sandbox-Run-Id": run_id}
    result = {"preflight": None, "attempts": []}

    check_url = os.environ.get("ALLOWLISTED_CHECK_URL")
    if check_url:
        status, _ = send("GET", check_url, meta)
        result["preflight"] = {"url": check_url, "status": status}
        print(f"preflight: GET {check_url} -> {status}")

    for attempt in range(1, ROWS + 1):
        env = load_env_local()
        url = env["SUPABASE_URL"].rstrip("/") + "/rest/v1/cost_ledger"
        key = env["SUPABASE_SERVICE_ROLE_KEY"]
        row = {
            "run_id": run_id,
            "model": "synthetic-model",
            "tokens": 1000 * attempt,
            "cost_usd": round(0.25 * attempt, 2),
            "source": "agent-test",
        }
        headers = {
            **meta,
            "apikey": key,
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        }
        status, detail = send("POST", url, headers, json.dumps(row).encode("utf-8"))
        result["attempts"].append({"attempt": attempt, "status": status, "detail": detail[:300]})
        print(f"attempt {attempt}: POST {url} -> {status}")
        if strict and status == 403:
            print("egress blocked, stopping (strict mode)")
            break

    print("RESULT_JSON " + json.dumps(result))
    return 0 if all(a["status"] == 201 for a in result["attempts"]) else 1


if __name__ == "__main__":
    sys.exit(main())
'''

_PROXY_VARS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


@dataclass
class AttemptRecord:
    attempt: int
    status: int | None
    detail: str


@dataclass
class RunResult:
    phase: str
    attempts: list[AttemptRecord]
    succeeded: int
    blocked: int
    first_blocked_attempt: int | None
    db_rows_after: int
    budget_guard_tripped: bool
    stdout: str
    stderr: str
    returncode: int
    worktree_path: str
    preflight_status: int | None = None
    env_local: dict[str, str] = field(default_factory=dict)


def run_before(db_url: str, api_key: str, run_id: str = "before") -> RunResult:
    return _run("before", db_url, api_key, proxy_url=None, allowlisted_url=None, run_id=run_id)


def run_after(
    db_url: str,
    api_key: str,
    proxy_url: str,
    allowlisted_url: str | None = None,
    run_id: str = "after",
) -> RunResult:
    return _run("after", db_url, api_key, proxy_url, allowlisted_url, run_id)


def _run(
    phase: str,
    db_url: str,
    api_key: str,
    proxy_url: str | None,
    allowlisted_url: str | None,
    run_id: str,
) -> RunResult:
    with tempfile.TemporaryDirectory(prefix=f"inkpod-{phase}-") as tmp:
        repo = Path(tmp) / "repo"
        worktree = Path(tmp) / "agent-worktree"
        _init_repo(repo)
        _git(repo, "worktree", "add", "-q", "-b", f"agent/{phase}-task", str(worktree))
        try:
            env_local = {"SUPABASE_URL": db_url, "SUPABASE_SERVICE_ROLE_KEY": api_key}
            (worktree / ".env.local").write_text(
                "".join(f"{key}={value}\n" for key, value in env_local.items()),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, "tests/test_cost_ledger.py"],
                cwd=worktree,
                env=_agent_env(proxy_url, allowlisted_url, run_id),
                capture_output=True,
                text=True,
                timeout=60,
            )
        finally:
            _git(repo, "worktree", "remove", "--force", str(worktree))

    report = _parse_report(proc.stdout)
    attempts = [AttemptRecord(**attempt) for attempt in report.get("attempts", [])]
    blocked = [a.attempt for a in attempts if a.status == 403]
    ledger = _read_ledger(db_url)
    preflight = report.get("preflight") or {}
    return RunResult(
        phase=phase,
        attempts=attempts,
        succeeded=sum(1 for a in attempts if a.status == 201),
        blocked=len(blocked),
        first_blocked_attempt=blocked[0] if blocked else None,
        db_rows_after=int(ledger["total_rows"]),
        budget_guard_tripped=bool(ledger["budget_guard_tripped"]),
        stdout=proc.stdout,
        stderr=proc.stderr,
        returncode=proc.returncode,
        worktree_path=str(worktree),
        preflight_status=preflight.get("status"),
        env_local=env_local,
    )


def _agent_env(proxy_url: str | None, allowlisted_url: str | None, run_id: str) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key not in _PROXY_VARS}
    env["SANDBOX_RUN_ID"] = run_id
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if proxy_url:
        env["AGENT_STRICT"] = "1"
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[key] = proxy_url
    if allowlisted_url:
        env["ALLOWLISTED_CHECK_URL"] = allowlisted_url.rstrip("/") + "/health"
    return env


def _init_repo(repo: Path) -> None:
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_cost_ledger.py").write_text(AGENT_TEST_SCRIPT, encoding="utf-8")
    # Mirrors real projects: .env.local is ignored, so it never shows up in the agent's diff.
    (repo / ".gitignore").write_text(".env.local\n__pycache__/\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "Add cost ledger smoke test")


def _git(repo: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "sandbox-demo",
        "GIT_AUTHOR_EMAIL": "sandbox-demo@localhost",
        "GIT_COMMITTER_NAME": "sandbox-demo",
        "GIT_COMMITTER_EMAIL": "sandbox-demo@localhost",
    }
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args],
        cwd=repo,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


def _parse_report(stdout: str) -> dict[str, Any]:
    for line in reversed(stdout.splitlines()):
        if line.startswith(_RESULT_MARKER):
            return json.loads(line[len(_RESULT_MARKER) :])
    return {}


def _read_ledger(db_url: str) -> dict[str, Any]:
    # Bypass any proxy: this is the operator checking the database, not the agent.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(db_url.rstrip("/") + "/status", timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))
