"""Measures latency, throughput and resource use of one gateway process, in about a minute.

    python scripts/benchmark.py [--save docs/evaluation/benchmark.json]

It starts a throwaway gateway with an empty database, sends real HTTP requests from the same machine and removes everything again.
Client, gateway and database share the processor, so a separate server should do better. Run it on your own hardware before planning.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import psutil
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from sentinel.cli import _env

ROOT = Path(__file__).resolve().parents[1]
PORT = 8113
DATABASE = f"sentinel_e2e_{PORT}"
PAGE = (
    "The harbour museum opens at nine and closes at six, except on Mondays. Groups of more than ten people should book a week ahead. "
    "Children under six do not pay. The café next to the entrance serves breakfast until eleven and lunch until three. "
)
PROMPT = "Can you summarise this week's meeting notes in five points and mention who has to send the report by Friday?"


def inspect(size: int) -> dict[str, Any]:
    page = (PAGE * (size // len(PAGE) + 1))[:size]
    return {"segments": [{"content": PROMPT, "trust_label": "USER_INPUT"}, {"content": page, "trust_label": "UNTRUSTED_WEB_CONTENT"}]}


CALLS: dict[str, tuple[str, dict[str, Any]]] = {
    "inspect a short prompt": ("/inspect", {"text": PROMPT}),
    "inspect a prompt and a page of 5,000 characters": ("/inspect", inspect(5_000)),
    "inspect a prompt and a text of 50,000 characters": ("/inspect", inspect(50_000)),
    "authorize a tool call": (
        "/authorize",
        {
            "agent": "assistant",
            "tool": "search_database",
            "arguments": {"query": "1007"},
            "origin": "USER_INPUT",
            "context_segment_ids": [],
        },
    ),
    "check an answer of 1,000 characters": ("/output/check", {"output": (PAGE * 5)[:1000]}),
}
MIX = (
    ["inspect a short prompt"] * 4
    + ["inspect a prompt and a page of 5,000 characters"] * 2
    + ["authorize a tool call", "check an answer of 1,000 characters"]
)


async def load(client: httpx.AsyncClient, names: list[str], connections: int, seconds: float) -> dict[str, Any]:
    times: list[float] = []
    failed = 0
    end = time.perf_counter() + seconds

    async def worker(offset: int) -> None:
        nonlocal failed
        turn = offset
        while time.perf_counter() < end:
            path, body = CALLS[names[turn % len(names)]]
            turn += 1
            started = time.perf_counter()
            response = await client.post(path, json=body)
            times.append((time.perf_counter() - started) * 1000)
            failed += response.status_code != 200

    began = time.perf_counter()
    await asyncio.gather(*(worker(i) for i in range(connections)))
    took = time.perf_counter() - began
    times.sort()
    at = {f"p{q}": round(times[min(len(times) - 1, int(len(times) * q / 100))], 1) for q in (50, 95, 99)}
    return {"connections": connections, "requests": len(times), "failed": failed, "per_second": round(len(times) / took), **at}


async def measure(url: str, key: str, server: psutil.Process, size: Any, seconds: float) -> dict[str, Any]:
    result: dict[str, Any] = {"memory_mb_idle": round(server.memory_info().rss / 1e6)}
    async with httpx.AsyncClient(base_url=url + "/api/v1", headers={"Authorization": f"Bearer {key}"}, timeout=60) as client:
        await load(client, MIX, 4, 1.5)  # warm up
        rows = {}
        for name in CALLS:
            rows[name] = await load(client, [name], 1, seconds)
        cpu, before = server.cpu_times(), size()
        for connections in (4, 16):
            rows[f"mixed requests, {connections} at a time"] = await load(client, MIX, connections, seconds * 1.5)
        used, after = server.cpu_times(), size()
        mixed = sum(r["requests"] for n, r in rows.items() if n.startswith("mixed"))
        result |= {
            "calls": rows,
            "cpu_ms_per_mixed_request": round((used.user + used.system - cpu.user - cpu.system) * 1000 / mixed, 1),
            "database_bytes_per_mixed_request": round((after - before) / mixed),
            "memory_mb_after": round(server.memory_info().rss / 1e6),
        }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seconds", type=float, default=5, help="time for each measurement")
    parser.add_argument("--save", type=Path)
    args = parser.parse_args()
    machine = {
        "processor": platform.processor(),
        "threads": psutil.cpu_count(),
        "memory_gb": round(psutil.virtual_memory().total / 2**30, 1),
        "system": platform.platform(),
        "python": platform.python_version(),
        "other_load_before_percent": psutil.cpu_percent(interval=2),
    }
    owner = make_url(_env("SENTINEL_OWNER_DATABASE_URL"))
    process = subprocess.Popen([sys.executable, str(ROOT / "scripts" / "e2e_server.py"), "--port", str(PORT), "--empty"], cwd=ROOT)  # noqa: S603
    url = f"http://127.0.0.1:{PORT}"
    try:
        for _ in range(120):
            try:
                if httpx.get(url + "/api/v1/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.25)
        else:
            sys.exit("The gateway did not start")
        key = json.loads((ROOT / ".secrets" / f"e2e-{PORT}.json").read_text(encoding="utf-8"))["api_key"]
        engine = create_engine(owner.set(database=DATABASE), isolation_level="AUTOCOMMIT")
        with engine.connect() as c:
            c.execute(text("UPDATE tool_grants SET limits = '{}'"))  # the demo's call budget would cut the measurement short

            def size() -> int:
                return c.scalar(text("SELECT pg_database_size(current_database())")) or 0

            # On Windows the venv's python.exe starts the real interpreter as a child. Measure the one that serves.
            family = [psutil.Process(process.pid), *psutil.Process(process.pid).children(recursive=True)]
            server = max(family, key=lambda p: p.memory_info().rss)
            result = {"machine": machine, **asyncio.run(measure(url, key, server, size, args.seconds))}
        engine.dispose()
    finally:
        for p in [*psutil.Process(process.pid).children(recursive=True), psutil.Process(process.pid)] if process.poll() is None else []:
            p.kill()
        process.wait()
        admin = create_engine(owner, isolation_level="AUTOCOMMIT")
        with admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {DATABASE} WITH (FORCE)"))
        (ROOT / ".secrets" / f"e2e-{PORT}.json").unlink(missing_ok=True)

    print(f"{'':<52}{'at once':>8}{'per s':>8}{'p50 ms':>9}{'p95 ms':>9}{'p99 ms':>9}")
    for name, r in result["calls"].items():
        note = f"   {r['failed']} FAILED" if r["failed"] else ""
        print(f"{name:<52}{r['connections']:>8}{r['per_second']:>8}{r['p50']:>9}{r['p95']:>9}{r['p99']:>9}{note}")
    print({k: v for k, v in result.items() if k != "calls"})
    if args.save:
        args.save.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
