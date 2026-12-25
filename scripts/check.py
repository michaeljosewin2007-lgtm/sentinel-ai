"""Runs the automated checks, at most three at a time, and prints one line for each.

    python scripts/check.py             code style, types, all backend, SDK, documentation and dashboard tests
    python scripts/check.py --browser   also the browser tests (once before: npx playwright install chromium)
    python scripts/check.py --audit     also looks up known vulnerabilities (sends package names and versions to PyPI and npm)

The database container has to be running. The tests create databases of their own and delete them again.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND, FRONTEND = ROOT / "backend", ROOT / "frontend"
NPX, NPM = ("npx.cmd", "npm.cmd") if sys.platform == "win32" else ("npx", "npm")
PYTEST = [sys.executable, "-m", "pytest", "-v", "-p", "no:cacheprovider"]
Step = tuple[str, Path, list[str], dict[str, str]]

STYLE: list[Step] = [
    ("Python style", ROOT, [sys.executable, "-m", "ruff", "check", "."], {}),
    ("Python format", ROOT, [sys.executable, "-m", "ruff", "format", "--check", "."], {}),
    ("Dashboard style", FRONTEND, [NPX, "oxlint", "--deny-warnings", "src", "e2e", "playwright.config.ts"], {}),
    ("Dashboard types", FRONTEND, [NPX, "tsc", "--noEmit"], {}),
]
TESTS: list[Step] = [
    (
        "Detection, engines, SDK",
        BACKEND,
        [*PYTEST, "tests/test_core_detection.py", "tests/test_core_engines.py", "../sdk/python/tests"],
        {},
    ),
    ("Administration", BACKEND, [*PYTEST, "tests/test_api_admin.py"], {"SENTINEL_TEST_DB": "sentinel_test_b"}),
    (
        "Gateway, examples, guides",
        BACKEND,
        [*PYTEST, "tests/test_api_gateway.py", "tests/test_sdk.py", "tests/test_examples.py", "tests/test_docs.py"],
        {"SENTINEL_TEST_DB": "sentinel_test_c"},
    ),
    ("Dashboard", FRONTEND, [NPX, "vitest", "run"], {}),
]
BROWSER: list[Step] = [
    ("Dashboard build", FRONTEND, [NPX, "vite", "build"], {}),
    ("Browser", FRONTEND, [NPX, "playwright", "test"], {}),
]
AUDIT: list[Step] = [
    (
        "Python packages",
        ROOT,
        [sys.executable, "-m", "pip_audit", "--disable-pip", "--require-hashes", "-r", "backend/requirements.lock"],
        {},
    ),
    ("npm packages", FRONTEND, [NPM, "audit"], {}),
]


def run(step: Step) -> bool:
    name, folder, command, extra = step
    started = time.perf_counter()
    done = subprocess.run(  # noqa: S603 - the fixed commands above
        command,
        cwd=folder,
        env={**os.environ, "PYTHONUTF8": "1", **extra},
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    output = re.sub(r"\x1b\[[0-9;]*m", "", done.stdout + done.stderr)
    output = re.sub(r"^ *Test Files .*$", "", output, flags=re.M)  # Vitest counts files and tests
    counts = re.findall(r"\b\d+ (?:passed|failed|skipped|errors?)\b", output)
    result = "ok" if done.returncode == 0 else "FAILED"
    print(f"{result:<7} {name:<28} {time.perf_counter() - started:4.0f} s  {', '.join(dict.fromkeys(counts))}", flush=True)
    if done.returncode:
        print("\n".join("    " + line for line in output.strip().splitlines()[-40:]), flush=True)
    return done.returncode == 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--audit", action="store_true")
    args = parser.parse_args()
    results = []
    with ThreadPoolExecutor(3) as pool:
        results += pool.map(run, STYLE)
        results += pool.map(run, TESTS)
        results += pool.map(run, AUDIT if args.audit else [])
    if args.browser:
        results += [run(step) for step in BROWSER]
    print(f"\n{sum(results)} of {len(results)} checks passed")
    sys.exit(not all(results))


if __name__ == "__main__":
    main()
