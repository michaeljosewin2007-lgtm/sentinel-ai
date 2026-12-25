# Project status

Updated 25 December 2026, version 0.1.0. Read this first when you continue the work.

**All phases of the plan are built and tested.** What isn't built or wasn't checked is listed [below](#not-built-or-not-checked).

## State by phase

| Phase | State |
|---|---|
| 0 Inspection, architecture | Done. [Environment](#environment), [architecture](ARCHITECTURE.md), [threat model](THREAT_MODEL.md) |
| 1 Gateway API | Done, tested |
| 2 Trust labels, origin tracking | Done, tested |
| 3 Detection | Done: patterns, context, origin, optional local model. Measured on unseen texts: **it misses many new attacks**, see the [test report](TEST_REPORT.md) |
| 4 Risk score | Done, tested, [documented](docs/RISK_SCORING.md) |
| 5 Tool permissions and approvals | Done, tested |
| 6 Output inspection | Done, tested |
| 7 Documents | Done for PDF, DOCX, Markdown, text and HTML, tested |
| 8 Testing lab | Done, 380 cases |
| 9 Dashboard | Done, 11 pages, tested in a real browser |
| 10 Policies | Done: create, edit, test, versions, restore, history |
| 11 SDK and examples | Done: Python SDK, FastAPI service, chatbot, document questions |
| 12 Hardening | Done, see the [security model](SECURITY_MODEL.md) |
| 13 Tests and measurements | Done, see the [test report](TEST_REPORT.md) |
| 14 Interface and documentation | Done |

## Not built or not checked

- The Node.js stage that builds the dashboard inside the container image hasn't been run in Docker, because its base image would have been one more download. The same commands with the same files gave exactly the tested dashboard outside Docker. Everything else in the image was tested.
- The base images of the containers weren't scanned for vulnerabilities.
- Nobody outside the project has reviewed or attacked the gateway.
- The gateway wasn't connected to a real language model. The examples use a small stand-in, because no outside service was to be used.
- Python 3.11 and 3.12 were tested, newer versions weren't. Linux was tested only inside the container, macOS not at all.
- No single sign-on, no second factor, only one gateway process. All limits are in [KNOWN_ISSUES.md](KNOWN_ISSUES.md).

## Left for you to do

1. Create your administrator account and start the gateway: [Installation](docs/INSTALLATION.md).
2. Register your application, its agents and its tools, and call the gateway from your code: [SDK](docs/SDK.md).
3. Measure on your own texts before you rely on it: [Testing guide](docs/TESTING.md#measure-on-your-own-texts).
4. Before real use: HTTPS, a proxy, backups and the other points under [Production](docs/INSTALLATION.md#production).
5. Decide on a licence. There is none yet, so nobody else may use the code.

## How to continue

```powershell
docker compose up -d --wait
```

```powershell
.venv\Scripts\python scripts/check.py --browser
```

Rules that have proved useful:

- **Detection is frozen.** Before you change a rule or the model, have new texts written, sort out the unusable ones, and score them once. Then change something. The sets in `docs/evaluation` are used up.
- The rules version is `DETECTOR_VERSION` in `backend/sentinel/core/types.py`. Raise it with every change.
- To run parts of the tests side by side, give each its own database, for example `SENTINEL_TEST_DB=sentinel_test_b`. `scripts/check.py` does that.
- `.env` holds generated secrets and is not in Git.

## Environment

Found at the start, on 24 December 2026. The folder was empty.

| | |
|---|---|
| Machine | Windows 11, 6 cores with 12 threads, 15 GB of memory, NVIDIA RTX 3050 with 4 GB |
| Python | 3.11 as default, 3.12 and 3.14 also installed. No AI libraries were needed |
| Node.js | 22.23 |
| Database | None installed. PostgreSQL 17 runs in Docker, on port 5442 because other projects use the usual one |
| Local models | Ollama with `qwen3:4b-instruct`, `qwen2.5:3b` and `nomic-embed-text` |
| Limits | Other projects run on the same machine, so tests run at most three at a time and models are loaded only briefly |

Outside this folder the project has one Docker container (`sentinel-ai-db-1`) with its volume (`sentinel-ai_sentinel-db`). Nothing was pushed or published.
