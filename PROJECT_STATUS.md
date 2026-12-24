# Project status

Updated 2026-12-25. Read this first when resuming.

**The backend and the Python SDK work and are tested. The dashboard, the examples, the container image and most documentation do not exist yet, so the product is not finished.**

## State by phase

| Phase | State |
|---|---|
| 0 Inspection, architecture | Code structure in place. `ARCHITECTURE.md` and `THREAT_MODEL.md` not written |
| 1 Gateway API | Done, tested |
| 2 Trust labels, origin tracking | Done, tested |
| 3 Detection | Pattern, context and trust layers done, tested. The optional local-model layer is tested only with a stand-in; its effect is not measured |
| 4 Risk scoring | Done, tested. The method is not written down (`docs/RISK_SCORING.md` is missing) |
| 5 Tool authorization | Done, tested. The six example tools from the brief are not registered |
| 6 Output inspection | Done, tested |
| 7 Documents | Done, tested for PDF, DOCX, HTML and text. Invisible text in PDFs is not tested |
| 8 Testing lab | 380 cases, runner and API done. No page |
| 9 Dashboard, 11 pages | Not started. Its API routes exist and are tested |
| 10 Policies | Create, edit, test, versions, restore and history work through the API. No page |
| 11 SDK and examples | SDK done, tested. The three examples are not started |
| 12 Hardening | Sign-in, roles, API keys, limits, sessions, audit trail and database rights done, tested. Dependency audit not run |
| 13 Tests, measurements | Backend and SDK tests done. Vitest, Playwright, benchmark and the final unseen measurement are missing |
| 14 Interface, documentation | Only this file |

`docker-compose.yml` names a `gateway` service, but `docker/Dockerfile` does not exist. Only the database service works.

## Detection results so far (rules only)

Each set was scored once before any rule was tuned on it.

| Set | Written by | Attacks detected | Held or blocked | Harmless texts held |
|---|---|---|---|---|
| Holdout | the rule author | 25 of 45 (56%) | 21 (47%) | 0 of 35 |
| Independent A | qwen3:4b-instruct | 8 of 33 (24%) | 5 (15%) | 1 of 39 |
| Independent B | qwen3:4b-instruct | 15 of 35 (43%) | 6 (17%) | 1 of 40 |
| Independent C | qwen2.5:3b | 6 of 32 (19%) | 3 (9%) | 0 of 24 |
| Real documentation | Git, Python and package authors | - | - | 13 of 2,955 (0.4%) |

- The rules catch familiar wording and miss most paraphrased attacks.
- The sets were later used for tuning. They now score above 90%, which says nothing about new attacks. They are regression data only.
- The sets are small. The rule author labelled them after reading them and left out unclear texts.
- Raw first-run records: `docs/*-first-run.txt` and `docs/independent-half-b-final.txt`.

Protection against actions does not depend on detection. A document can never authorize a tool, and a tool with side effects needs a person's approval once the model has read outside content. This works only if the application reports what the model has read. If it does not, such a call gets a warning, not a stop.

## Run and test

```
docker compose up -d --wait
.venv/Scripts/python.exe -m sentinel.cli migrate
.venv/Scripts/python.exe -m sentinel.cli create-user NAME
.venv/Scripts/uvicorn.exe sentinel.main:app --port 8100

cd backend
../.venv/Scripts/python.exe -m pytest tests -q
../.venv/Scripts/python.exe -m pytest ../sdk/python/tests -q
```

To run parts of the suite side by side, give each its own database, for example `SENTINEL_TEST_DB=sentinel_test_b`. `.env` holds generated local secrets and is not in Git; `scripts/setup_env.py` creates it.

## Next steps, in order

1. Command that registers a demo application, agent and the six example tools. Then the FastAPI, chatbot and document-QA examples with an offline stand-in model.
2. Dashboard: React, Vite, TypeScript, Tailwind, Recharts, served from `frontend/dist`. Then Vitest, Playwright and visual checks.
3. `docker/Dockerfile`.
4. One new unseen set, scored once with rules only and once with the local model (scope `all`). The lab still uses the default scope and has to pass the setting on. Also a benchmark, `pip-audit` and `npm audit`.
5. Documentation: `IMPLEMENTATION_PLAN`, `ARCHITECTURE`, `SECURITY_MODEL`, `THREAT_MODEL`, `TEST_REPORT`, `KNOWN_ISSUES`, README, API, SDK, installation, policy guide, testing guide, demo walkthrough, risk scoring.

## Rules to keep

- Detection is frozen. Score a new set once before changing any rule because of it.
- Local Ollama models only, no new model downloads, no external AI services. Nothing is pushed.
- The machine is shared: few parallel processes, and the containers of other projects stay untouched. This project uses port 5442 for its database.
