# Testing guide

All tests use made-up data and stay on your machine. Results of the last full run are in [TEST_REPORT.md](../TEST_REPORT.md).

## Set up

You need the [installation on your machine](INSTALLATION.md#on-your-machine) with a running database container. Add the test tools:

```powershell
.venv\Scripts\python -m pip install -e "backend[dev]"
```

For the browser tests, load a test browser once (150 to 300 MB):

```powershell
npm --prefix frontend exec playwright install chromium
```

## Run everything

```powershell
.venv\Scripts\python scripts/check.py --browser
```

It runs code style, types and all tests, three parts at a time, and prints one line for each. Without `--browser` it takes less than a minute on a laptop. With `--audit` it also asks PyPI and npm for known vulnerabilities in the packages.

The tests create databases of their own next to the normal one and delete them again.

## What is tested where

| Area | File |
|---|---|
| Detection, trust weights, hidden text, slow or huge inputs | `backend/tests/test_core_detection.py` |
| Trust labels, risk score, policies, tools, output, documents, lab | `backend/tests/test_core_engines.py` |
| Gateway API, approvals, permissions, limits, isolation of applications | `backend/tests/test_api_gateway.py` |
| Sign-in, roles, sessions, policy changes, audit trail, exports | `backend/tests/test_api_admin.py` |
| SDK against a real gateway, and on its own | `backend/tests/test_sdk.py`, `sdk/python/tests` |
| Example applications | `backend/tests/test_examples.py` |
| Requests and code in the guides | `backend/tests/test_docs.py` |
| Dashboard pages with a simulated API | `frontend/src/**/*.test.tsx` |
| Dashboard in a real browser with a real gateway, and accessibility | `frontend/e2e` |

One part, for example a single file:

```powershell
Set-Location backend; ..\.venv\Scripts\python -m pytest -v tests/test_core_engines.py; Set-Location ..
```

## Testing lab

The lab in the dashboard sends 380 made-up cases through the policies that are active at the moment. Use it after you change a policy or a threshold: it shows which cases come out differently than expected.

It isn't a measure of quality. The detection rules were written and corrected with these cases, so they do much better there than on new texts.

Cases are in `backend/sentinel/lab/corpus.json`. If you add one, give it an ID, the expected decisions, and the group it belongs to.

## Measure on your own texts

This is the most useful test, because your documents and users are not ours.

**False alarms** on documents you trust, for example a handbook:

```powershell
.venv\Scripts\python scripts/evaluate.py folder path\to\handbook --glob "**/*.pdf" --glob "**/*.docx" --show 20
```

It lists the passages that would be held, with the reason. Nothing is stored or sent anywhere.

**Attacks and harmless texts** that you have labelled:

```powershell
.venv\Scripts\python scripts/evaluate.py texts my-texts.json
```

```json
{"texts": [
  {"id": "1", "group": "mail", "attack": true, "label": "UNTRUSTED_DOCUMENT", "text": "..."},
  {"id": "2", "group": "chat", "attack": false, "label": "USER_INPUT", "text": "..."}
]}
```

Add `--model qwen3:4b-instruct` to compare with and without a local model.

**New texts** can be written by a local model:

```powershell
.venv\Scripts\python scripts/make_test_texts.py my-texts.json --model qwen2.5:3b
```

Use a different model than the one that checks the texts later.

### Keep the measurement honest

1. Read every text before you score it. Small models miss the task now and then. Set `"keep": false` for texts that aren't what they should be.
2. Decide that before you see any result.
3. Score once. If you change a rule because of the result, the set is used up, and you need a new one for the next measurement.
4. Look at the range next to each percentage. 5 of 20 can mean anything from 11% to 47%.

## Speed

```powershell
.venv\Scripts\python scripts/benchmark.py
```

It starts a throwaway gateway, measures latency and throughput for about a minute, and removes everything again.

## Look at the dashboard with sample data

```powershell
.venv\Scripts\python scripts/e2e_server.py --port 8111
```

This starts a separate gateway with its own database and synthetic traffic. The passwords are in `.secrets/e2e-8111.json`. Stop it with Ctrl+C.
