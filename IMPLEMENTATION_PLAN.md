# Implementation plan

The plan by phase: what was to be built, where it is, and which risk is left. The current state is in [PROJECT_STATUS.md](PROJECT_STATUS.md), test results are in [TEST_REPORT.md](TEST_REPORT.md).

## Principles

1. **The trust label decides, not the wording.** Rules about origin and permissions hold even when an attack isn't recognised.
2. **Labels are only ever lowered.** A summary of a web page stays untrusted.
3. **Deny by default.** A tool call needs a known agent, a known tool, a permission and valid arguments.
4. **The core needs no language model.** A local model is optional and can only raise suspicion.
5. **Every decision can be explained** by findings, policies and a request ID.
6. **Measure on unseen texts** and publish the first result, whatever it is.

## Phases

| | Goal | Where | Remaining risk |
|---|---|---|---|
| 0 | Look at the environment, structure, threat model | [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md) | |
| 1 | Gateway API: inspect, authorize, check output, events, health | `backend/sentinel/api/gateway.py`, `services/gateway.py` | One process, because rate limits are counted in memory |
| 2 | Trust labels and origin tracking | `core/trust.py` | The application has to label content correctly and report parents |
| 3 | Detection: patterns, context, origin, optional model | `core/detection/` | Most reworded attacks are missed. The rules read English only |
| 4 | Risk score with a documented method | `core/risk.py`, [RISK_SCORING.md](docs/RISK_SCORING.md) | Weights are judgement, not statistics |
| 5 | Permissions and approvals for tool calls | `core/tools.py`, `services/gateway.py` | Works only if the application asks before it runs a tool |
| 6 | Output inspection and masking | `core/output.py`, `core/sensitive.py`, `core/links.py` | Unusual formats and reworded secrets get through |
| 7 | Documents: PDF, DOCX, Markdown, text, HTML | `core/documents.py`, `services/documents.py` | No text recognition in images |
| 8 | Testing lab | `lab/` | The cases were also used to write the rules |
| 9 | Dashboard with eleven pages | `frontend/src/pages/` | |
| 10 | Policies with versions, test and history | `core/policy.py`, `api/dashboard.py`, [POLICY_GUIDE.md](docs/POLICY_GUIDE.md) | Administrators can switch off policies that aren't locked |
| 11 | Python SDK and three examples | `sdk/python/`, `examples/` | Not published on PyPI |
| 12 | Hardening | `security.py`, `api/`, [SECURITY_MODEL.md](SECURITY_MODEL.md) | No single sign-on and no second factor |
| 13 | Tests and measurements | `backend/tests/`, `frontend/e2e/`, `scripts/` | Evaluation sets are small |
| 14 | Interface and documentation | `frontend/`, `docs/` | |

Paths without a folder are inside `backend/sentinel/`.

## Decisions made on the way

- **No more wording rules after the last measurement.** Rules corrected on four sets noticed 1 of 45 attacks in the fifth. More patterns would improve the known sets, not the next unknown one.
- **Actions depend on context instead.** Because detection is weak on new wording, a tool that changes something needs approval as soon as the model has read outside content.
- **A warning has consequences.** After a suspicious text, a tool that changes something waits for a person too.
- **The local model can't block on its own.** Small models are wrong too often. It reads short pieces, because it overlooked most planted sentences in long texts.
- **Addresses in answers are read the way a browser reads them.** The first version only knew the usual Markdown form, and 18 of 21 other ways to write a data-carrying address got through.
- **Fingerprints of stored content are keyed.** A plain hash of a short message could have been confirmed by guessing.
- **The SDK keeps reporting untrusted content** in long conversations. In the first version it dropped out after 200 entries.
