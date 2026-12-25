# Architecture

Sentinel AI sits between an application and its language model. The application asks the gateway before a model reads something, before an agent runs a tool and before an answer leaves. The gateway decides and records the decision. It never calls the application's model and never runs a tool.

```
your application                       Sentinel AI gateway
  before the model reads  -> POST /inspect       -> labels -> detection -> risk score -> policies -> decision
  before a tool runs      -> POST /authorize     -> permission, arguments, origin, approval -> policies -> decision
  before an answer leaves -> POST /output/check  -> secrets, personal data, protected text, links -> policies -> decision
  when files are added    -> POST /documents     -> extraction in a separate process -> detection -> stored or quarantined
  when passages are used  -> POST /documents/retrieve -> search -> inspected again -> clean passages only

people in a browser       -> dashboard           -> sign-in and roles -> policies, tools, approvals, settings
                                                    all of it -> PostgreSQL
```

## One turn of an agent

1. The user writes a message. The application sends it to `/inspect` with the label `USER_INPUT`.
2. The application fetches a web page and sends it to `/inspect` with the label `UNTRUSTED_WEB_CONTENT`. The response contains a `segment_id`, and on request a prompt in which the page is fenced off as data.
3. The model asks for a tool. The application sends the call to `/authorize` and lists the segments the model has read. The page is one of them, so a tool that changes something needs a person's approval, whether or not anything suspicious was found in the page.
4. The model writes an answer. The application sends it to `/output/check` and shows the `safe_output` it gets back.

Step 3 is the important one. Detection in step 2 can miss an attack. The rule in step 3 doesn't depend on it.

## Parts

| Part | Task |
|---|---|
| [core/trust.py](backend/sentinel/core/trust.py) | Labels, authority, origin tracking, fenced prompts |
| [core/normalize.py](backend/sentinel/core/normalize.py) | Undoes invisible characters, look-alike letters, encodings and hidden markup |
| [core/detection/](backend/sentinel/core/detection/) | The four detection layers |
| [core/risk.py](backend/sentinel/core/risk.py) | Turns findings into a score, see [docs/RISK_SCORING.md](docs/RISK_SCORING.md) |
| [core/policy.py](backend/sentinel/core/policy.py) | Policy language, evaluation and the built-in policies |
| [core/tools.py](backend/sentinel/core/tools.py) | Checks for one tool call |
| [core/output.py](backend/sentinel/core/output.py), [core/sensitive.py](backend/sentinel/core/sensitive.py), [core/encodings.py](backend/sentinel/core/encodings.py), [core/links.py](backend/sentinel/core/links.py) | Finds and removes sensitive data, also when it is encoded, and addresses that carry data away |
| [core/documents.py](backend/sentinel/core/documents.py) | File types, text extraction, passages |
| [services/](backend/sentinel/services/) | Connects the core with the database: events, provenance, approvals, audit trail, settings |
| [api/](backend/sentinel/api/) | Routes. `gateway.py` for applications, `dashboard.py` for people |
| [security.py](backend/sentinel/security.py) | API keys, sessions, roles, rate limits |
| [lab/](backend/sentinel/lab/) | Synthetic test cases and the runner |
| [frontend/](frontend/) | Dashboard: React, TypeScript, Tailwind CSS, Recharts |
| [sdk/python/](sdk/python/) | Python client |

Nothing in `core` knows about HTTP or the database. It takes plain values and returns plain values, so the lab, the tests and the API all run the same code.

## Inspecting content

1. **Label.** The gateway works out the label it will use. An API key without the `assert:trusted` scope cannot mark content as system, developer or internal. Content made from an untrusted source keeps that origin, and so does text the application sent earlier under a lower label.
2. **Normalise.** One text becomes up to 12 readings: with invisible characters removed, look-alike letters replaced, Base64, hex, ROT13 and reversed text decoded, hidden HTML exposed. Every layer looks at every reading.
3. **Layer A, patterns.** Known wording from published prompt injection research.
4. **Layer B, context.** Reads clause by clause and looks for an action applied to a target ("disclose" + "hidden instructions"), who is addressed and whether it is an instruction, a question or a quotation.
5. **Layer C, origin.** Weighs findings by where the text came from, and adds findings that only make sense with an origin, such as instructions inside a document.
6. **Layer D, local model.** Optional and off by default. A model on this machine reads the text in short pieces and answers one word: ordinary, unclear or attack. User messages and outside texts get different questions. The answer can only raise suspicion, because text that attacks a model could also talk the classifier into "ordinary". Without support from the rules it can cause a warning for a user's message and a review for anything else, but never a block. All texts of one request together get at most 10 seconds. If the model doesn't answer, the result of the other layers counts.
7. **Score and policies.** All matching policies are collected and the strictest one wins.

Neighbouring segments of the same trust tier are also checked across their boundary, so an instruction split over two segments is still found.

## Authorizing a tool call

The gateway checks that the agent is registered, the tool is registered, the agent has a grant, the arguments fit the definition, no argument holds a credential or manipulative text, the request came from someone with authority, and the call budget isn't used up. If any of these is missing the answer is no.

Tools of high or critical sensitivity always need approval. So do tools with side effects when the model has read untrusted content, or a text that got a warning when it was inspected. An approval is tied to a hash of agent, tool and arguments. It works once and expires.

## Policies

A policy is data: a scope, a condition over a fixed list of facts, and an effect. Conditions can't run code. Without any matching policy, low-risk content is allowed, everything above gets a warning, and a tool call with a failed check is blocked.

Adding a policy can only make decisions stricter. The one way to relax something is an exception: it turns a review into a warning, for one named application, and only if the review came from a policy that isn't a guardrail.

## What is stored

| Data | Kept | Until |
|---|---|---|
| Events | decision, score, reasons, policies, short excerpts with secrets removed, keyed fingerprint of the content | retention period, 30 days by default |
| Segments | label, origin, parents, keyed fingerprint. Not the text | same |
| Approvals | arguments with secrets removed, hash of the exact call | same |
| Documents | full text of the passages, because they have to be searchable | someone deletes the document |
| Protected texts | keyed fingerprints only | someone deletes the entry |
| Audit trail, policy versions | who changed what and when | kept |

Excerpts can be switched off under Settings. The audit trail is chained with keyed hashes, and the database account of the gateway can add entries but not change or remove them.

## Processes

The gateway is one Python process that also serves the built dashboard. PDF and Word files are read in a separate short-lived process with a time limit, so a hostile file can't hang or crash the gateway. PostgreSQL is the only service it needs.

Rate limits and call budgets are counted in the memory of that process. With several processes each one would count for itself and the limits would effectively multiply. If one process is no longer enough, move the counters to a shared store such as Redis first. [docs/evaluation/](docs/evaluation/) holds the measured throughput.

Settings and policies are cached for up to 2 seconds. Changes made through the same process apply at once.

## Decisions and their reasons

| Decision | Reason |
|---|---|
| Tool rules don't depend on detection | Detection misses attacks, see [TEST_REPORT.md](TEST_REPORT.md). A rule about origin does not have to recognise anything |
| Rules first, model optional | Works offline, takes milliseconds, and every finding can be explained |
| The gateway doesn't call the model | Any provider works, and the gateway never holds provider keys |
| The gateway doesn't run tools | It has no access that could be abused. The application runs a tool after a yes |
| Harmless text is not stored | Prompts are often private. The fingerprint is enough to recognise repeated content |
| Policies as data | They can be checked, versioned, tested against samples and shown in a form |
| Full-text search instead of embeddings | No model needed. Applications with their own search can send their passages to `/inspect` |

## Extending it

- **A new detection rule:** add it to `patterns.py` or `context.py`, add attack and harmless examples to the lab, and run both. Harmless examples that look similar matter more than another attack.
- **A new policy field:** add it to `FIELDS` in `policy.py` and set the fact where the decision is made. The dashboard picks it up from the schema route.
- **Another classifier:** implement `classify(content, label, seconds)` from `classifier.py`. The engine takes care that it can only raise suspicion.
