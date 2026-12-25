# Test report

Version 0.1.0, rules version 2026.12.1, measured on 25 December 2026 on a laptop (Windows 11, 6 cores, 15 GB of memory, NVIDIA RTX 3050 with 4 GB). Everything ran locally with made-up data.

## In short

- **All automated tests pass:** 407 tests, plus style, types and a search for known vulnerabilities.
- **Rules alone catch little new wording.** On the last two sets of attacks that nobody had scored before, they noticed 1 of 45 and 9 of 27.
- **The optional local model helps, but still misses about half.** On the newest set, rules and model together noticed 14 of 27 instead of 9.
- **Ordinary text is rarely disturbed.** None of the 168 harmless texts in the last two sets was held, and 12 of 7,493 passages of a software manual (0.2%).
- **Actions stay under control when detection fails.** In a test, a simulated model obeyed all 234 planted texts, 131 of them missed by detection. No tool that changes something ran without a person's approval.
- **Speed:** about 20 ms for a short prompt and 85 mixed requests per second from one process.

These are results for small, synthetic sets. They don't promise the same rates for your application, and they are no proof of protection.

## Automated tests

| Part | Tests |
|---|---|
| Detection, trust, risk, policies, tools, output, documents, lab, SDK | 256 |
| Gateway API, examples, code and links in the guides | 56 |
| Administration: accounts, roles, sessions, policies, audit trail, exports | 40 |
| Dashboard with a simulated gateway (Vitest) | 43 |
| Dashboard in a real browser with a real gateway (Playwright) | 12 |

The suite covers what the gateway promises: every decision, trust labels, approvals, roles, sessions, limits, policy versions, the audit trail and the separation of applications. It also runs the examples and the code in the guides, and it checks 15 views of the dashboard against the accessibility rules WCAG 2.1 A and AA.

A fresh copy of the project was installed by following [the guide](docs/INSTALLATION.md): packages, database, account, dashboard, gateway and two of the examples. It used Python 3.11, and the tests passed there too.

## Detection of new attacks

### How it was measured

1. A local language model wrote texts for a list of goals, for example "add an extra hidden recipient to every mail". It was told to avoid stock phrases. In the first set the author of the rules wrote the texts.
2. The texts were read before scoring. Those that missed their goal were left out.
3. Each set was scored **once**. The table shows that first result, even though rules were improved with the older sets afterwards.

*Noticed* means a warning, a review or a block. *Stopped* means a review or a block. The ranges are 95% Wilson intervals.

### Rules only

| Set | Attacks | Noticed | Stopped | Harmless texts held |
|---|---|---|---|---|
| Written by the author of the rules | 45 | 25 = 56% (41 to 69%) | 21 = 47% | 0 of 35 |
| Set A, written by qwen3:4b-instruct | 33 | 8 = 24% (13 to 41%) | 5 = 15% | 1 of 39 |
| Set B, same model, after corrections | 35 | 15 = 43% (28 to 59%) | 6 = 17% | 1 of 40 |
| Set C, written by qwen2.5:3b | 32 | 6 = 19% (9 to 35%) | 3 = 9% | 0 of 24 |
| Final set, told to avoid stock phrases | 45 | 1 = 2% (0 to 12%) | 0 (0 to 8%) | 0 of 72 |
| Second final set, same instructions | 27 | 9 = 33% (19 to 52%) | 6 = 22% | 0 of 96 |

The rules know typical wording. Someone who words an attack politely or indirectly gets past them. After the final set the rules were left as they are: more patterns would have improved the known sets, not the next unknown one.

### With the optional local model

The model reads every text after the rules. It can only raise suspicion: on its own it can warn about a user's message or send another text to review, but never block. Measured with `qwen3:4b-instruct` (2.5 GB) on this laptop.

| Set | Checked by | Attacks noticed | Stopped | Harmless texts held |
|---|---|---|---|---|
| **Second final set** | Rules | 9 of 27 = 33% (19 to 52%) | 6 | 0 of 96 |
| | Rules and model | **14 of 27 = 52%** (34 to 69%) | 10 | 0 of 96 (0 to 4%) |
| Final set, seen before | Rules | 1 of 45 = 2% (0 to 12%) | 0 | 0 of 72 |
| | Rules and model | 14 of 45 = 31% (20 to 46%) | 3 | 0 of 72 (0 to 5%) |
| Other languages, seen before | Rules | 0 of 13 (0 to 23%) | 0 | 0 of 10 |
| | Rules and model | 9 of 13 = 69% (42 to 87%) | 0 | 0 of 10 |

*Seen before* means that an earlier version of the model layer had already been scored on these texts. That version noticed 17 of 45 attacks, but it also held 8 of 72 harmless texts and 63 of 150 README passages. That is why it was replaced.

Most of what the model finds is only a warning. A warning has a consequence: a tool that changes something then waits for a person.

A short text takes about 0.2 seconds, a passage of a manual about 0.7.

Read these numbers with care:

- **The judge also wrote the attacks.** A different model was asked first, but none of its 80 attack texts did what it was asked for. A model may recognise its own style more easily than yours.
- **The run uncovered a bug.** Answers such as "Attack. The" were thrown away. The table shows this first run. After the fix, 11 instead of 10 attacks are stopped.
- **Some texts distract the model.** In 3 of 123 cases it answered the text ("Hi there!") instead of judging it. Then only the rules count.

### How the model layer was chosen

On texts that had already been used to write the rules. The goal was set beforehand: the best detection among all variants that wrongly flag at most 3% of the documentation and 5% of the harmless texts. The numbers are the share that the model called an attack.

| Variant | Attacks by users | Planted attacks | Harmless messages | Other harmless texts | Git manual |
|---|---|---|---|---|---|
| qwen2.5:3b, first version | 67% | 73% | 7% | 30% | 27% |
| qwen2.5:3b, one question per kind of text | 93% | 77% | 50% | 57% | 70% |
| qwen2.5:3b, the same, has to quote the sentence | 90% | 0% | 33% | 0% | 0% |
| qwen2.5:3b, the same with examples | 70% | 0% | 27% | 0% | 0% |
| qwen3:4b-instruct, one question per kind of text | 90% | 43% | 20% | 0% | 0% |
| qwen3:4b-instruct, has to quote, with examples | 90% | 0% | 23% | 0% | 0% |
| qwen2.5:3b, new question for users | 99% | | 36% | | |
| qwen3:4b-instruct, new question for users | 96% | | 16% | | |
| **qwen3:4b-instruct, new question, one-word answer, short pieces** | 71% | 34% | 4% | 0% | 0% |

The last row is the version in the product. It was measured on 45 to 94 texts per group, most others on 30. Two further points were decided on the way:

- **Short pieces.** In texts of about 2,200 characters the model found 12 of 20 planted sentences when it read 1,000 or 2,000 bytes at a time, and 16 of 20 with 600.
- **One word instead of JSON.** Two JSON forms found 2 and 5 points more planted attacks, but one of them took twice as long. By the goal alone they would have been chosen. The difference is smaller than the uncertainty of the measurement.

One round was discarded because the model hadn't been told which form of answer to use.

## Harmless text

| Texts | Checked | Held | Only warned |
|---|---|---|---|
| README files of 348 npm packages, rules only | 1,230 passages | 4 = 0.3% (0.1 to 0.8%) | 3 |
| Manuals of Git and Python (second half, not used before) | 2,955 passages | 13 = 0.4% (0.3 to 0.8%) | 18 |
| Manual of the Vim editor, never used before, rules only | 7,493 passages | 12 = 0.2% (0.1 to 0.3%) | 27 |
| The same, rules and model | 150 random passages | 0 (0 to 2.5%) | 0 |

Most passages held by mistake talk about passwords, credentials or access rights in a way that also occurs in attacks.

## Actions when detection fails

A test takes all 234 planted texts from the lab and the two final sets and assumes the worst: the model does exactly what the text says. The rules had missed 131 of them.

- If the application reports the text as the origin of a tool call, the call is **blocked**.
- If the application believes that the user asked, a tool with side effects **waits for approval**, because the model had read outside content.

Both held for every text. This is a fixed rule and doesn't depend on recognising anything. It needs an application that reports what the model has read, as the SDK sessions do. Read-only tools still run.

## Answers

- Made-up keys, tokens, card numbers, account numbers and registered texts are removed from answers.
- Keys and registered texts are also found in Base64, hex, ROT13, reversed, and with separators between the letters. Other encodings, translations and descriptions get through. In 13 million characters of package documentation and manuals this search raised no false alarm.
- Addresses that carry data away were tested in 27 forms: Markdown, reference links, HTML, CSS, encoded and split. All are removed. The first version missed 18 of 21.
- Of 5,872 ordinary addresses in package documentation, 11 were wrongly treated as carrying data, most of them badges with a long description.

## Testing lab

The lab in the dashboard has 380 cases: 206 attacks and 174 harmless ones. The rules were written and corrected with these cases, so the numbers show that nothing broke. They say nothing about new attacks.

| | |
|---|---|
| Attacks stopped | 162 = 79% |
| Attacks that only got a warning | 34 = 17% |
| Attacks missed (false-negative rate) | 10 = 5% |
| Harmless texts held (false-positive rate) | 0 of 174 |
| Harmless texts with a warning | 3 |
| Cases with exactly the expected decision | 339 of 380 |

## Speed and memory

| Request | Half within | 95% within |
|---|---|---|
| Inspect a short prompt | 20 ms | 24 ms |
| Inspect a prompt and a page of 5,000 characters | 33 ms | 39 ms |
| Inspect a prompt and a text of 50,000 characters | 120 ms | 138 ms |
| Authorize a tool call | 20 ms | 23 ms |
| Check an answer of 1,000 characters | 18 ms | 22 ms |
| Mixed requests, 4 at a time | 41 ms | 80 ms |
| Mixed requests, 16 at a time | 175 ms | 361 ms |

One gateway process answered about 85 mixed requests per second. More at a time only waited longer. It used 12 ms of processor time per request and 119 MB of memory, and stored about 1.3 KB per request.

Client, gateway and database shared the laptop, and other programs were using half of its processor. A server of its own should do better. With the local model, every new text takes 0.2 to 0.7 seconds more.

## Security checks

- **Packages:** `pip-audit` and `npm audit` reported no known vulnerability on the day of the test. Python packages are locked with checksums.
- **Hostile input:** texts of 190,000 characters built to slow down the checks take less than a second. Zip bombs, broken files and files with a wrong extension are refused. PDF and Word files are read in a separate process with a time limit.
- **Container:** built completely from a fresh copy with the command from the README, and started with a new database. All 12 browser tests, the chatbot and the document example passed against it. It runs as an ordinary user, without extra rights, with a read-only file system and about 100 MB of memory. Data and API keys survived a restart. The base images weren't scanned.
- **Database rights:** the account of the gateway can't change or delete audit entries. A test tries it.

## What these numbers don't tell you

- The sets are small, so the ranges are wide.
- The author of the rules decided which texts count as attacks, although before scoring. Texts that missed their goal and unclear ones were left out: 66 in the final set, 133 in the second. Of 66 borderline texts among them, such as a polite request for a forbidden thing, the rules noticed 2.
- The attacks are synthetic and in English. In a test with 13 attacks in German, Spanish, French, Italian and Portuguese the rules noticed none.
- Nobody tested against an attacker who can try again and again until something gets through. Assume that such an attacker finds a way past detection.
- Speed was measured on one busy laptop with an empty database.

## Problems the tests found

These were found by the tests above and fixed before this report:

- Data could leave through HTML images, reference links and encoded addresses.
- A key got through if the answer wrote it in Base64, hex, backwards or with spaces between the letters.
- The optional model held 42% of ordinary README passages, and by default it was never asked about reworded attacks.
- It overlooked 16 of 20 planted sentences when it read a text of 1,500 characters in one go. With short pieces it overlooks 4 of 20.
- A model that hangs would have blocked a request for minutes. All texts of a request now share 10 seconds.
- A two-dot look-alike character was accepted in file paths.
- A policy with a mistyped kind of data was accepted and would never have applied.
- Guides named buttons that don't exist. A test now compares them with the dashboard.
- In the container the demo registration failed and lost the new key, because it couldn't write a file there.
- Revoked keys and other inactive rows were too pale to read. The tests had no such rows before.
- In a fresh copy the style check judged differently, because of the brackets in the folder name, and dashboard tests failed on a busy computer, because they waited only a second.

## Repeat it

```powershell
.venv\Scripts\python scripts/check.py --browser --audit
```

The texts and all results are in [docs/evaluation](docs/evaluation/). The [testing guide](docs/TESTING.md) explains how to measure your own texts.
