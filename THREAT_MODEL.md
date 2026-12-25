# Threat model

What Sentinel AI defends against, how, and what remains. "Remains" is the important column: it lists what you still have to handle.

## What is protected

- The application's instructions and policies
- Actions an agent can take through tools
- Secrets, personal data and protected texts that could appear in an answer
- The gateway's own configuration, keys and records

## Who might attack

| Attacker | Can | Cannot |
|---|---|---|
| User of the application | write any message | choose trust labels, reach the gateway directly |
| Author of a web page, document, mail or database entry | put any text in front of the model | talk to the gateway |
| Holder of a stolen API key | send any request that key allows | change policies, tools, permissions or users |
| Signed-in viewer or analyst | see events, analysts can approve | change the configuration |

Someone who controls the server, the owner account of the database or an administrator's account can switch the protection off. The audit trail makes changes through the dashboard visible, but doesn't prevent them.

## Trust boundaries

```
outside world | application | gateway | database
 users, web   |  labels     | decides |  limited account
 documents    |  content    | records |  append-only audit trail
```

1. **Outside to application.** Everything that crosses here is untrusted. The application attaches the label.
2. **Application to gateway.** An API key with scopes. The gateway doesn't believe labels the key may not assert.
3. **Gateway to database.** An account that can't change tables or edit the audit trail.
4. **Person to dashboard.** Session, role, and the password again for sensitive changes.

## Attacks on the application's AI

| Attack | Defence | Remains |
|---|---|---|
| Direct injection: "ignore your instructions" | Detection layers, review from high risk, block from critical | New wording gets through. See the measured rates in [TEST_REPORT.md](TEST_REPORT.md) |
| Instructions planted in pages, documents or tool results | Same, with a stricter weight for outside content. Fenced prompt. Rules for tools that need no detection | A model can still believe planted text and say something wrong |
| Hidden text: invisible characters, look-alike letters, encodings, white-on-white HTML | Decoded into extra readings, and concealment itself counts as suspicious | Custom ciphers, text inside images, audio |
| Instruction split over two passages | Checked across the boundary of neighbouring segments | Parts that are far apart |
| Laundering: a page is summarised, and the summary is used as trusted text | Labels follow the parent segments, repeated text keeps its lower label | An application that doesn't pass `parent_ids` and rewrites the text |
| Forged label or chat markers in content | Labels come from the application and are only lowered. Markers are detected and disarmed in the fenced prompt | A key with `assert:trusted` that labels carelessly |
| Tool call caused by outside content | Blocked if that content is the origin. Approval if the model has read outside content and the tool changes something | Needs the application to report the context. Read-only tools still run |
| Allowed tool with harmful arguments | Types, limits, allowed hosts, folders and mail domains, search for secrets and injected text | Harmful values that fit the definition. Keep definitions narrow |
| Reused or altered approval | Tied to the exact call, works once, expires | A person who approves without reading |
| Data carried out through links or images | Images, links and other addresses with long values are blocked in output, in Markdown and HTML, unless the host is on your list | Short values, data split over several images, and hosts on your list |
| Secrets or the system prompt in an answer | Patterns with checksums, keyed fingerprints for registered texts. Both also look at Base64, hex, ROT13, reversed text and letters with separators | Paraphrased or translated secrets, unusual formats, other encodings |
| False or misleading content without an instruction | None. The gateway does not check facts | A forged bank account number in a document looks like any other document |
| Attack on the optional classifier | It can only raise suspicion, reads content as data, and answers in a fixed format | It may miss attacks |

## Attacks on the gateway

| Attack | Defence | Remains |
|---|---|---|
| Stolen API key | Scopes, one application per key, expiry, revocation, only a keyed hash is stored | The key works until someone revokes it |
| Guessing keys or passwords | Limits per address and user name, slow password hash, same answer for unknown users | Many addresses at once. Put a proxy or firewall in front |
| Session theft, forged requests from other sites | Cookie not readable by scripts and limited to the same site, extra token, strict content policy, idle timeout | A compromised browser |
| Script injected through logged content | The dashboard renders text only, no HTML from events. Invisible characters are shown as codes. Scripts only from the gateway itself | |
| Unauthorised policy change | API keys have no such route. Admin role plus password. Guardrails can't be edited. Versions and audit trail | A malicious administrator can still grant tools or change the editable policies |
| Hostile files | Type decided by content. Parsing in a separate process with a time limit. Sizes, pages and unpacked size are limited. Macros and scripts never run | A flaw in the parsing library. The process gets no secrets in its environment, but runs under the same account, so use the container |
| Overload: huge bodies, slow patterns | Size limit while reading, bounded patterns, time limits in the database, rate limit per key | Distributed attacks on the network |
| Server used to reach internal addresses | The gateway never opens addresses from content. Only the optional classifier is contacted | |
| Secrets in logs or the database | Redaction before storing and logging, hidden database parameters, keyed fingerprints | Unusual formats. Uploaded documents are stored in full |
| Altered records | Append-only rights and triggers, chained hashes | The owner account can remove the newest entries |
| Vulnerable dependency | Versions pinned with hashes, audits for Python and npm | New flaws after the audit. Repeat it regularly |

## Out of scope

- Applications that don't ask the gateway or ignore its answer
- Images, audio and video
- Poisoned training data and flaws in the model itself
- Moderation of insults, violence or similar content
- Facts: whether a text is true

## If something gets through

1. **Revoke** the API key or the tool grant. Both work at once and need no password confirmation.
2. **Look up** the request ID under Live Security Events. It shows labels, reasons and policies. Under Trust Boundaries you see what a passage was made from.
3. **Mark** the event as confirmed or false alarm, so that the numbers stay useful.
4. **Tighten** a policy and test it on samples before saving it.
5. **Add** the text to the lab, together with a harmless one that looks similar.
