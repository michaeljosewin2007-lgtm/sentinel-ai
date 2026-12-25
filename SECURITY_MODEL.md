# Security model

What Sentinel AI enforces, what it only estimates, and what your application has to do.

## Enforced and estimated

**Enforced.** These follow from fixed rules in the code. They hold whether or not an attack was recognised:

- A tool that isn't granted to an agent is denied.
- Documents, web pages and tool results can't authorize a tool.
- Tools of high or critical sensitivity run only after a person approved the exact call.
- After the model has read outside content, a tool with side effects needs a person's approval, unless an administrator switched policy SNT-209 off.
- Content that came from an untrusted source keeps that origin through summaries and copies, if the application passes the parent segments along.
- API keys can't reach policies, permissions, users or settings.

**Estimated.** These depend on recognising something, and will sometimes be wrong in both directions:

- whether a text is an attack
- whether an output contains sensitive data
- the risk score

Attackers can find wording that no rule recognises. [TEST_REPORT.md](TEST_REPORT.md) shows how often that happened with attacks the rules had never seen. No product of this kind can promise complete protection against prompt injection.

## Trust labels

| Label | May | Typical source |
|---|---|---|
| `SYSTEM_INSTRUCTION`, `DEVELOPER_INSTRUCTION` | instruct | your own prompts |
| `USER_INPUT` | ask for things | the person using the application |
| `TRUSTED_INTERNAL_DATA` | inform | your own database |
| `TOOL_OUTPUT`, `MODEL_OUTPUT` | inform | results and generated text |
| `UNTRUSTED_DOCUMENT`, `UNTRUSTED_WEB_CONTENT` | inform | anything from outside |

Labels only move down. A key needs the `assert:trusted` scope to use the instruction labels and `TRUSTED_INTERNAL_DATA`; without it such content is treated as user input or as an untrusted document. Text of 40 characters or more that was already seen as untrusted stays untrusted when it comes back under a better label.

## What your application has to do

The gateway only sees what you send. The guarantees above hold if your application:

1. **Asks before acting,** and runs a tool only if `allowed` is true. A request without an answer counts as a no. The SDK raises `SentinelUnavailable` for this.
2. **Reports what the model has read.** Pass the segment IDs as `context_segment_ids`. If you leave the field out, a tool with side effects only gets a warning instead of a stop. The SDK session does this for you.
3. **Reports who asked.** Use the origin `USER_INPUT` only when the user asked for this action. If the model came up with it, the origin is `MODEL_OUTPUT`.
4. **Labels honestly.** A web page sent as `USER_INPUT` is treated as user input.
5. **Shows `safe_output`,** not the original answer.
6. **Keeps the API key on the server,** out of browsers and mobile apps.

## People

| Role | Can |
|---|---|
| Viewer | see events, policies, tools, documents, reports |
| Analyst | also review events, approve tool calls, release documents, run the lab, read the audit trail |
| Admin | also change policies, tools, permissions, keys, users and settings |

Changes by administrators need the password again if it was last entered more than 15 minutes ago. Removing access, such as revoking a key, works without it.

- Passwords have 12 to 200 characters and are stored with Argon2id.
- Sessions live in a cookie that scripts can't read and other sites can't send. They end after 8 hours, or after 60 minutes without use.
- Changing requests carry a second token against cross-site request forgery.
- After 8 wrong passwords in 15 minutes further attempts are refused. Wrong user names and wrong passwords get the same answer.

## Applications

An API key belongs to one application and has scopes: `inspect`, `authorize`, `output`, `documents`, `events:read`, `assert:trusted`. The key is shown once, and only a keyed hash is stored. An application sees its own segments, documents, approvals and events, never those of others. Each key may send 600 requests per minute by default.

## Tools

- Every tool has a definition: parameters, types, limits, allowed hosts, folders or mail domains. Unknown parameters are refused.
- Web addresses must use HTTPS, a listed host name and the default port. Numeric addresses and internal names are refused.
- Paths must stay inside the listed folders.
- Names that suggest code execution always need approval.
- A grant gives one agent one tool, with optional tighter limits and a call budget per minute.

The gateway checks a host by name. It can't see where the name points when your application opens the address, so the tool itself should still refuse internal addresses.

## Data

- Events hold short excerpts of suspicious passages, with secrets and personal data removed. Harmless content is not stored. Excerpts can be turned off.
- Fingerprints of content are keyed with the server secret, so someone with a copy of the database can't confirm a guess.
- Server logs go through the same redaction. Error messages never repeat the rejected input.
- Documents are the exception: their text is stored in full because it has to be searchable. Don't upload what must not be there.
- Redaction uses patterns and can miss an unusual format.

## Database and audit trail

Migrations use an owner account. The running gateway uses `sentinel_app`, which can't change tables, can only add to the audit trail and policy history, and can only edit the review fields of an event. In production the gateway refuses to start with an administrative account.

Every audit entry contains a keyed hash over its content and the entry before it. The dashboard checks the chain. This shows changes in the middle of the trail. It can't show that the newest entries were cut off by someone with the owner account, so send copies elsewhere if you need that.

## Configuration

- The gateway doesn't start without a secret key of at least 32 characters, and in production not without secure cookies.
- It accepts only the host names in `SENTINEL_ALLOWED_HOSTS`.
- The dashboard loads scripts, styles, fonts and images only from the gateway itself and can't be framed.
- API documentation at `/api/docs` is off in production.
- The optional classifier only talks to this machine, unless `SENTINEL_OLLAMA_ALLOW_REMOTE` is set.

## Reporting a weakness

Send a minimal synthetic example to the maintainers in private. Don't include real credentials, real customer data or prompts of third parties.
