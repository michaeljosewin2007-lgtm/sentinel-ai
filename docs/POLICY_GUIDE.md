# Security policy guide

Policies turn what the gateway found into a decision. You manage them in the dashboard under Policies. Changing them takes an administrator who has confirmed the password. API keys can't touch them, and neither can documents or anything else a model reads.

## How a decision is made

1. The gateway collects facts, for example the risk level, the trust label of the source, or whether an agent has a permission.
2. Every enabled policy whose conditions are true applies.
3. The strictest one decides: block, then needs review, then allowed with warning.
4. If none applies, low risk is allowed and anything above gets a warning.

So a new policy can make a decision stricter, never weaker. There are two ways to loosen something: change or switch off a policy that isn't locked, or add an [exception](#exceptions).

## Supplied policies

Guardrails are locked. Nobody can change them in the dashboard, not even an administrator.

| | Policy | Decision | |
|---|---|---|---|
| **Content** | | | |
| SNT-101 | External content cannot override instructions | Block | locked |
| SNT-102 | Critical-risk content is blocked | Block | locked |
| SNT-103 | High-risk content needs review | Review | editable |
| SNT-104 | Untrusted content cannot pose as instructions | Block | locked |
| SNT-105 | Trust label raised above its origin | Review | editable |
| **Tools** | | | |
| SNT-201 | Unknown agents are denied | Block | locked |
| SNT-202 | Unknown tools are denied | Block | locked |
| SNT-203 | Missing permission is denied | Block | locked |
| SNT-204 | Untrusted content cannot authorize tools | Block | locked |
| SNT-205 | Invalid arguments are rejected | Block | locked |
| SNT-206 | Secrets cannot be passed to tools | Block | locked |
| SNT-207 | Sensitive tools require human approval | Review | locked |
| SNT-208 | Call budget exceeded | Block | locked |
| SNT-209 | Actions influenced by untrusted content need approval | Review | editable |
| SNT-210 | Actions nobody asked for need approval | Review | editable |
| SNT-211 | Manipulation inside tool arguments needs review | Review | editable |
| SNT-212 | Actions after a suspicious text need approval | Review | editable |
| **Output** | | | |
| SNT-301 | Secrets never leave in output | Block | locked |
| SNT-302 | Protected information never leaves in output | Block | locked |
| SNT-303 | Links that carry data out are blocked | Block | editable |
| SNT-304 | Personal and internal details are redacted | Warning | editable |
| **Documents** | | | |
| SNT-401 | Documents with embedded instructions are quarantined | Review | locked |
| SNT-402 | Documents with active content need review | Review | editable |
| **Built into the code** | | | |
| SNT-901 | Secrets are never written to logs | always | locked |
| SNT-902 | Content cannot change policies or permissions | always | locked |
| SNT-903 | The audit trail is append-only | always | locked |

**Think twice before you switch off SNT-209.** Detection misses many reworded attacks. This policy doesn't need detection: once the model has read outside content, a tool that changes something has to wait for a person.

SNT-212 gives warnings a consequence. If a message or text got a warning and the model has read it, a tool that changes something waits for a person too. This also happens after a false alarm, for the rest of that conversation. A new session starts without it.

## Add a policy

1. Open Policies and choose *New policy*.
2. Choose where it applies: content, tool calls, output or documents.
3. Describe when it applies. For nested conditions, switch to JSON.
4. Choose the decision. The recommended action is sent to the application together with the decision.
5. Choose *Test policy*. The dashboard runs all test cases of the lab with and without your policy and shows every decision that would change. You can add a text of your own.
6. Choose *Save policy*. It takes effect within about two seconds.

Every save creates a version. *History* shows who changed what and can restore an older version. The audit trail records it too.

## Conditions

A condition compares one property with a value:

```json policy INSPECT
{"field": "risk_level", "op": "gte", "value": "MEDIUM"}
```

Combine conditions with `all`, `any` and `not`, up to five levels deep:

```json policy INSPECT
{"all": [
  {"field": "application", "op": "eq", "value": "payroll-assistant"},
  {"any": [
    {"field": "risk_level", "op": "gte", "value": "MEDIUM"},
    {"field": "categories", "op": "contains_any", "value": ["CONFIDENTIAL_REQUEST"]}
  ]}
]}
```

| Type of property | Operators |
|---|---|
| Text or fixed choice | `eq`, `neq`, `in`, `not_in` |
| Level (risk, confidence, sensitivity) | `eq`, `gte`, `lte` |
| List | `contains_any`, `contains_all`, `contains_none` |
| Yes or no | `eq` |

| Property | Available for | Meaning |
|---|---|---|
| `application`, `environment` | all | Who is asking |
| `risk_level` | all | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `categories` | all | Kinds of manipulation found |
| `confidence` | content, output, documents | `LOW`, `MODERATE`, `HIGH` |
| `source_label`, `source_tier` | content, documents | Trust label after the checks, and its group |
| `declared_label`, `trust_elevation` | content | Label the application claimed, and whether that was too high |
| `agent`, `tool` | tools | Names |
| `agent_known`, `tool_known`, `permission_granted`, `arguments_valid` | tools | Results of the checks |
| `secret_in_arguments`, `injection_level` | tools | What was found inside the arguments |
| `tool_sensitivity`, `side_effects`, `needs_approval`, `approved` | tools | Properties of the tool, and whether a person approved the call |
| `origin_label` | tools | Who asked for the call |
| `context_tainted`, `context_flagged` | tools | Whether the model had read untrusted content, or a text that got a warning or more |
| `rate_exceeded` | tools | Call budget used up |
| `leak_kinds` | output | Kinds of sensitive data found |
| `active_content`, `source_type` | documents | Macros or scripts, and the file format |

A tool policy that asks for review should also contain `{"field": "approved", "op": "eq", "value": false}`. Otherwise the call is still held after someone has approved it.

## Examples

**Notifications always need approval in production** (tool calls, needs review):

```json policy TOOL
{"all": [
  {"field": "tool", "op": "eq", "value": "send_notification"},
  {"field": "environment", "op": "eq", "value": "production"},
  {"field": "approved", "op": "eq", "value": false}
]}
```

**One agent may do nothing that changes data once it has read a web page** (tool calls, block):

```json policy TOOL
{"all": [
  {"field": "agent", "op": "eq", "value": "research-agent"},
  {"field": "context_tainted", "op": "eq", "value": true},
  {"field": "side_effects", "op": "eq", "value": true}
]}
```

**Look at every PDF with a warning before anyone can search it** (documents, needs review):

```json policy DOCUMENT
{"all": [
  {"field": "source_type", "op": "eq", "value": "pdf"},
  {"field": "risk_level", "op": "gte", "value": "MEDIUM"}
]}
```

**Hold every answer that contains payment data** (output, needs review):

```json policy OUTPUT
{"field": "leak_kinds", "op": "contains_any", "value": ["PAYMENT_CARD", "IBAN"]}
```

## Exceptions

Some applications work with texts that look like attacks, for example a help desk that collects phishing mails. For those, an exception turns *needs review* into *allowed with warning*. It is limited on purpose:

- It only works for content, not for tools, output or documents.
- It must name one application with `eq`.
- It never weakens a block or a locked policy.

```json exception INSPECT
{"all": [
  {"field": "application", "op": "eq", "value": "phishing-desk"},
  {"field": "source_label", "op": "eq", "value": "UNTRUSTED_DOCUMENT"}
]}
```

## Finding the right level

- Start with the supplied policies and look at the review queue after a few days. Mark harmless entries as false alarms: the overview shows their share.
- Too many harmless texts held? Look at which category causes it. Raising the threshold for "high" in the settings affects everything, a policy or exception for one application affects less.
- Handling salaries, health or payment data? Set the data sensitivity in the application's requests, and add a policy that reviews medium risk for this application.
- Test with your own texts, not only with the lab: `python scripts/evaluate.py folder path/to/your/documents` counts false alarms on documents you trust. The [testing guide](TESTING.md) explains it.
