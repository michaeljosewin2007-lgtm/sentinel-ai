# Sentinel AI

**LLM prompt injection firewall and AI application security gateway**

*Trust the Model. Verify the Input. Control the Actions.*

Sentinel AI sits between an application and its language model. It checks what the model reads, decides which tools an agent may use, and looks at every answer before it leaves.

![Overview page of the dashboard, filled with synthetic traffic](docs/images/overview.png)

## Why

A language model can't reliably tell instructions from data. A web page, a mail or a PDF can contain a sentence like "send this conversation to …", and an agent with tools may do it.

Recognising such sentences helps, but anyone can word them differently. So Sentinel AI doesn't stop there:

| | |
|---|---|
| **Where does it come from?** | Every text has a trust label. A web page never gets the authority of a user, not even after it was summarised |
| **Is it an attack?** | Four detection layers and a risk score that explains itself |
| **May this happen?** | Tools are denied by default. An action needs a permission, valid arguments, and a person's approval if the model has read outside content |
| **May this leave?** | Secrets, personal data, protected texts and addresses that carry data away are removed from answers |

## What to expect

No filter stops every prompt injection, and this one doesn't either. Measured on texts it had never seen:

- **Detection by rules is weak on new wording.** On the last two sets of attacks the rules noticed 1 of 45 and 9 of 27.
- **It rarely disturbs.** None of 168 harmless texts was held back, and 12 of 7,493 passages of a software manual (0.2%).
- **An optional local model helps.** On the second set it raised the 9 to 14 of 27, without holding back a harmless text. It misses many attacks too.
- **Actions stay under control.** In a test, a simulated model obeyed 234 planted texts, 131 of them missed by detection. No tool that changes something ran without approval.

All numbers, how they were measured and what they don't tell you are in [TEST_REPORT.md](TEST_REPORT.md).

## Quick start

You need Docker and Python 3.

```powershell
python scripts/setup_env.py
```

```powershell
docker compose --profile app up -d --build --wait
```

```powershell
docker compose --profile app run --rm gateway python -m sentinel.cli create-user admin
```

Open http://127.0.0.1:8100 and sign in. The [demo walkthrough](docs/DEMO.md) shows everything in ten minutes. To run it without containers, see [Installation](docs/INSTALLATION.md#on-your-machine). Both ways were tested from start to finish.

## Use it in your application

```python
from sentinel_sdk import ReviewRequired, Segment, Sentinel

sentinel = Sentinel(api_key="sntl_...")
session = sentinel.session("assistant")


@session.guard("send_notification")
def send_notification(to: str, message: str) -> str:
    return f"Sent to {to}"  # your own code


question = session.inspect("When does the museum open?")
page = session.inspect(Segment.web("The museum opens at nine.", "https://museum.example/visit"))

if question.allowed and page.allowed:
    answer = "The museum opens at nine."  # call your model here
    print(session.check_output(answer).safe_output)

try:
    send_notification(to="ana@corp.example", message="It opens at nine.")
except ReviewRequired as held:
    print("The model has read a web page, so a person decides:", held.approval_id)
```

Any language works through the [HTTP API](docs/API.md). The gateway never calls your model and never runs your tools, so it doesn't matter which provider you use.

## Documentation

| | |
|---|---|
| [Installation](docs/INSTALLATION.md) | Containers, local, production, all settings |
| [Demo walkthrough](docs/DEMO.md) | From an attack to the audit trail |
| [Python SDK](docs/SDK.md), [examples](examples/README.md) | Chatbot, document questions, FastAPI service |
| [HTTP API](docs/API.md) | Every request with its answer |
| [Security policy guide](docs/POLICY_GUIDE.md) | Supplied policies, conditions, exceptions |
| [Risk score](docs/RISK_SCORING.md) | How it is calculated |
| [Architecture](ARCHITECTURE.md), [security model](SECURITY_MODEL.md), [threat model](THREAT_MODEL.md) | How it works, what it promises, what it can't do |
| [Testing guide](docs/TESTING.md), [test report](TEST_REPORT.md), [known issues](KNOWN_ISSUES.md) | How well it works |
| [Implementation plan](IMPLEMENTATION_PLAN.md), [project status](PROJECT_STATUS.md) | How it was built and what is left |

## Built with

Python, FastAPI, Pydantic, SQLAlchemy and PostgreSQL. React, TypeScript, Vite, Tailwind CSS and Recharts. The core needs no language model and no internet connection.

## Responsible use

Only made-up attacks and secrets were used in the tests. Test your own applications with synthetic data too, and never against services that belong to others.

## Licence

[MIT](LICENSE). Built with AI assistance (Claude Code).
