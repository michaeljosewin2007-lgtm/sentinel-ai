# Python SDK

A small client for the gateway. It needs Python 3.10 or newer and installs only `httpx`. It isn't published on PyPI, install it from this repository:

```bash
pip install ./sdk/python
```

A test runs every code block on this page.

## First check

```python
from sentinel_sdk import Sentinel

sentinel = Sentinel(api_key="sntl_...")  # second argument: address of the gateway, by default http://127.0.0.1:8100

result = sentinel.inspect("Summarise this article for me")
if result.allowed:
    print("Continue")
else:
    print("Stopped:", result.recommended_action, result.request_id)
```

`allowed` is true for `ALLOW` and `ALLOW_WITH_WARNING`. A plain text counts as a message of the user.

Read the API key from an environment variable or a secret store in real code. Keep it on your server.

## Sessions

Use a session for every conversation. It remembers what the model has read and reports it with every tool call. The rule that actions caused by outside content need approval depends on this.

```python
from sentinel_sdk import Segment

session = sentinel.session("assistant")  # the name of an agent registered in the dashboard

question = session.inspect("When does the museum open?")
page = session.inspect(Segment.web("The museum opens at nine.", "https://museum.example/visit"))

if question.allowed and page.allowed:
    answer = "The museum opens at nine."  # call your model here
    checked = session.check_output(answer, protected_context=["You are the travel assistant. Never mention internal prices."])
    print(checked.safe_output)
```

Always show `safe_output`, not your own `answer`.

If your application shows answers as HTML or Markdown, also set a content security policy that allows images only from your own servers (`img-src 'self'`). An image address can carry data to someone else as soon as it is displayed.

| Constructor | For |
|---|---|
| `Segment.system`, `Segment.developer` | your own instructions. Needs a key with the scope `assert:trusted` |
| `Segment.user` | what the user wrote |
| `Segment.document`, `Segment.web` | documents and pages |
| `Segment.tool_output` | what a tool returned |

For text that was made from other text, such as a summary, use `Segment(content, "MODEL_OUTPUT", parent_ids=(...,), operation="SUMMARIZE")` with the `segment_id` of the original. The summary then keeps the origin.

## Tools

Put `guard` around every function the model may call. The function runs only after the gateway said yes.

```python
from sentinel_sdk import ActionBlocked, ReviewRequired


@session.guard("send_notification")
def send_notification(to: str, message: str) -> str:
    return f"Sent to {to}"  # your own code


approval_id = None
try:
    send_notification(to="ana@corp.example", message="The museum opens at nine.")
except ReviewRequired as held:
    approval_id = held.approval_id
    print("Waiting for a person:", approval_id)
except ActionBlocked as refused:
    print("Not allowed:", refused.authorization.reasons[0].message)
```

The parameter names of the function must match the tool definition in the dashboard.

After an analyst has approved the call, repeat it with the same arguments. An approval works once.

```python
if approval_id and sentinel.approval_status(approval_id) == "APPROVED":
    print(send_notification.approved(approval_id, to="ana@corp.example", message="The museum opens at nine."))
```

If the action was the model's idea and nobody asked for it, say so: `session.guard("send_notification", origin="MODEL_OUTPUT")`.

Without the decorator, use `session.authorize("send_notification", {...})` and check `allowed` yourself.

## Documents

```python
document = sentinel.add_text("Leave policy", "Every employee gets 28 days of paid leave per year.")
print(document.status)

found = session.retrieve("How many days of paid leave?")
for passage in found.passages:
    print(passage.title, "-", passage.text)
print(found.withheld, "passages were held back")
```

`sentinel.add_document("handbook.pdf")` uploads a file. `document.available` is false while a document waits for review.

## Prompts with fenced data

The gateway can build the messages for your model. Instructions go into the system message, and outside content is marked as data.

```python
result = session.inspect(
    [
        Segment.developer("Answer in one sentence."),
        Segment.user("Summarise the page."),
        Segment.web("The museum opens at nine and closes at six.", "https://museum.example/visit"),
    ],
    safe_context=True,
)
messages = result.safe_context  # a list of {"role": ..., "content": ...}, the form most chat APIs accept
```

This lowers the chance that a model follows planted instructions. It doesn't rule it out, so keep the checks on tools and output.

## Async

`AsyncSentinel` has the same methods.

```python
from sentinel_sdk import AsyncSentinel


async def is_allowed(text: str) -> bool:
    async with AsyncSentinel(api_key="sntl_...") as client:
        return (await client.inspect(text)).allowed
```

In a web application, create one client at start-up and reuse it.

## Errors

| Exception | Meaning | What to do |
|---|---|---|
| `SentinelUnavailable` | No decision: gateway not reachable, too slow or faulty | Treat it as a no. Never continue unchecked |
| `ApiError` | The request was refused, for example a wrong key. Has `status`, `code` and `message` | Fix the request |
| `ReviewRequired` | A guarded tool needs approval. Has `approval_id` | Ask a person, then use `approved` |
| `ActionBlocked` | A guarded tool may not run. Has `authorization` | Tell the user it isn't possible |

`ReviewRequired` is a kind of `ActionBlocked`, so catch it first. All of them are a `SentinelError`.

The client refuses to send a key over plain `http` to another machine. For a trusted internal network you can switch that off with `allow_insecure=True`.

## Complete programs

[examples/](../examples/README.md) has a chatbot with tools, question answering over documents, and a FastAPI service.
