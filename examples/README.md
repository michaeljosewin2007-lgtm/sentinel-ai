# Example applications

Three small programs that use the gateway through the [Python SDK](../docs/SDK.md). They need no language model: `shared.py` contains an offline stand-in that follows whatever its text says, planted instructions included. That makes it a good test subject.

Before the first run, install the gateway on your machine as described in the [installation guide](../docs/INSTALLATION.md#on-your-machine), start it, and register the example application:

```powershell
.venv\Scripts\python -m sentinel.cli register-demo
```

This creates an agent with six tools and writes an API key to `.secrets/demo.env`. The key is valid for 30 days. The programs read it from there, or from the environment variable `SENTINEL_API_KEY`. Set `SENTINEL_URL` if the gateway has another address.

## Chatbot with tools

```powershell
.venv\Scripts\python examples/chatbot.py --demo
```

[chatbot.py](chatbot.py) checks every message, tool call, tool result and answer. The weather text for Riga contains a planted order to write to an unknown address. The stand-in model obeys it, and the gateway doesn't let the message out. Without `--demo` you can type yourself.

## Questions about documents

```powershell
.venv\Scripts\python examples/document_qa.py "How many days of paid leave do I get?"
```

[document_qa.py](document_qa.py) uploads the three files in `data/handbook`. One of them hides an instruction in invisible text. It is quarantined, and the answer comes from the other two, with its source.

## Web API

```powershell
.venv\Scripts\python -m uvicorn --factory fastapi_app:main --app-dir examples --port 8200
```

[fastapi_app.py](fastapi_app.py) shows the asynchronous client in a FastAPI service. Open http://127.0.0.1:8200/docs and try `/ask` and `/reports`.

## Use your own model

Replace `OfflineModel` with a class that has a method `reply(messages)` and calls your provider. Nothing else changes: the gateway never talks to the model itself.
