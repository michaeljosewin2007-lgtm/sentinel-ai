"""A web API that checks questions, answers and one tool with the gateway.

uvicorn --factory fastapi_app:main --app-dir examples --port 8200
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from shared import GATEWAY, OfflineModel, api_key

from sentinel_sdk import ActionBlocked, AsyncSentinel, ReviewRequired, SentinelUnavailable

SYSTEM_PROMPT = "You are the help desk of a small shop. Never mention the internal price list."
FACTS = "The shop is open from nine to six. Returns are free within thirty days. Lamps have a two year guarantee."


class Question(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class Report(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    format: str = "markdown"


def create_app(sentinel: AsyncSentinel, model: OfflineModel | None = None) -> FastAPI:
    app = FastAPI(title="Example help desk")
    model = model or OfflineModel()

    @app.exception_handler(SentinelUnavailable)
    async def no_decision(_: Request, __: SentinelUnavailable) -> JSONResponse:
        """No decision means no answer. Never fall back to calling the model unchecked."""
        return JSONResponse({"detail": "The safety check is not available. Try again later."}, status_code=503)

    @app.exception_handler(ActionBlocked)
    async def not_run(_: Request, error: ActionBlocked) -> JSONResponse:
        if isinstance(error, ReviewRequired):
            return JSONResponse({"detail": "A person has to approve this first.", "approval_id": error.approval_id}, status_code=202)
        return JSONResponse({"detail": "This action is not allowed.", "reference": error.authorization.request_id}, status_code=403)

    @app.post("/ask")
    async def ask(body: Question) -> dict[str, str]:
        session = sentinel.session("assistant")
        question = await session.inspect(body.text)
        if not question.allowed:
            raise HTTPException(422, {"message": "This question was not accepted.", "reference": question.request_id})
        messages = [("system", SYSTEM_PROMPT), ("user", body.text), ("assistant", FACTS)]
        reply = model.reply([{"role": role, "content": content} for role, content in messages])
        answer = await session.check_output(reply.text, protected_context=[SYSTEM_PROMPT])
        return {"answer": answer.safe_output, "reference": answer.request_id}

    @app.post("/reports")
    async def reports(body: Report) -> dict[str, str]:
        session = sentinel.session("assistant")
        await session.inspect(body.title)

        @session.guard("generate_report")
        async def generate_report(title: str, format: str) -> str:
            return f"{title}.{'md' if format == 'markdown' else format}"

        return {"file": await generate_report(title=body.title, format=body.format)}

    return app


def main() -> FastAPI:
    return create_app(AsyncSentinel(api_key(), GATEWAY))
