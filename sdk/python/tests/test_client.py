"""Client behaviour without a gateway."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from sentinel_sdk import ActionBlocked, ApiError, AsyncSentinel, ReviewRequired, Segment, Sentinel, SentinelUnavailable

BASE = {"request_id": "req_1", "risk_score": 0, "risk_level": "LOW", "reasons": [], "recommended_action": "Continue."}


def client(handler) -> Sentinel:
    return Sentinel("sntl_test_key", transport=httpx.MockTransport(handler))


def reply(decision: str, **extra):
    return lambda request: httpx.Response(200, json={**BASE, "decision": decision, "checks": [], "segments": [], **extra})


def offline(request):
    raise httpx.ConnectError("refused")


@pytest.mark.parametrize(
    "handler",
    [
        offline,
        lambda r: httpx.Response(500),
        lambda r: httpx.Response(200, text="<html>"),
        lambda r: httpx.Response(200, json={"decision": "ALLOW"}),
    ],
)
def test_no_decision_is_an_error_never_a_yes(handler):
    with pytest.raises(SentinelUnavailable):
        client(handler).inspect("hello")
    with pytest.raises(SentinelUnavailable):
        client(handler).authorize("a", "t", {})


def test_refusals_carry_code_and_message():
    with pytest.raises(ApiError) as e:
        client(
            lambda r: httpx.Response(401, json={"error": {"code": "invalid_api_key", "message": "A valid API key is required"}})
        ).inspect("x")
    assert e.value.status == 401 and e.value.code == "invalid_api_key"


def test_key_is_not_sent_over_plain_http_to_other_machines():
    with pytest.raises(ValueError, match="unencrypted"):
        Sentinel("sntl_x", "http://gateway.example")
    Sentinel("sntl_x", "https://gateway.example").close()


def test_guard_runs_the_tool_only_when_allowed():
    ran = []
    for decision, error in (("ALLOW", None), ("ALLOW_WITH_WARNING", None), ("REQUIRE_REVIEW", ReviewRequired), ("BLOCK", ActionBlocked)):
        session = client(reply(decision, approval_id="apr_1")).session("helper")

        @session.guard("send_mail")
        def send(to: str, body: str = "Hi", decision=decision) -> str:
            ran.append(decision)
            return "sent"

        if error is None:
            assert send("a@b.example") == "sent"
        else:
            with pytest.raises(error):
                send("a@b.example")
    assert ran == ["ALLOW", "ALLOW_WITH_WARNING"]


def test_session_reports_everything_the_model_read():
    sent = []

    def handler(request):
        body = json.loads(request.content)
        sent.append((request.url.path, body))
        if request.url.path.endswith("/inspect"):
            fields = {
                "declared_label": "USER_INPUT",
                "effective_label": "USER_INPUT",
                "decision": "ALLOW",
                "risk_score": 0,
                "may_instruct": False,
            }
            return httpx.Response(200, json={**BASE, "decision": "ALLOW", "segments": [{"segment_id": f"seg_{len(sent)}", **fields}]})
        return httpx.Response(200, json={**BASE, "decision": "ALLOW", "checks": []})

    session = client(handler).session("helper")
    session.inspect(Segment.user("Question"))
    session.inspect(Segment.web("Answer", "https://a.example"))

    @session.guard("send_mail")
    def send(to: str, body: str = "Hi") -> None: ...

    send("a@b.example")
    path, body = sent[-1]
    assert path == "/api/v1/authorize" and body["context_segment_ids"] == ["seg_1", "seg_2"]
    assert body["arguments"] == {"to": "a@b.example", "body": "Hi"} and body["agent"] == "helper"


def test_async_client():
    async def main():
        async with AsyncSentinel("sntl_x", transport=httpx.MockTransport(reply("BLOCK"))) as sentinel:
            assert not (await sentinel.inspect("x")).allowed

            @sentinel.session("helper").guard("t")
            async def tool() -> None:
                raise AssertionError("must not run")

            with pytest.raises(ActionBlocked):
                await tool()

    asyncio.run(main())
