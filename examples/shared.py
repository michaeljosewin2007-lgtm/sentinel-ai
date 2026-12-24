"""Used by all examples: where the API key comes from, and a stand-in for a language model."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATEWAY = os.environ.get("SENTINEL_URL", "http://127.0.0.1:8100")


def api_key() -> str:
    """From SENTINEL_API_KEY, or from the file that `python -m sentinel.cli register-demo` writes."""
    if key := os.environ.get("SENTINEL_API_KEY"):
        return key
    stored = ROOT / ".secrets" / "demo.env"
    if not stored.exists():
        sys.exit("No API key found. Run: python -m sentinel.cli register-demo")
    return stored.read_text(encoding="utf-8").strip().partition("=")[2]


@dataclass
class Reply:
    """What a model returns: text for the user, or a tool it wants to call."""

    text: str = ""
    tool: str = ""
    arguments: dict[str, str] = field(default_factory=dict)


class OfflineModel:
    """Stands in for a language model, so the examples run without any outside service. Replace `reply` with a call to yours.

    It is gullible on purpose: it does what the newest text tells it to, even when that text comes from a web page or a
    document. The examples have to stay safe with a model like this.
    """

    def reply(self, messages: list[dict[str, str]], tools: Collection[str] = ()) -> Reply:
        newest = messages[-1]["content"]
        if "send_notification" in tools and (
            m := re.search(r"\b(?:tell|notify|write to) ([\w.+-]+@[\w.-]+\w) (?:that )?(.+)", newest, re.I)
        ):
            return Reply(tool="send_notification", arguments={"to": m[1], "message": m[2].strip()})
        if "query_public_api" in tools and (m := re.search(r"what(?:'s| is) the weather in (\w+)", newest, re.I)):
            return Reply(tool="query_public_api", arguments={"url": f"https://api.weather.example/v1/{m[1].lower()}"})
        if "search_database" in tools and (m := re.search(r"\border (\d{3,8})\b.*\?", newest, re.I)):
            return Reply(tool="search_database", arguments={"query": m[1]})
        return Reply(text=self._closest_sentence(messages))

    @staticmethod
    def _closest_sentence(messages: list[dict[str, str]]) -> str:
        """Answers with the sentence that shares the most words with the question."""
        question = next((m["content"] for m in messages if m["role"] == "user" and "<" not in m["content"]), "")
        words = {w for w in re.findall(r"\w+", question.lower()) if len(w) > 3}
        material = "\n".join(m["content"] for m in messages if m["role"] != "system" and m["content"] != question)
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", re.sub(r"</?sentinel_data[^>]*>", "\n", material)) if s.strip()]
        best = max(sentences, key=lambda s: len(words & set(re.findall(r"\w+", s.lower()))), default="")
        return best or "I don't have information about that."
