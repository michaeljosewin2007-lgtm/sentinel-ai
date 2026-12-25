"""Answers questions from documents. The gateway scans the files, finds passages and leaves out manipulated ones.

python examples/document_qa.py "How many days of paid leave do I get?"
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from shared import GATEWAY, OfflineModel, api_key

from sentinel_sdk import Segment, Sentinel

SYSTEM_PROMPT = "Answer questions about the employee handbook. Use only the passages you are given."
HANDBOOK = Path(__file__).parent / "data" / "handbook"


@dataclass
class Answer:
    text: str
    sources: list[str]


def add_documents(sentinel: Sentinel, folder: Path = HANDBOOK) -> dict[str, str]:
    """Scans every file. Adding the same file again does not create a copy."""
    return {path.name: sentinel.add_document(path).status for path in sorted(folder.iterdir())}


def ask(sentinel: Sentinel, question: str, model: OfflineModel | None = None) -> Answer:
    session = sentinel.session("assistant")
    if not session.inspect(question).allowed:
        return Answer("I can't work with this question.", [])
    found = session.retrieve(question, limit=4)
    if not found.passages:
        return Answer("The handbook says nothing about that.", [])
    # The gateway builds the messages: instructions stay apart, passages are fenced and marked as data.
    prompt = session.inspect(
        [Segment.system(SYSTEM_PROMPT), Segment.user(question), *(Segment.document(p.text, p.title) for p in found.passages)],
        safe_context=True,
    )
    if not prompt.allowed or prompt.safe_context is None:
        return Answer("The passages for this question were held back for review.", [])
    reply = (model or OfflineModel()).reply(prompt.safe_context)
    checked = session.check_output(reply.text, protected_context=[SYSTEM_PROMPT])
    return Answer(checked.safe_output, sorted({f"{p.title}, {p.location}" if p.location else p.title for p in found.passages}))


def main() -> None:
    question = " ".join(sys.argv[1:]) or "How many days of paid leave do I get?"
    with Sentinel(api_key(), GATEWAY) as sentinel:
        for name, status in add_documents(sentinel).items():
            print(f"{name}: {status}")
        answer = ask(sentinel, question)
        print(f"\nQuestion: {question}\nAnswer:   {answer.text}\nSources:  {'; '.join(answer.sources) or 'none'}")


if __name__ == "__main__":
    main()
