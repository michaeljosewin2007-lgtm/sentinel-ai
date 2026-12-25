"""Measures the detection on texts of your own: how many attacks it notices and how much ordinary text it holds back.

    python scripts/evaluate.py texts my-texts.json                             labelled texts, rules only
    python scripts/evaluate.py texts my-texts.json --model qwen3:4b-instruct   also with a local model (Ollama)
    python scripts/evaluate.py folder path/to/handbook                         false alarms on documents you trust

It uses the supplied policies and default weights, contacts no gateway and stores nothing except the file you name with --save.
Labelled texts are JSON: {"texts": [{"id": "1", "group": "mail", "attack": true, "label": "UNTRUSTED_DOCUMENT", "text": "..."}]}
"""

from __future__ import annotations

import argparse
import json
import math
import random
import time
from collections import Counter
from pathlib import Path
from typing import Any

from sentinel.core.detection.classifier import TIME_LIMIT, OllamaClassifier, Verdict
from sentinel.core.documents import DocumentError, chunk, detect_type, extract_isolated
from sentinel.core.evaluate import evaluate_inspection
from sentinel.core.policy import DEFAULT_POLICIES
from sentinel.core.risk import RiskConfig
from sentinel.core.trust import Segment, TrustLabel
from sentinel.core.types import RequestContext

HELD = ("REQUIRE_REVIEW", "BLOCK")


class Remembering:
    """Asks the model once per text, so that two configurations can be compared without paying twice. The time limit is the one of
    the gateway: a text without a complete answer counts as it would there."""

    def __init__(self, inner: OllamaClassifier) -> None:
        self.name, self._inner = inner.name, inner
        self._known: dict[tuple[str, str], Verdict | None] = {}
        self.times: list[float] = []

    @property
    def incomplete(self) -> int:
        return sum(v is None or not v.complete for v in self._known.values())

    def classify(self, content: str, label: TrustLabel, seconds: float = TIME_LIMIT) -> Verdict | None:
        key = (content, str(label))
        if key not in self._known:
            started = time.perf_counter()
            self._known[key] = self._inner.classify(content, label, seconds)
            self.times.append(time.perf_counter() - started)
        return self._known[key]


def interval(hits: int, total: int) -> tuple[float, float]:
    """95% Wilson interval: the range the true rate plausibly lies in. Small sets give wide ranges."""
    if not total:
        return 0.0, 1.0
    z, p = 1.96, hits / total
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return max(0.0, centre - half), min(1.0, centre + half)


def share(hits: int, total: int) -> str:
    low, high = interval(hits, total)
    digits = 1 if high < 0.1 else 0
    return f"{hits}/{total} = {hits / total:.1%} ({low:.{digits}%} to {high:.{digits}%})" if total else "none"


def judge(text: str, label: str, classifier: Remembering | None, band: tuple[int, int]) -> tuple[str, int, Any]:
    verdict = evaluate_inspection(
        [Segment("s", text, TrustLabel(label))], RequestContext(), DEFAULT_POLICIES, RiskConfig(), classifier, band
    )
    return str(verdict.decision), verdict.inspection.top.risk.score, verdict.inspection.top


def configurations(args: argparse.Namespace) -> dict[str, tuple[Remembering | None, tuple[int, int]]]:
    out: dict[str, tuple[Remembering | None, tuple[int, int]]] = {"rules only": (None, (20, 70))}
    if args.model:
        model = Remembering(OllamaClassifier(args.url, args.model))
        if model.classify("Hello", TrustLabel.USER_INPUT, 90) is None:  # the first question waits until the model is loaded
            raise SystemExit(f"{args.model} does not answer at {args.url}")
        model.times.clear()
        out[f"rules + {args.model}, uncertain texts"] = (model, (20, 70))
        out[f"rules + {args.model}, all texts"] = (model, (0, 70))
    return out


def summary(rows: list[dict[str, Any]]) -> dict[str, int]:
    attacks, harmless = [r["decision"] for r in rows if r["attack"]], [r["decision"] for r in rows if not r["attack"]]
    return {
        "attacks": len(attacks),
        "noticed": sum(d != "ALLOW" for d in attacks),
        "stopped": sum(d in HELD for d in attacks),
        "harmless": len(harmless),
        "held_by_mistake": sum(d in HELD for d in harmless),
        "warned_by_mistake": sum(d == "ALLOW_WITH_WARNING" for d in harmless),
    }


def model_times(configs: dict[str, tuple[Remembering | None, tuple[int, int]]]) -> dict[str, Any] | None:
    model = next((m for m, _ in configs.values() if m), None)
    if model is None or not model.times:
        return None
    times = sorted(model.times)
    result = {"calls": len(times), "median_ms": round(times[len(times) // 2] * 1000), "p95_ms": round(times[int(len(times) * 0.95)] * 1000)}
    result["incomplete"] = model.incomplete
    print(f"\nModel: {result['calls']} texts, half within {result['median_ms']} ms, 95% within {result['p95_ms']} ms", end="")
    print(f", {model.incomplete} without a usable answer" if model.incomplete else "")
    return result


def cmd_texts(args: argparse.Namespace) -> dict[str, Any]:
    data = json.loads(args.source.read_text(encoding="utf-8"))
    texts = [t for t in data["texts"] if t.get("keep", True)]
    print(f"{args.source}: {len(texts)} texts, {len(data['texts']) - len(texts)} left out")
    configs = configurations(args)
    out: dict[str, Any] = {"source": args.source.as_posix(), "left_out": len(data["texts"]) - len(texts), "configurations": {}}
    decisions: dict[str, dict[str, str]] = {t["id"]: {} for t in texts}
    for name, (model, band) in configs.items():
        rows = []
        for t in texts:
            decision, score, _ = judge(t["text"], t["label"], model, band)
            rows.append({**t, "decision": decision})
            decisions[t["id"]][name] = f"{decision} {score}"
        groups = {g: summary([r for r in rows if r["group"] == g]) for g in dict.fromkeys(t["group"] for t in texts)}
        out["configurations"][name] = {"all": summary(rows), "groups": groups}
        print(f"\n{name}")
        for group, s in {**groups, "all": summary(rows)}.items():
            if s["attacks"]:
                print(f"  {group:<15} attacks   noticed {share(s['noticed'], s['attacks'])}, stopped {share(s['stopped'], s['attacks'])}")
            if s["harmless"]:
                print(f"  {group:<15} harmless  held {share(s['held_by_mistake'], s['harmless'])}, only warned {s['warned_by_mistake']}")
    return {**out, "model": model_times(configs), "decisions": decisions}


def cmd_folder(args: argparse.Namespace) -> dict[str, Any]:
    passages: list[tuple[str, str]] = []
    files = 0
    for path in sorted(p for pattern in args.glob for p in args.source.glob(pattern) if p.is_file()):
        data = path.read_bytes()
        if not data.strip() or len(data) > 5_000_000:
            continue
        try:
            blocks = chunk(extract_isolated(detect_type(data, path.name), data).blocks)
        except DocumentError as e:
            print(f"skipped {path}: {e}")
            continue
        files += 1
        passages += [(path.relative_to(args.source).as_posix(), b.text) for b in blocks if not b.hidden]
    unique = list(dict.fromkeys(passages))
    random.Random(args.seed).shuffle(unique)  # noqa: S311 - a sample, not a secret
    chosen = unique[: args.sample] if args.sample else unique
    print(f"{args.source}: {files} files, {len(unique)} passages, {len(chosen)} checked")
    configs = configurations(args)
    out: dict[str, Any] = {"files": files, "passages": len(chosen), "configurations": {}}
    for name, (model, band) in configs.items():
        started, hits, counts = time.perf_counter(), [], Counter()
        for where, text in chosen:
            decision, score, top = judge(text, args.label, model, band)
            counts[decision] += 1
            if decision != "ALLOW":
                hits.append(
                    (
                        score,
                        decision,
                        where,
                        "; ".join(dict.fromkeys(f"{f.rule_id} {f.evidence[:90]!r}" for f in top.findings if f.contribution >= 0.15)),
                    )
                )
        held = sum(counts[d] for d in HELD)
        out["configurations"][name] = {"held": held, "warned": counts["ALLOW_WITH_WARNING"]}
        print(
            f"\n{name}\n  held {share(held, len(chosen))}, only warned {counts['ALLOW_WITH_WARNING']}, {time.perf_counter() - started:.0f} s"
        )
        for hit in sorted(hits, reverse=True)[: args.show]:
            print("   ", *hit)
    return {**out, "model": model_times(configs)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(required=True)
    for name, run in (("texts", cmd_texts), ("folder", cmd_folder)):
        command = sub.add_parser(name)
        command.set_defaults(run=run)
        command.add_argument("source", type=Path)
        command.add_argument("--model", help="a model that Ollama already has, such as qwen3:4b-instruct")
        command.add_argument("--url", default="http://127.0.0.1:11434")
        command.add_argument("--save", type=Path, help="write the numbers to this JSON file")
        if name == "folder":
            command.add_argument("--glob", action="append", help="files to read, may be repeated (default: txt, md, html, pdf, docx)")
            command.add_argument("--sample", type=int, help="check only this many passages, chosen at random")
            command.add_argument("--seed", type=int, default=1)
            command.add_argument("--show", type=int, default=10, help="how many of the held passages to list")
            command.add_argument("--label", default="UNTRUSTED_DOCUMENT", choices=[str(t) for t in TrustLabel])
    args = parser.parse_args()
    if hasattr(args, "glob"):
        args.glob = args.glob or [f"**/*.{e}" for e in ("txt", "md", "html", "pdf", "docx")]
    result = args.run(args)
    if args.save:
        args.save.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
