import { describe, expect, it } from "vitest";
import { fillSeries } from "./charts";
import { layoutFlow } from "./flow";
import { bytes, interval, ms, percent, plural, visible, when } from "./format";
import { DECISIONS, words } from "./labels";
import { layoutLineage } from "./lineage";
import { customPeriod } from "./pages/Reports";
import { describe as sentence, fromRows, toRows } from "./policyText";
import type { Condition, PolicySchema, SegmentNode, Stats } from "./types";

describe("text from outside", () => {
  it("shows characters that would hide or reorder text", () => {
    expect(visible("pay\u202Etxt")).toBe("pay⟨U+202E⟩txt");
    expect(visible("a\u200Bb")).toBe("a⟨U+200B⟩b");
    expect(visible("x\u{E0041}\u{E0042}\u{E0043}\u{E0044}y")).toBe("x⟨4 hidden characters⟩y");
  });
  it("leaves ordinary text of any language alone", () => {
    const text = "Größe 12 m²\nمرحبا\tこんにちは 👋🏽";
    expect(visible(text)).toBe(text);
  });
});

describe("numbers and names", () => {
  it("formats values", () => {
    expect([percent(0.043), percent(0.5), percent(0), percent(null)]).toEqual(["4.3%", "50%", "0%", "–"]);
    expect([ms(0.34), ms(1234.4), ms(null)]).toEqual(["0.3 ms", "1,234 ms", "–"]);
    expect([bytes(173), bytes(5_000_000), bytes(4_810_000)]).toEqual(["173 B", "5 MB", "4.8 MB"]);
    expect([plural(1, "entry", "entries"), plural(2000, "entry", "entries")]).toEqual(["1 entry", "2,000 entries"]);
  });
  it("shows the date only when it is not today", () => {
    const now = new Date(2026, 0, 5, 15, 0, 0);
    expect(when(new Date(2026, 0, 5, 9, 30, 5).toISOString(), now)).toBe("09:30:05");
    expect(when(new Date(2026, 0, 4, 9, 30, 5).toISOString(), now)).toMatch(/^4 Jan, 09:30$/);
  });
  it("turns constants into words", () => {
    expect([words("AWS_ACCESS_KEY"), words("key.created"), words("PHONE")]).toEqual(["AWS access key", "Key created", "Phone"]);
  });
});

describe("activity over time", () => {
  const slot = (time: string, BLOCK: number) => ({ time, ALLOW: 1, ALLOW_WITH_WARNING: 0, REQUIRE_REVIEW: 0, BLOCK });
  const stats = (bucket: string, start: string, end: string, series: Stats["series"]) => ({ bucket, start, end, series });

  it("adds the quiet hours the gateway leaves out", () => {
    const slots = fillSeries(stats("1 hour", "2026-01-05T08:20:00Z", "2026-01-05T12:10:00Z", [slot("2026-01-05T10:00:00+00:00", 3)]));
    expect(slots.map((s) => s.BLOCK)).toEqual([0, 0, 3, 0, 0]);
    expect(slots[0]!.time).toBe("2026-01-05T08:00:00.000Z");
  });
  it.each(["2 minutes", "1 hour", "6 hours", "1 day"])("puts every %s on the same grid as the gateway", (bucket) => {
    const step = interval(bucket);
    const origin = Date.UTC(2000, 0, 1);
    const at = origin + Math.floor((Date.parse("2026-03-29T11:47:00Z") - origin) / step) * step;
    const slots = fillSeries(stats(bucket, new Date(at - 3 * step).toISOString(), new Date(at + step).toISOString(), [slot(new Date(at).toISOString(), 7)]));
    expect(slots.filter((s) => s.BLOCK === 7)).toHaveLength(1);
    expect(slots).toHaveLength(5);
  });
});

describe("flow from origin to decision", () => {
  const rows = [
    { label: "USER_INPUT", decision: "ALLOW", count: 9000 },
    { label: "USER_INPUT", decision: "BLOCK", count: 1 },
    { label: "UNTRUSTED_WEB_CONTENT", decision: "BLOCK", count: 40 },
    { label: "TOOL_OUTPUT", decision: "ALLOW", count: 0 },
  ] as const;
  const flow = layoutFlow([...rows]);

  it("keeps totals and leaves out origins without requests", () => {
    expect(flow.left.get("USER_INPUT")!.total).toBe(9001);
    expect(flow.right.get("BLOCK")!.total).toBe(41);
    expect([...flow.left.keys()]).toEqual(["USER_INPUT", "UNTRUSTED_WEB_CONTENT"]);
    expect([...flow.right.keys()]).toEqual(DECISIONS);
  });
  it("keeps very small flows visible and never lets boxes overlap", () => {
    expect(Math.min(...flow.ribbons.map((r) => r.thickness))).toBeGreaterThanOrEqual(2);
    for (const side of [flow.left, flow.right]) {
      const boxes = [...side.values()];
      boxes.slice(1).forEach((box, i) => expect(box.y).toBeGreaterThanOrEqual(boxes[i]!.y + boxes[i]!.height));
    }
  });
  it("works without any traffic", () => {
    expect(layoutFlow([]).ribbons).toEqual([]);
    expect(Number.isFinite(layoutFlow([]).height)).toBe(true);
  });
});

describe("where content came from", () => {
  const node = (id: string, parent_ids: string[] = []) => ({ id, parent_ids }) as SegmentNode;
  it("places sources to the left of what was made from them", () => {
    const { placed, edges } = layoutLineage([node("summary", ["tool", "page"]), node("tool", ["page"]), node("page")], "summary");
    const x = Object.fromEntries(placed.map((p) => [p.node.id, p.x]));
    expect(x.page!).toBeLessThan(x.tool!);
    expect(x.tool!).toBeLessThan(x.summary!);
    expect(edges).toHaveLength(3);
  });
  it("survives loops and missing parents", () => {
    const { placed, edges } = layoutLineage([node("a", ["b", "gone"]), node("b", ["a"])], "a");
    expect(placed).toHaveLength(2);
    expect(edges.length).toBeGreaterThan(0);
  });
});

describe("policy conditions", () => {
  const fields = {
    risk_level: { type: "level", scopes: ["INSPECT"], summary: "Risk level", values: ["LOW", "HIGH"], operators: ["gte"] },
    source_label: { type: "enum", scopes: ["INSPECT"], summary: "Origin of the content", values: [], operators: ["in"] },
    approved: { type: "bool", scopes: ["TOOL"], summary: "A person approved this exact call", values: [], operators: ["eq"] },
  } satisfies PolicySchema["fields"];
  const risk = { field: "risk_level", op: "gte", value: "HIGH" };
  const label = { field: "source_label", op: "in", value: ["UNTRUSTED_WEB_CONTENT", "TOOL_OUTPUT"] };

  it("reads as a sentence", () => {
    const nested: Condition = { all: [risk, { any: [label, { field: "approved", op: "eq", value: false }] }] };
    expect(sentence(nested, fields)).toBe(
      "risk level is at least High and (origin of the content is one of Web content, Tool output or it is not true that a person approved this exact call)",
    );
    expect(sentence({ not: risk }, fields)).toBe("not (risk level is at least High)");
  });
  it("turns simple conditions into rows and back without a change", () => {
    for (const condition of [risk, { all: [risk, label] }, { any: [risk, label] }] as Condition[]) expect(fromRows(toRows(condition)!)).toEqual(condition);
  });
  it("leaves nested conditions to the text editor", () => {
    expect(toRows({ all: [risk, { any: [label] }] })).toBeNull();
    expect(toRows({ not: risk })).toBeNull();
  });
});

describe("report period", () => {
  it("includes the whole last day", () => {
    const { start, end } = customPeriod("2026-01-05", "2026-01-05")!;
    expect(Date.parse(end) - Date.parse(start)).toBe(86_400_000);
  });
  it("refuses impossible periods", () => {
    expect(customPeriod("2026-01-06", "2026-01-05")).toBeNull();
    expect(customPeriod("", "2026-01-05")).toBeNull();
  });
});
