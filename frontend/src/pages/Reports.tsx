import { Download } from "lucide-react";
import { useMemo, useState } from "react";
import { query } from "../api";
import { ActivityChart } from "../charts";
import { ms, num, percent, plural } from "../format";
import { categoryName, DECISION, DECISIONS, LEVEL, LEVELS } from "../labels";
import type { Stats } from "../types";
import { Choice, Empty, Field, Loaded, Page, Panel, useData } from "../ui";
import { SOURCES } from "./Overview";

type Span = "1" | "7" | "30" | "custom";
const DAY = 86_400_000;
const dateValue = (date: Date) => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;

/** Full days in the reader's own time zone. The last day is included. */
export function customPeriod(from: string, to: string): { start: string; end: string } | null {
  const start = new Date(`${from}T00:00:00`);
  const end = new Date(`${to}T00:00:00`);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || start > end) return null;
  end.setDate(end.getDate() + 1);
  return { start: start.toISOString(), end: end.toISOString() };
}

function Table({ title, head, rows }: { title: string; head: [string, string]; rows: [string, number][] }) {
  return (
    <Panel title={title} flush>
      {rows.length ? (
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">{head[0]}</th>
              <th scope="col" className="right">
                {head[1]}
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([name, count]) => (
              <tr key={name}>
                <td>{name}</td>
                <td className="right">{num(count)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <Empty title="Nothing in this period" />
      )}
    </Panel>
  );
}

function Summary({ stats: s }: { stats: Stats }) {
  const { CONFIRMED: confirmed = 0, FALSE_POSITIVE: wrong = 0, PENDING: open = 0 } = s.reviews;
  const stopped = s.decisions.BLOCK + s.decisions.REQUIRE_REVIEW;
  return (
    <div className="space-y-4">
      <p className="max-w-[80ch] text-lg">
        The gateway inspected {plural(s.total, "request")}
        {s.total > 0 && (
          <>
            {" "}
            and stopped {num(stopped)} of them ({percent(stopped / s.total)}): {num(s.decisions.BLOCK)} blocked, {num(s.decisions.REQUIRE_REVIEW)} held for review. Half of all decisions took no
            longer than {ms(s.latency_ms.p50)}
          </>
        )}
        . {confirmed + wrong > 0 ? `People reviewed ${plural(confirmed + wrong, "decision")} and marked ${num(wrong)} as false alarms.` : "No decision was reviewed."}
        {open > 0 && ` ${plural(open, "decision")} still ${open === 1 ? "waits" : "wait"} for a review.`}
      </p>
      <ActivityChart stats={s} />
      <div className="grid items-start gap-4 md:grid-cols-2 xl:grid-cols-3">
        <div className="space-y-4">
          <Table title="Decisions" head={["Decision", "Requests"]} rows={DECISIONS.map((d) => [DECISION[d].name, s.decisions[d]])} />
          <Table title="Risk levels" head={["Level", "Requests"]} rows={LEVELS.map((l) => [LEVEL[l].name, s.risk_levels[l] ?? 0])} />
          <Table title="Applications" head={["Application", "Requests"]} rows={Object.entries(s.applications)} />
        </div>
        <div className="grid items-start gap-4 xl:contents">
          <Table title="Detections" head={["Kind", "Requests"]} rows={Object.entries(s.categories).map(([c, n]) => [categoryName(c), n])} />
          <Table title="Policies that applied" head={["Policy", "Times"]} rows={s.policies.map((p) => [`${p.id} ${p.name}`, p.count])} />
        </div>
      </div>
      <p className="text-sm text-ink-3">These numbers cover what the gateway saw and recognised. Attacks it did not detect are not in them.</p>
    </div>
  );
}

const FORMATS: [string, string][] = [
  ["csv", "Events (CSV)"],
  ["json", "Summary (JSON)"],
  ["markdown", "Summary (Markdown)"],
];

export default function Reports() {
  const [span, setSpan] = useState<Span>("7");
  const [source, setSource] = useState<(typeof SOURCES)[number][0]>("LIVE");
  const [from, setFrom] = useState(() => dateValue(new Date(Date.now() - 13 * DAY)));
  const [to, setTo] = useState(() => dateValue(new Date()));
  // The end is fixed when the period is chosen, so the page and the downloads show the same events.
  const period = useMemo(
    () => (span === "custom" ? customPeriod(from, to) : { start: new Date(Date.now() - Number(span) * DAY).toISOString(), end: new Date().toISOString() }),
    [span, from, to],
  );
  const search = period && query({ ...period, source });
  const report = useData<Stats>(search && `/reports/json${search}`);
  return (
    <Page title="Reports" lead="Summaries for a period you choose, with downloads for your own analysis. Request texts are never part of a report.">
      <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div className="flex flex-wrap items-end gap-3">
          <Choice
            legend="Period"
            value={span}
            onChange={setSpan}
            options={[
              ["1", "Last 24 hours"],
              ["7", "7 days"],
              ["30", "30 days"],
              ["custom", "Choose dates"],
            ]}
          />
          {span === "custom" && (
            <>
              <Field label="From">
                <input type="date" className="field" value={from} max={to} onChange={(e) => setFrom(e.target.value)} />
              </Field>
              <Field label="Up to and including">
                <input type="date" className="field" value={to} min={from} onChange={(e) => setTo(e.target.value)} />
              </Field>
            </>
          )}
          <Choice legend="Source" value={source} onChange={setSource} options={SOURCES} />
        </div>
        {search && (
          <div className="flex flex-wrap gap-2">
            {FORMATS.map(([format, name]) => (
              <a
                key={format}
                href={`/api/v1/reports/${format}${search}`}
                download={format === "json" ? "sentinel-report.json" : true}
                className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-edge px-3 py-1 text-sm transition-colors hover:border-ink-3 hover:bg-raised"
              >
                <Download className="size-4" /> {name}
              </a>
            ))}
          </div>
        )}
      </div>
      {period ? <Loaded from={report}>{(stats) => <Summary stats={stats} />}</Loaded> : <Empty title="Choose a start date that is not after the end date" />}
    </Page>
  );
}
