import { ArrowRight } from "lucide-react";
import { Link, useSearchParams } from "react-router";
import { query } from "../api";
import { ActivityChart, BarList, ChartPanel, Legend } from "../charts";
import { DecisionBadge, RiskMeter } from "../decision";
import { BoundaryFlow } from "../flow";
import { ms, num, percent, plural, visible } from "../format";
import { categoryName, DECISION, DECISIONS, KIND, LABEL, LEVEL, LEVELS } from "../labels";
import type { Buckets, EventPage, Stats } from "../types";
import { Choice, Empty, Loaded, Page, Panel, Time, useData } from "../ui";

type Window = "1h" | "24h" | "7d" | "30d";
type Source = "LIVE" | "CONSOLE" | "ALL";
const SPAN: Record<Window, string> = { "1h": "hour", "24h": "24 hours", "7d": "7 days", "30d": "30 days" };
export const SOURCES: [Source, string][] = [
  ["LIVE", "Applications"],
  ["CONSOLE", "Dashboard tests"],
  ["ALL", "Both"],
];

function byTool(stats: Stats) {
  const tools = new Map<string, Partial<Buckets>>();
  for (const { tool, decision, count } of stats.tools) tools.set(tool, { ...tools.get(tool), [decision]: count });
  return [...tools].map(([tool, parts]) => ({ tool, parts, total: Object.values(parts).reduce((a, b) => a + b, 0) })).sort((a, b) => b.total - a.total);
}

function Waiting({ stats }: { stats: Stats }) {
  const items: [number, string, string][] = [
    [stats.pending_approvals, "Tool calls waiting for approval", "/tools"],
    [stats.quarantined_documents, "Documents in quarantine", "/documents"],
    [stats.reviews.PENDING ?? 0, "Decisions nobody has looked at", "/events?review=PENDING"],
  ];
  const { CONFIRMED: confirmed = 0, FALSE_POSITIVE: wrong = 0 } = stats.reviews;
  return (
    <Panel title="Waiting for a person">
      <ul className="-mt-1 divide-y divide-line">
        {items.map(([count, text, to]) => (
          <li key={to}>
            <Link to={to} className="group flex items-center gap-3 py-2.5">
              <span className={`min-w-9 text-lg font-semibold tabular-nums ${count ? "" : "text-ink-3"}`}>{num(count)}</span>
              <span className="flex-1 text-ink-2 group-hover:text-ink">{text}</span>
              <ArrowRight className="size-4 text-ink-3 group-hover:text-accent" />
            </Link>
          </li>
        ))}
      </ul>
      <h3 className="mt-4 text-base">False-positive review</h3>
      <p className="mt-1 text-ink-2">
        {confirmed + wrong
          ? `${plural(confirmed + wrong, "decision")} reviewed. ${plural(wrong, "was a false alarm", "were false alarms")} (${percent(wrong / (confirmed + wrong))}).`
          : "No decision was reviewed in this period. Reviews show how often the gateway stops something harmless."}
      </p>
    </Panel>
  );
}

function Incidents({ source }: { source: Source }) {
  const events = useData<EventPage>(`/events${query({ limit: 7, decision: ["BLOCK", "REQUIRE_REVIEW"], source })}`, { every: 10_000 });
  return (
    <Panel
      title="Recent incidents"
      flush
      actions={
        <Link to="/events" className="text-sm text-accent underline-offset-2 hover:underline">
          All events
        </Link>
      }
    >
      <Loaded from={events}>
        {({ items }) =>
          items.length ? (
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Decision</th>
                  <th scope="col">Risk</th>
                  <th scope="col">What happened</th>
                  <th scope="col">Application</th>
                </tr>
              </thead>
              <tbody>
                {items.map((e) => (
                  <tr key={e.seq}>
                    <td>
                      <Time at={e.created_at} />
                    </td>
                    <td>
                      <DecisionBadge decision={e.decision} />
                    </td>
                    <td>
                      <RiskMeter level={e.risk_level} score={e.risk_score} />
                    </td>
                    <td className="min-w-56">
                      <Link to={`/events?search=${e.request_id}&source=ALL`} className="hover:text-accent">
                        {KIND[e.kind]}
                        {e.tool_name && ` ${visible(e.tool_name)}`}
                        {e.categories.length > 0 && `: ${e.categories.slice(0, 2).map(categoryName).join(", ").toLowerCase()}`}
                      </Link>
                    </td>
                    <td className="text-ink-2">{e.application_name}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty title="Nothing was held or blocked" />
          )
        }
      </Loaded>
    </Panel>
  );
}

export default function Overview() {
  const [params, setParams] = useSearchParams();
  const window = (params.get("window") ?? "24h") as Window;
  const source = (params.get("source") ?? "LIVE") as Source;
  const change = (values: Record<string, string>) => setParams({ window, source, ...values }, { replace: true });
  const stats = useData<Stats>(`/stats${query({ window, source })}`, { every: 10_000 });

  return (
    <Page
      title="Overview"
      lead="What applications sent through the gateway, where it came from and what was decided."
      actions={
        <>
          <Choice legend="Period" value={window} onChange={(v) => change({ window: v })} options={Object.keys(SPAN).map((w) => [w as Window, w])} />
          <Choice legend="Source" value={source} onChange={(v) => change({ source: v })} options={SOURCES} />
        </>
      }
    >
      <Loaded from={stats}>
        {(s) => {
          const difference = s.total - s.previous_total;
          return (
            <div className={`space-y-4 transition-opacity ${stats.isPlaceholderData ? "opacity-60" : ""}`}>
              <ChartPanel
                title="From origin to decision"
                note="One request can carry content from several origins, so the left side can add up to more than the number of requests."
                table={{ head: ["Origin", ...DECISIONS.map((d) => DECISION[d].name)], rows: Object.entries(LABEL).map(([label, name]) => [name, ...DECISIONS.map((d) => s.labels.find((r) => r.label === label && r.decision === d)?.count ?? 0)]) }}
              >
                <div className="mb-5 flex flex-wrap items-baseline gap-x-3">
                  <span className="text-[3.1rem] leading-none font-semibold tracking-[-0.02em]">{num(s.total)}</span>
                  <span className="text-lg text-ink-2">
                    {s.total === 1 ? "request" : "requests"} inspected in the last {SPAN[window]}
                  </span>
                  <span className="text-ink-3">
                    {s.previous_total === 0
                      ? "none"
                      : difference === 0
                        ? "as many as"
                        : `${num(Math.abs(difference))} ${difference > 0 ? "more" : "fewer"} than`}{" "}
                    in the {SPAN[window]} before
                    {s.latency_ms.p50 !== null && `, decided in ${ms(s.latency_ms.p50)} (median)`}
                  </span>
                </div>
                {s.total ? (
                  <BoundaryFlow rows={s.labels} decisions={s.decisions} />
                ) : (
                  <Empty title="No requests in this period">
                    Connect an application with an API key from the{" "}
                    <Link to="/settings" className="text-accent underline underline-offset-2">
                      settings
                    </Link>
                    , or try a text in the{" "}
                    <Link to="/inspect" className="text-accent underline underline-offset-2">
                      prompt inspection
                    </Link>
                    .
                  </Empty>
                )}
              </ChartPanel>

              <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
                <ActivityChart stats={s} />
                <Waiting stats={s} />
              </div>

              <div className="grid gap-4 lg:grid-cols-3">
                <ChartPanel title="Risk levels" table={{ head: ["Level", "Requests"], rows: LEVELS.map((l) => [LEVEL[l].name, s.risk_levels[l] ?? 0]) }}>
                  <BarList empty="No requests in this period" rows={LEVELS.map((l) => ({ key: l, name: LEVEL[l].name, value: s.risk_levels[l] ?? 0, color: LEVEL[l].color }))} />
                </ChartPanel>
                <ChartPanel
                  title="Most common detections"
                  table={{ head: ["Category", "Requests"], rows: Object.entries(s.categories).map(([c, n]) => [categoryName(c), n]) }}
                >
                  <BarList
                    empty="Nothing was detected"
                    rows={Object.entries(s.categories)
                      .slice(0, 7)
                      .map(([c, n]) => ({ key: c, name: categoryName(c), value: n, to: `/events${query({ category: c, source })}` }))}
                  />
                </ChartPanel>
                <ChartPanel
                  title="Tool calls"
                  table={{ head: ["Tool", ...DECISIONS.map((d) => DECISION[d].name)], rows: byTool(s).map((t) => [visible(t.tool), ...DECISIONS.map((d) => t.parts[d] ?? 0)]) }}
                >
                  {s.tools.length > 0 && <Legend />}
                  <BarList
                    empty="No agent asked for a tool"
                    rows={byTool(s)
                      .slice(0, 6)
                      .map((t) => ({ key: t.tool, name: visible(t.tool), value: t.total, parts: t.parts, to: `/events${query({ kind: "TOOL", search: t.tool, source })}` }))}
                  />
                </ChartPanel>
              </div>
              <Incidents source={source} />
            </div>
          );
        }}
      </Loaded>
    </Page>
  );
}
