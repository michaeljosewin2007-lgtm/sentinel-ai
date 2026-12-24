import { useInfiniteQuery } from "@tanstack/react-query";
import { Pause, Play } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { get, post, query } from "../api";
import { DecisionBadge, EvidenceList, LabelTag, PolicyList, Reasons, RiskMeter } from "../decision";
import { fullTime, ms, num, visible } from "../format";
import { CATEGORY, categoryName, DECISION, DECISIONS, KIND, LABEL } from "../labels";
import { useSession } from "../session";
import type { EventPage, ReviewStatus, SecurityEvent } from "../types";
import { Button, Dialog, Empty, Facts, Field, Id, Loaded, Page, Panel, Problem, Tag, Time, useAction } from "../ui";
import { SOURCES } from "./Overview";

const REVIEW: Record<ReviewStatus, string> = { NONE: "Not needed", PENDING: "Not reviewed", CONFIRMED: "Confirmed", FALSE_POSITIVE: "False alarm" };
const FILTERS: [key: string, name: string, options: [string, string][]][] = [
  ["decision", "Decision", DECISIONS.map((d) => [d, DECISION[d].name])],
  ["kind", "Type", Object.entries(KIND)],
  ["category", "Detection", Object.entries(CATEGORY)],
  ["review", "Review", Object.entries(REVIEW).slice(1)],
];

function Review({ event, onDone }: { event: SecurityEvent; onDone: (event: SecurityEvent) => void }) {
  const [note, setNote] = useState("");
  const save = useAction((verdict: string) => post<SecurityEvent>(`/events/${event.request_id}/review`, { verdict, note }), "Review saved", onDone);
  return (
    <section className="rounded-md border border-line p-4">
      <h3 className="text-base">Was this decision right?</h3>
      {event.reviewed_by && (
        <p className="mt-1 text-ink-2">
          {REVIEW[event.review_status]} by {event.reviewed_by}, {event.reviewed_at && fullTime(event.reviewed_at)}
          {event.review_note && `: ${event.review_note}`}
        </p>
      )}
      <div className="mt-3">
        <Field label="Note (optional)">
          <input className="field" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
      </div>
      <Problem error={save.error} className="mt-3" />
      <div className="mt-3 flex flex-wrap gap-2">
        <Button busy={save.isPending} onClick={() => save.mutate("CONFIRMED")}>
          Yes, it was right
        </Button>
        <Button busy={save.isPending} onClick={() => save.mutate("FALSE_POSITIVE")}>
          No, a false alarm
        </Button>
      </div>
    </section>
  );
}

function Detail({ event, onChange }: { event: SecurityEvent; onChange: (event: SecurityEvent) => void }) {
  const { can } = useSession();
  const detail = event.detail as { explanation?: string; failed_checks?: string[]; found?: Record<string, number> };
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <DecisionBadge decision={event.decision} large />
        <RiskMeter level={event.risk_level} score={event.risk_score} />
      </div>
      {detail.explanation && <p className="text-ink-2">{detail.explanation}</p>}
      <Reasons reasons={event.reasons} />
      <EvidenceList evidence={event.evidence} />
      <PolicyList policies={event.policies} />
      <section>
        <h3 className="mb-2 text-base">Request</h3>
        <Facts
          rows={[
            ["Request ID", <Id key="id">{event.request_id}</Id>],
            ["Time", fullTime(event.created_at)],
            ["Type", KIND[event.kind]],
            ["Application", event.application_name],
            ...(event.agent_name ? ([["Agent", visible(event.agent_name)]] as [string, string][]) : []),
            ...(event.tool_name ? ([["Tool", visible(event.tool_name)]] as [string, string][]) : []),
            ["Origins", <span key="o" className="flex flex-wrap gap-1">{event.source_labels.length ? event.source_labels.map((l) => <LabelTag key={l} label={l} />) : "–"}</span>],
            ...(detail.failed_checks?.length ? ([["Failed checks", detail.failed_checks.join(", ").replace(/_/g, " ")]] as [string, string][]) : []),
            ...(event.content_length ? ([["Length", `${num(event.content_length)} characters`]] as [string, string][]) : []),
            ["Decided in", ms(event.latency_ms)],
          ]}
        />
        <p className="mt-3 text-sm text-ink-3">The content itself is not stored.</p>
      </section>
      {can("analyst") && event.decision !== "ALLOW" && <Review key={event.request_id + event.review_status} event={event} onDone={onChange} />}
    </div>
  );
}

export default function Events() {
  const [params, setParams] = useSearchParams();
  const [live, setLive] = useState(true);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [search, setSearch] = useState(params.get("search") ?? "");
  const filters = Object.fromEntries(["decision", "kind", "category", "review", "search"].map((k) => [k, params.get(k) ?? ""]));
  const source = params.get("source") ?? "LIVE";
  const set = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  };
  useEffect(() => {
    const timer = setTimeout(() => search !== (params.get("search") ?? "") && set("search", search), 350);
    return () => clearTimeout(timer);
  });

  const path = query({ ...filters, source, limit: 40 });
  const events = useInfiniteQuery({
    queryKey: ["/events", path],
    queryFn: ({ pageParam }) => get<EventPage>(`/events${path}${pageParam ? `&before=${pageParam}` : ""}`),
    initialPageParam: 0,
    getNextPageParam: (last) => (last.has_more ? last.items.at(-1)?.seq : undefined),
    // Loading older events pauses the updates, so the list does not move while someone reads it.
    refetchInterval: (q) => (live && (q.state.data?.pages.length ?? 1) === 1 ? 3_000 : false),
    placeholderData: (previous) => previous,
  });
  const rows = events.data?.pages.flatMap((p) => p.items) ?? [];
  const paused = !live || (events.data?.pages.length ?? 1) > 1;

  // Rows that arrive while the page is open are highlighted for a moment.
  const newest = useRef<{ path: string; seq: number } | null>(null);
  const known = newest.current?.path === path ? newest.current.seq : Number.MAX_SAFE_INTEGER;
  useEffect(() => {
    if (rows[0]) newest.current = { path, seq: rows[0].seq };
  });

  return (
    <Page
      title="Live security events"
      lead="Every decision of the gateway, newest first. Select one to see the reasons."
      actions={
        <Button onClick={() => setLive(!live)}>
          {paused ? <Play /> : <Pause />} {paused ? "Resume updates" : "Pause updates"}
        </Button>
      }
    >
      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {FILTERS.map(([key, name, options]) => (
          <Field key={key} label={name}>
            <select className="field" value={filters[key]} onChange={(e) => set(key, e.target.value)}>
              <option value="">All</option>
              {options.map(([value, text]) => (
                <option key={value} value={value}>
                  {text}
                </option>
              ))}
            </select>
          </Field>
        ))}
        <Field label="Source">
          <select className="field" value={source} onChange={(e) => set("source", e.target.value)}>
            {SOURCES.map(([value, text]) => (
              <option key={value} value={value}>
                {text}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Search">
          <input className="field" type="search" placeholder="Application, agent, tool, ID" value={search} onChange={(e) => setSearch(e.target.value)} />
        </Field>
      </div>

      <Panel flush>
        <Loaded from={events}>
          {() =>
            rows.length ? (
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Time</th>
                    <th scope="col">Decision</th>
                    <th scope="col">Risk</th>
                    <th scope="col">Type</th>
                    <th scope="col">Detections</th>
                    <th scope="col">Origins</th>
                    <th scope="col">Application</th>
                    <th scope="col" className="right">
                      Decided in
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((e) => (
                    <tr key={e.seq} className={`hover:bg-raised/60 ${e.seq > known ? "arrive" : ""}`}>
                      <td>
                        <button type="button" className="text-accent underline-offset-2 hover:underline" onClick={() => setSelected(e)}>
                          <Time at={e.created_at} />
                        </button>
                      </td>
                      <td>
                        <DecisionBadge decision={e.decision} />
                        {(e.review_status === "CONFIRMED" || e.review_status === "FALSE_POSITIVE") && (
                          <span className="block pl-[1.4rem] text-xs text-ink-3">{REVIEW[e.review_status]}</span>
                        )}
                      </td>
                      <td>
                        <RiskMeter level={e.risk_level} score={e.risk_score} />
                      </td>
                      <td>
                        {KIND[e.kind]}
                        {e.tool_name && <span className="block font-mono text-xs text-ink-3">{visible(e.tool_name)}</span>}
                      </td>
                      <td className="min-w-48 text-ink-2">{e.categories.length ? e.categories.slice(0, 3).map(categoryName).join(", ") : "–"}</td>
                      <td>
                        <span className="flex flex-wrap gap-1">
                          {e.source_labels.slice(0, 3).map((l) => (
                            <Tag key={l}>{LABEL[l] ?? l}</Tag>
                          ))}
                        </span>
                      </td>
                      <td className="whitespace-nowrap text-ink-2">
                        {e.application_name}
                        {e.agent_name && <span className="block text-xs text-ink-3">{visible(e.agent_name)}</span>}
                      </td>
                      <td className="right text-ink-2">{ms(e.latency_ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty title="No events match">Change the filters, or send a request from an application.</Empty>
            )
          }
        </Loaded>
      </Panel>
      {events.hasNextPage && (
        <div className="mt-4 flex justify-center">
          <Button busy={events.isFetchingNextPage} onClick={() => events.fetchNextPage()}>
            Load older events
          </Button>
        </div>
      )}
      <Dialog open={!!selected} onClose={() => setSelected(null)} title="Event" side>
        {selected && <Detail event={selected} onChange={setSelected} />}
      </Dialog>
    </Page>
  );
}
