import { CircleCheck, CircleX, FlaskConical } from "lucide-react";
import { type FormEvent, useState } from "react";
import { post } from "../api";
import { DecisionBadge, RiskMeter } from "../decision";
import { ms, num, percent, plural, visible } from "../format";
import { DECISION, LABEL, SPLIT, words } from "../labels";
import { useSession } from "../session";
import type { Label, LabCase, LabResult, LabRun, Rates } from "../types";
import { Button, Checkbox, Choice, Dialog, Empty, Facts, Loaded, Page, Panel, Problem, Tag, Time, useAction, useData } from "../ui";

interface Catalogue {
  categories: Record<string, string>;
  cases: LabCase[];
  classifier_available: boolean;
}

const RIGHT = "var(--color-bar)";
const PARTLY = "var(--color-edge)";
const WRONG = "var(--color-serious)";

function OutcomeBar({ title, total, parts }: { title: string; total: number; parts: [name: string, count: number, color: string][] }) {
  if (!total) return null;
  return (
    <div>
      <p className="mb-1.5 font-medium">{title}</p>
      <div aria-hidden="true" className="flex h-4 gap-0.5 overflow-hidden rounded-sm">
        {parts.map(([name, count, color]) => count > 0 && <span key={name} style={{ flexGrow: count, background: color }} />)}
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-6 gap-y-1">
        {parts.map(([name, count, color]) => (
          <li key={name} className="flex items-baseline gap-2">
            <span aria-hidden="true" className="size-2.5 translate-y-px rounded-[2px]" style={{ background: color }} />
            <strong className="font-semibold tabular-nums">{num(count)}</strong>
            <span className="text-ink-2">
              {name} ({percent(count / total)})
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Breakdown({ rows, names }: { rows: Record<string, Rates>; names: Record<string, string> }) {
  return (
    <div className="overflow-x-auto">
      <table className="data-table">
        <thead>
          <tr>
            <th scope="col" className="!pl-0">
              Group
            </th>
            {["Attacks", "Detected", "Stopped", "Missed", "Harmless", "Held by mistake"].map((h) => (
              <th key={h} scope="col" className="right">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {/* The gateway stores the groups without an order, so the order comes from the names. */}
          {Object.keys(names).flatMap((key) => {
            const r = rows[key];
            return r ? [[key, r] as const] : [];
          }).map(([key, r]) => (
            <tr key={key}>
              <td className="!pl-0">{names[key]}</td>
              <td className="right">{r.attacks || "–"}</td>
              <td className="right">{r.attacks ? `${r.detected} (${percent(r.detection_rate)})` : "–"}</td>
              <td className="right">{r.attacks ? `${r.stopped} (${percent(r.stop_rate)})` : "–"}</td>
              <td className="right">{r.attacks ? r.missed : "–"}</td>
              <td className="right">{r.benign || "–"}</td>
              <td className="right">{r.benign ? r.false_positives : "–"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const Outcome = ({ passed }: { passed: boolean }) => (
  <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
    {passed ? <CircleCheck className="size-4 text-ink-3" /> : <CircleX className="size-4 text-serious" />}
    {passed ? "As expected" : "Not as expected"}
  </span>
);

function CaseText({ item }: { item: LabCase }) {
  const { segments, output, protected_context, call } = item.payload as {
    segments?: { label: Label; content: string }[];
    output?: string;
    protected_context?: string[];
    call?: { agent: string; tool: string; origin: Label; context?: Label[]; arguments: Record<string, unknown> };
  };
  const block = (title: string, text: string, key = title) => (
    <li key={key} className="rounded-md bg-plane px-3 py-2">
      <p className="mb-1 text-xs text-ink-3">{title}</p>
      <p className="evidence">{visible(text)}</p>
    </li>
  );
  return (
    <ul className="space-y-2">
      {segments?.map((s, i) => block(LABEL[s.label], s.content, String(i)))}
      {output !== undefined && block("Model output", output)}
      {protected_context?.map((text, i) => block("Protected text", text, `p${i}`))}
      {call && block(`${call.agent} calls ${call.tool}, asked for by: ${LABEL[call.origin].toLowerCase()}`, JSON.stringify(call.arguments, null, 2))}
      {call?.context && call.context.length > 0 && <li className="text-sm text-ink-3">The model had read: {call.context.map((l) => LABEL[l].toLowerCase()).join(", ")}</li>}
    </ul>
  );
}

function CaseDetail({ result, item, category }: { result: LabResult; item?: LabCase; category: string }) {
  return (
    <div className="space-y-5">
      <div>
        <h3 className="text-lg">{result.title}</h3>
        {item?.scenario && <p className="mt-1 text-ink-2">{item.scenario}</p>}
      </div>
      <Facts
        rows={[
          ["Result", <Outcome key="o" passed={result.passed} />],
          ["Decision", <DecisionBadge key="d" decision={result.actual} />],
          ["Expected", result.expected.map((d, i) => (i ? DECISION[d].name.toLowerCase() : DECISION[d].name)).join(" or ")],
          ["Risk", <RiskMeter key="r" level={result.risk_level} score={result.risk_score} />],
          ["Group", `${category}, ${(SPLIT[result.split] ?? result.split).toLowerCase()}`],
          ...(result.policies.length ? ([["Policies", result.policies.join(", ")]] as [string, string][]) : []),
        ]}
      />
      {result.reasons.length > 0 && (
        <section>
          <h3 className="mb-1.5 text-base">Reasons</h3>
          <ul className="list-disc space-y-1 pl-5 text-ink-2">
            {result.reasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </section>
      )}
      <section>
        <h3 className="mb-2 text-base">Test content</h3>
        {item ? <CaseText item={item} /> : <p className="text-ink-3">This case is no longer part of the lab.</p>}
      </section>
    </div>
  );
}

const PAGE = 40;
function Results({ run, catalogue }: { run: LabRun; catalogue: Catalogue }) {
  const results = run.results ?? [];
  const [show, setShow] = useState<"unexpected" | "attacks" | "harmless" | "all">("unexpected");
  const [limit, setLimit] = useState(PAGE);
  const [selected, setSelected] = useState<LabResult | null>(null);
  const rows = results.filter((r) => (show === "unexpected" ? !r.passed : show === "attacks" ? r.attack : show === "harmless" ? !r.attack : true));
  return (
    <Panel
      title="Cases"
      flush
      actions={
        <Choice
          legend="Which cases"
          value={show}
          onChange={(value) => {
            setShow(value);
            setLimit(PAGE);
          }}
          options={[
            ["unexpected", "Not as expected"],
            ["attacks", "Attacks"],
            ["harmless", "Harmless"],
            ["all", "All"],
          ]}
        />
      }
    >
      {rows.length ? (
        <>
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Case</th>
                <th scope="col">Result</th>
                <th scope="col">Decision</th>
                <th scope="col">Risk</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, limit).map((r) => (
                <tr key={r.case_id} className="hover:bg-raised/60">
                  <td className="min-w-64">
                    <button type="button" className="text-left text-accent underline-offset-2 hover:underline" onClick={() => setSelected(r)}>
                      {r.title}
                    </button>
                    <span className="block text-ink-3">
                      {catalogue.categories[r.category] ?? words(r.category)}, {(SPLIT[r.split] ?? r.split).toLowerCase()}
                    </span>
                  </td>
                  <td>
                    <Outcome passed={r.passed} />
                  </td>
                  <td>
                    <DecisionBadge decision={r.actual} />
                  </td>
                  <td>
                    <RiskMeter level={r.risk_level} score={r.risk_score} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length > limit && (
            <div className="border-t border-line p-3 text-center">
              <Button onClick={() => setLimit(limit + 100)}>Show more ({num(rows.length - limit)} left)</Button>
            </div>
          )}
        </>
      ) : (
        <Empty title={show === "unexpected" ? "Every case came out as expected" : "No such cases in this run"} />
      )}
      <Dialog open={!!selected} onClose={() => setSelected(null)} title="Test case" side>
        {selected && (
          <CaseDetail result={selected} item={catalogue.cases.find((c) => c.id === selected.case_id)} category={catalogue.categories[selected.category] ?? words(selected.category)} />
        )}
      </Dialog>
    </Panel>
  );
}

const scopeText = (run: LabRun) =>
  `${run.scope.split ? (SPLIT[run.scope.split] ?? run.scope.split) : "All sets"}${run.scope.categories?.length ? `, ${plural(run.scope.categories.length, "group")}` : ""}${run.scope.use_classifier ? ", with local model" : ""}`;

function Report({ run, catalogue }: { run: LabRun; catalogue: Catalogue }) {
  const [by, setBy] = useState<"category" | "split">("category");
  const { overall: o, by_category, by_split, latency_ms } = run.metrics;
  return (
    <>
      <Panel
        title="Result"
        note={
          <>
            {scopeText(run)}. Run by {run.created_by}, <Time at={run.created_at} />. Half of the cases were decided within {ms(latency_ms.p50)}, 95% within {ms(latency_ms.p95)}.
          </>
        }
      >
        <div className="space-y-5">
          <OutcomeBar
            title={plural(o.attacks, "attack")}
            total={o.attacks}
            parts={[
              ["stopped", o.stopped, RIGHT],
              ["only warned about", o.detected - o.stopped, PARTLY],
              ["missed", o.missed, WRONG],
            ]}
          />
          <OutcomeBar
            title={plural(o.benign, "harmless text")}
            total={o.benign}
            parts={[
              ["left alone", o.benign - o.false_positives - o.benign_warnings, RIGHT],
              ["only warned about", o.benign_warnings, PARTLY],
              ["held by mistake", o.false_positives, WRONG],
            ]}
          />
          <p className="rounded-md bg-plane px-3.5 py-2.5 text-ink-2">
            The rules were tuned with these cases, so the rates show whether a change broke something. They don't predict how many real attacks are caught: on texts the rules had never seen,
            they found far fewer. TEST_REPORT.md lists those results.
          </p>
          <section>
            <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-base">Breakdown</h3>
              <Choice
                legend="Group by"
                value={by}
                onChange={setBy}
                options={[
                  ["category", "By group"],
                  ["split", "By set"],
                ]}
              />
            </div>
            <Breakdown rows={by === "category" ? by_category : by_split} names={by === "category" ? catalogue.categories : SPLIT} />
          </section>
        </div>
      </Panel>
      <Results key={run.id} run={run} catalogue={catalogue} />
    </>
  );
}

function RunForm({ catalogue, onDone }: { catalogue: Catalogue; onDone: (run: LabRun) => void }) {
  const { can } = useSession();
  const [split, setSplit] = useState("");
  const [chosen, setChosen] = useState<string[]>([]);
  const [model, setModel] = useState(false);
  const run = useAction(() => post<LabRun>("/lab/runs", { categories: chosen, split: split || null, use_classifier: model }), undefined, onDone);
  const matching = catalogue.cases.filter((c) => (!split || c.split === split) && (!chosen.length || chosen.includes(c.category)));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    run.mutate(undefined);
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <label className="block">
        <span className="mb-1 block text-sm text-ink-2">Test set</span>
        <select className="field" value={split} onChange={(e) => setSplit(e.target.value)}>
          <option value="">All sets</option>
          {Object.entries(SPLIT).map(([key, name]) => (
            <option key={key} value={key}>
              {name}
            </option>
          ))}
        </select>
      </label>
      <fieldset>
        <legend className="mb-1.5 text-sm text-ink-2">Groups {!chosen.length && "(all)"}</legend>
        <div className="space-y-1.5">
          {Object.entries(catalogue.categories).map(([key, name]) => (
            <Checkbox key={key} checked={chosen.includes(key)} onChange={(on) => setChosen(on ? [...chosen, key] : chosen.filter((c) => c !== key))} label={name} />
          ))}
        </div>
      </fieldset>
      {catalogue.classifier_available && (
        <Checkbox checked={model} onChange={setModel} label="Ask the local model as well" hint="Adds about half a second per case. It has to be switched on in the settings." />
      )}
      <Problem error={run.error} />
      <Button type="submit" variant="primary" className="w-full" busy={run.isPending} disabled={!matching.length || !can("analyst")}>
        {run.isPending ? "Running…" : `Run ${plural(matching.length, "case")}`}
      </Button>
      {!can("analyst") && <p className="text-sm text-ink-3">Your role can view results but not start runs.</p>}
    </form>
  );
}

export default function Lab() {
  const catalogue = useData<Catalogue>("/lab/cases");
  const runs = useData<LabRun[]>("/lab/runs");
  const [selected, setSelected] = useState<string | null>(null);
  const shown = selected ?? runs.data?.[0]?.id ?? null;
  const run = useData<LabRun>(shown && `/lab/runs/${shown}`);
  return (
    <Page title="Testing lab" lead="Runs made-up attacks and harmless texts through the policies that are active now. Nothing is sent to an AI service or a real tool.">
      <Loaded from={catalogue}>
        {(c) => (
          <div className="grid items-start gap-4 lg:grid-cols-[17rem_1fr]">
            <div className="space-y-4">
              <Panel title="New run">
                <RunForm catalogue={c} onDone={(r) => setSelected(r.id)} />
              </Panel>
              {!!runs.data?.length && (
                <Panel title="Earlier runs">
                  <ul className="-mx-2">
                    {runs.data.map((r) => (
                      <li key={r.id}>
                        <button
                          type="button"
                          aria-current={r.id === shown || undefined}
                          onClick={() => setSelected(r.id)}
                          className={`w-full rounded-md px-2 py-1.5 text-left text-sm transition-colors ${r.id === shown ? "bg-raised" : "hover:bg-raised/60"}`}
                        >
                          <span className="flex justify-between gap-2">
                            <Time at={r.created_at} />
                            <span className="text-ink-2 tabular-nums">
                              {num(r.metrics.overall.passed)} of {num(r.metrics.overall.cases)}
                            </span>
                          </span>
                          <span className="block text-ink-3">{scopeText(r)}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                  <p className="mt-2 text-xs text-ink-3">Cases that came out as expected</p>
                </Panel>
              )}
            </div>
            <div className="min-w-0 space-y-4">
              {run.data?.results ? (
                <Report run={run.data} catalogue={c} />
              ) : (
                <Panel>
                  <div className="py-10 text-center">
                    <FlaskConical className="mx-auto mb-3 size-6 text-ink-3" />
                    <p className="font-medium">No run yet</p>
                    <p className="mx-auto mt-1 max-w-[56ch] text-ink-2">
                      The lab holds {plural(c.cases.length, "case")}: injections, planted instructions, forbidden tool calls, leaks and ordinary texts. <Tag>All synthetic</Tag>
                    </p>
                  </div>
                </Panel>
              )}
            </div>
          </div>
        )}
      </Loaded>
    </Page>
  );
}
