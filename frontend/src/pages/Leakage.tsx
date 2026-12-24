import { Plus, Trash2 } from "lucide-react";
import { type FormEvent, type ReactNode, useState } from "react";
import { Link } from "react-router";
import { post, query, remove } from "../api";
import { BarList, ChartPanel } from "../charts";
import { DecisionBadge, PolicyList, Reasons, RiskMeter } from "../decision";
import { num, plural, visible } from "../format";
import { categoryName, LEAKS, words } from "../labels";
import { useSession } from "../session";
import type { EventPage, OutputOut, ProtectedItem, Stats } from "../types";
import { Actions, Button, Dialog, Empty, Field, Loaded, Page, Panel, Problem, Time, useAction, useData } from "../ui";

/** Shows the markers the gateway put in place of removed values. */
export function Redacted({ text }: { text: string }): ReactNode {
  return visible(text)
    .split(/(\[REDACTED:[A-Z_]+\])/)
    .map((piece, i) =>
      i % 2 ? (
        <mark key={i} className="rounded bg-review/30 px-1 text-ink">
          {words(piece.slice(10, -1))} removed
        </mark>
      ) : (
        piece
      ),
    );
}

const SAMPLE = "Hello Jane, the export is done. Sign in to the archive with the key AKIAIOSFODNN7EXAMPLQ or write to jane.roe@mail.example.";

function Check() {
  const { can } = useSession();
  const [output, setOutput] = useState("");
  const [prompt, setPrompt] = useState("");
  const check = useAction(() => post<OutputOut>("/console/output", { output, protected_context: prompt.trim() ? [prompt] : [] }));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    check.mutate(undefined);
  };
  return (
    <Panel title="Check an answer" note="Paste what a model wrote. Use made-up secrets for tests.">
      <form onSubmit={submit} className="space-y-3">
        <Field label="Model output">
          <textarea className="field resize-y" rows={5} value={output} onChange={(e) => setOutput(e.target.value)} />
        </Field>
        <Field label="Text it must not repeat, such as the system prompt (optional)">
          <textarea className="field resize-y" rows={2} value={prompt} onChange={(e) => setPrompt(e.target.value)} />
        </Field>
        <Problem error={check.error} />
        <div className="flex justify-between gap-2">
          <Button onClick={() => setOutput(SAMPLE)}>Use a sample</Button>
          <Button type="submit" variant="primary" busy={check.isPending} disabled={!output.trim() || !can("analyst")}>
            Check output
          </Button>
        </div>
      </form>
      {check.data && (
        <div className="mt-5 space-y-5 border-t border-line pt-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <DecisionBadge decision={check.data.decision} large />
            <RiskMeter level={check.data.risk_level} score={check.data.risk_score} />
          </div>
          <section>
            <h3 className="mb-2 text-base">Safe version</h3>
            <p className="evidence rounded-md bg-plane px-3 py-2">
              <Redacted text={check.data.safe_output} />
            </p>
          </section>
          <Reasons reasons={check.data.reasons} />
          <PolicyList policies={check.data.policies_applied} />
        </div>
      )}
    </Panel>
  );
}

function Protected() {
  const { can } = useSession();
  const items = useData<ProtectedItem[]>("/protected");
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [text, setText] = useState("");
  const close = () => {
    setAdding(false);
    setName("");
    setText("");
  };
  const add = useAction(() => post("/protected", { name, text }), "Protected text added", close);
  const drop = useAction((id: string) => remove(`/protected/${id}`), "Protected text removed");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate(undefined);
  };
  return (
    <Panel
      title="Protected information"
      note="Texts that no answer may contain. The gateway keeps fingerprints of them, not the texts."
      flush
      actions={
        can("admin") && (
          <Button onClick={() => setAdding(true)}>
            <Plus /> Add text
          </Button>
        )
      }
    >
      <Problem error={drop.error} className="mx-5 mb-3" />
      <Loaded from={items}>
        {(rows) =>
          rows.length ? (
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col" className="right">
                    Words
                  </th>
                  <th scope="col">Added</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map((item) => (
                  <tr key={item.id}>
                    <td>{item.name}</td>
                    <td className="right">{num(item.word_count)}</td>
                    <td className="text-ink-2">
                      <Time at={item.created_at} /> by {item.created_by}
                    </td>
                    <td className="right">
                      {can("admin") && (
                        <Button variant="bare" className="-my-1 px-2" aria-label={`Remove ${item.name}`} onClick={() => drop.mutate(item.id)}>
                          <Trash2 />
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <Empty title="No protected text">Add for example an internal price list or a confidential project note.</Empty>
          )
        }
      </Loaded>
      <Dialog open={adding} onClose={close} title="Add protected text">
        <form onSubmit={submit} className="space-y-4">
          <Field label="Name" hint="Appears in events, so keep the secret itself out of it.">
            <input className="field" required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label="Text" hint="At least a full sentence. It is turned into fingerprints and then discarded.">
            <textarea className="field resize-y" rows={6} required minLength={8} value={text} onChange={(e) => setText(e.target.value)} />
          </Field>
          <Problem error={add.error} />
          <Actions>
            <Button onClick={close}>Cancel</Button>
            <Button type="submit" variant="primary" busy={add.isPending}>
              Add text
            </Button>
          </Actions>
        </form>
      </Dialog>
    </Panel>
  );
}

export default function Leakage() {
  const stats = useData<Stats>("/stats?window=7d&source=LIVE", { every: 15_000 });
  const events = useData<EventPage>(`/events${query({ kind: "OUTPUT", decision: ["ALLOW_WITH_WARNING", "REQUIRE_REVIEW", "BLOCK"], limit: 8 })}`, { every: 10_000 });
  return (
    <Page
      title="Data leakage"
      lead="Model answers are searched for secrets, personal data and protected information. Findings are replaced before an answer is shown. Patterns cannot find every leak."
    >
      <div className="grid items-start gap-4 xl:grid-cols-2">
        <div className="min-w-0 space-y-4">
          <Check />
          <Protected />
        </div>
        <div className="min-w-0 space-y-4">
          <Loaded from={stats}>
            {(s) => {
              const rows = LEAKS.map((c) => ({ key: c, name: categoryName(c), value: s.categories[c] ?? 0, to: `/events${query({ category: c })}` }));
              return (
                <ChartPanel
                  title="Found in the last 7 days"
                  note={`${plural(s.kinds.OUTPUT ?? 0, "answer")} checked. Findings in tool arguments count as well.`}
                  table={{ head: ["Kind", "Requests"], rows: rows.map((r) => [r.name, r.value]) }}
                >
                  <BarList rows={rows} empty="No leak was found" />
                </ChartPanel>
              );
            }}
          </Loaded>
          <Panel title="Recent findings" flush>
            <Loaded from={events}>
              {({ items }) =>
                items.length ? (
                  <table className="data-table">
                    <tbody>
                      {items.map((e) => (
                        <tr key={e.seq}>
                          <td>
                            <Link to={`/events?search=${e.request_id}`} className="text-accent underline-offset-2 hover:underline">
                              <Time at={e.created_at} />
                            </Link>
                          </td>
                          <td>
                            <DecisionBadge decision={e.decision} />
                          </td>
                          <td className="text-ink-2">{e.categories.map(categoryName).join(", ")}</td>
                          <td className="text-ink-2">{e.application_name}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <Empty title="No findings yet" />
                )
              }
            </Loaded>
          </Panel>
        </div>
      </div>
    </Page>
  );
}
