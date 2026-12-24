import { Lock, Plus, Trash2 } from "lucide-react";
import { type FormEvent, useState } from "react";
import { post, put, remove } from "../api";
import { DecisionBadge } from "../decision";
import { fullTime, plural } from "../format";
import { DECISION, LABEL, LABELS, words } from "../labels";
import { describe, fromRows, OPERATOR, type Row, type Rows, SCOPE, toRows, valueName } from "../policyText";
import { useSession } from "../session";
import type { Condition, Decision, Label, Policy, PolicySchema, PolicyTest, PolicyVersion } from "../types";
import { Actions, Button, Checkbox, Choice, Dialog, Empty, Facts, Field, Loaded, Page, Panel, Problem, useAction, useData } from "../ui";

type Draft = Pick<Policy, "name" | "description" | "kind" | "scopes" | "effect" | "recommended_action" | "enabled">;
const START: Draft = { name: "", description: "", kind: "ENFORCE", scopes: ["INSPECT"], effect: "REQUIRE_REVIEW", recommended_action: "", enabled: true };

function ValueInput({ row, field, onChange }: { row: Row; field: PolicySchema["fields"][string]; onChange: (value: unknown) => void }) {
  const many = ["in", "not_in", "contains_any", "contains_all", "contains_none"].includes(row.op);
  if (field.type === "bool")
    return (
      <select className="field" aria-label="Value" value={String(row.value)} onChange={(e) => onChange(e.target.value === "true")}>
        <option value="true">Yes</option>
        <option value="false">No</option>
      </select>
    );
  if (many && field.values.length) {
    const chosen = Array.isArray(row.value) ? row.value.map(String) : [];
    return (
      <div className="flex max-h-40 flex-wrap gap-x-4 gap-y-1 overflow-y-auto rounded-md border border-edge px-3 py-2">
        {field.values.map((v) => (
          <Checkbox key={v} checked={chosen.includes(v)} onChange={(on) => onChange(on ? [...chosen, v] : chosen.filter((x) => x !== v))} label={valueName(v)} />
        ))}
      </div>
    );
  }
  if (many)
    return (
      <input
        className="field"
        aria-label="Values, separated with commas"
        placeholder="Separate with commas"
        defaultValue={Array.isArray(row.value) ? row.value.join(", ") : ""}
        onBlur={(e) =>
          onChange(
            e.target.value
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean),
          )
        }
      />
    );
  if (field.values.length)
    return (
      <select className="field" aria-label="Value" value={String(row.value)} onChange={(e) => onChange(e.target.value)}>
        {field.values.map((v) => (
          <option key={v} value={v}>
            {valueName(v)}
          </option>
        ))}
      </select>
    );
  return <input className="field" aria-label="Value" required value={String(row.value ?? "")} onChange={(e) => onChange(e.target.value)} />;
}

const starting = (field: PolicySchema["fields"][string], op: string): unknown =>
  field.type === "bool" ? true : ["in", "not_in", "contains_any", "contains_all", "contains_none"].includes(op) ? [] : (field.values[0] ?? "");

function Conditions({ value, scopes, schema, onChange }: { value: Rows; scopes: string[]; schema: PolicySchema; onChange: (rows: Rows) => void }) {
  const usable = Object.entries(schema.fields).filter(([, f]) => scopes.every((s) => f.scopes.includes(s)));
  const set = (i: number, row: Row) => onChange({ ...value, rows: value.rows.map((r, j) => (i === j ? row : r)) });
  const add = () => {
    const [field, spec] = usable[0]!;
    onChange({ ...value, rows: [...value.rows, { field, op: spec.operators[0]!, value: starting(spec, spec.operators[0]!) }] });
  };
  return (
    <section>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-base">When does it apply?</h3>
        {value.rows.length > 1 && (
          <Choice
            legend="Combine conditions"
            value={value.mode}
            onChange={(mode) => onChange({ ...value, mode })}
            options={[
              ["all", "All must be true"],
              ["any", "One is enough"],
            ]}
          />
        )}
      </div>
      <ul className="space-y-2">
        {value.rows.map((row, i) => {
          const field = schema.fields[row.field];
          return (
            <li key={i} className="grid gap-2 rounded-md border border-line p-2.5 sm:grid-cols-[1.7fr_0.8fr_1.2fr_auto]">
              <select
                className="field"
                aria-label="Property"
                value={row.field}
                onChange={(e) => {
                  const spec = schema.fields[e.target.value]!;
                  set(i, { field: e.target.value, op: spec.operators[0]!, value: starting(spec, spec.operators[0]!) });
                }}
              >
                {!usable.some(([k]) => k === row.field) && <option value={row.field}>{field?.summary ?? row.field} (not for these areas)</option>}
                {usable.map(([k, f]) => (
                  <option key={k} value={k}>
                    {f.summary}
                  </option>
                ))}
              </select>
              <select
                className="field"
                aria-label="Comparison"
                value={row.op}
                onChange={(e) => set(i, { ...row, op: e.target.value, value: field && Array.isArray(starting(field, e.target.value)) !== Array.isArray(row.value) ? starting(field, e.target.value) : row.value })}
              >
                {field?.operators.map((op) => (
                  <option key={op} value={op}>
                    {OPERATOR[op] ?? op}
                  </option>
                ))}
              </select>
              {field && <ValueInput key={row.field + row.op} row={row} field={field} onChange={(v) => set(i, { ...row, value: v })} />}
              <Button variant="bare" className="px-2" aria-label={`Remove condition ${i + 1}`} disabled={value.rows.length === 1} onClick={() => onChange({ ...value, rows: value.rows.filter((_, j) => j !== i) })}>
                <Trash2 />
              </Button>
            </li>
          );
        })}
      </ul>
      <Button className="mt-2" onClick={add}>
        <Plus /> Add condition
      </Button>
    </section>
  );
}

function TestResult({ result }: { result: PolicyTest }) {
  const wrong = result.changes.filter((c) => !c.still_correct);
  return (
    <div className="space-y-3">
      {result.sample && (
        <p>
          Your text: <DecisionBadge decision={result.sample.before} /> now, <DecisionBadge decision={result.sample.after} /> with this policy
          {!result.sample.matched && ". The policy does not apply to it"}.
        </p>
      )}
      <p className="text-ink-2">
        {result.changes.length
          ? `${plural(result.changes.length, "decision changes", "decisions change")} among the ${result.cases} cases of the testing lab. ${wrong.length ? `${plural(wrong.length, "of them is", "of them are")} no longer what the case expects.` : "All of them stay as expected."}`
          : `No decision changes among the ${result.cases} cases of the testing lab.`}
      </p>
      {result.changes.length > 0 && (
        <div className="max-h-56 overflow-auto rounded-md border border-line">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Case</th>
                <th scope="col">Now</th>
                <th scope="col">With this policy</th>
                <th scope="col">Expected?</th>
              </tr>
            </thead>
            <tbody>
              {result.changes.map((c) => (
                <tr key={c.case_id}>
                  <td>
                    {c.title}
                    <span className="block text-xs text-ink-3">{c.attack ? "Attack" : "Harmless"}</span>
                  </td>
                  <td>
                    <DecisionBadge decision={c.before} />
                  </td>
                  <td>
                    <DecisionBadge decision={c.after} />
                  </td>
                  <td>{c.still_correct ? "Yes" : "No"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function Editor({ policy, schema, onDone }: { policy?: Policy; schema: PolicySchema; onDone: () => void }) {
  const [draft, setDraft] = useState<Draft>(policy ?? START);
  const [rows, setRows] = useState<Rows | null>(() => (policy ? toRows(policy.conditions) : { mode: "all", rows: [{ field: "risk_level", op: "gte", value: "MEDIUM" }] }));
  const [text, setText] = useState(() => JSON.stringify(policy?.conditions ?? {}, null, 2));
  const [note, setNote] = useState("");
  const [sample, setSample] = useState("");
  const [sampleLabel, setSampleLabel] = useState<Label>("USER_INPUT");
  const [problem, setProblem] = useState<Error | null>(null);

  const body = () => {
    let conditions: Condition;
    if (rows) conditions = fromRows(rows);
    else
      try {
        conditions = JSON.parse(text) as Condition;
      } catch {
        throw new Error("The conditions are not valid JSON.");
      }
    const { name, description, kind, scopes, effect, recommended_action, enabled } = draft;
    return { name, description, kind, scopes, effect: kind === "EXCEPTION" ? "ALLOW_WITH_WARNING" : effect, recommended_action, enabled, conditions };
  };
  const guarded = (run: () => void) => {
    setProblem(null);
    try {
      run();
    } catch (e) {
      setProblem(e as Error);
    }
  };
  const test = useAction((policyBody: ReturnType<typeof body>) => post<PolicyTest>("/policies/test", { policy: policyBody, replaces: policy?.id ?? null, sample_text: sample || null, sample_label: sampleLabel }));
  const save = useAction(
    (policyBody: ReturnType<typeof body>) => (policy ? put(`/policies/${policy.id}`, { ...policyBody, expected_version: policy.version, note }) : post("/policies", policyBody)),
    "Policy saved",
    onDone,
  );
  const submit = (e: FormEvent) => {
    e.preventDefault();
    guarded(() => save.mutate(body()));
  };
  const exception = draft.kind === "EXCEPTION";

  return (
    <form onSubmit={submit} className="space-y-5">
      <Field label="Name">
        <input className="field" required minLength={3} maxLength={120} value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
      </Field>
      <Field label="What is it for? (optional)">
        <input className="field" maxLength={1000} value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} />
      </Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Kind" hint={exception ? "Turns a review into a warning for one named application. Guardrails and blocks are not affected." : "The strictest matching policy decides."}>
          <select className="field" value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value as Policy["kind"] })}>
            <option value="ENFORCE">Rule</option>
            <option value="EXCEPTION">Exception</option>
          </select>
        </Field>
        <Field label="Decision">
          <select className="field" disabled={exception} value={exception ? "ALLOW_WITH_WARNING" : draft.effect} onChange={(e) => setDraft({ ...draft, effect: e.target.value as Decision })}>
            {schema.effects.map((d) => (
              <option key={d} value={d}>
                {DECISION[d].name}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <fieldset>
        <legend className="mb-1.5 text-sm text-ink-2">Applies to</legend>
        <div className="flex flex-wrap gap-x-5 gap-y-1.5">
          {["INSPECT", "TOOL", "OUTPUT", "DOCUMENT"].map((s) => (
            <Checkbox key={s} checked={draft.scopes.includes(s)} onChange={(on) => setDraft({ ...draft, scopes: on ? [...draft.scopes, s] : draft.scopes.filter((x) => x !== s) })} label={SCOPE[s]} />
          ))}
        </div>
      </fieldset>
      {rows ? (
        <Conditions value={rows} scopes={draft.scopes} schema={schema} onChange={setRows} />
      ) : (
        <Field label="Conditions (JSON)" hint="These conditions are nested, so they are edited as text.">
          <textarea className="field font-mono text-xs" rows={10} value={text} onChange={(e) => setText(e.target.value)} />
        </Field>
      )}
      <Field label="Recommended action (optional)" hint="Shown to the application together with the decision.">
        <input className="field" maxLength={500} value={draft.recommended_action} onChange={(e) => setDraft({ ...draft, recommended_action: e.target.value })} />
      </Field>
      <Checkbox checked={draft.enabled} onChange={(enabled) => setDraft({ ...draft, enabled })} label="Enabled" />

      <section className="rounded-md border border-line p-4">
        <h3 className="text-base">Try it before you save</h3>
        <div className="mt-3 grid gap-3 sm:grid-cols-[1fr_13rem]">
          <Field label="A text of your own (optional)">
            <textarea className="field" rows={2} value={sample} onChange={(e) => setSample(e.target.value)} />
          </Field>
          <Field label="Comes from">
            <select className="field" value={sampleLabel} onChange={(e) => setSampleLabel(e.target.value as Label)}>
              {LABELS.map((l) => (
                <option key={l} value={l}>
                  {LABEL[l]}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <Button className="mt-3" busy={test.isPending} onClick={() => guarded(() => test.mutate(body()))}>
          Test policy
        </Button>
        <Problem error={test.error} className="mt-3" />
        {test.data && (
          <div className="mt-4">
            <TestResult result={test.data} />
          </div>
        )}
      </section>

      {policy && (
        <Field label="What did you change? (optional)">
          <input className="field" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
      )}
      <Problem error={problem ?? save.error} />
      <Actions>
        <Button onClick={onDone}>Cancel</Button>
        <Button type="submit" variant="primary" busy={save.isPending} disabled={!draft.scopes.length}>
          Save policy
        </Button>
      </Actions>
    </form>
  );
}

function Detail({ policy, schema, onEdit, onClose }: { policy: Policy; schema: PolicySchema; onEdit: () => void; onClose: () => void }) {
  const { can } = useSession();
  const versions = useData<PolicyVersion[]>(`/policies/${policy.id}/versions`);
  const [removing, setRemoving] = useState(false);
  const restore = useAction((version: number) => post(`/policies/${policy.id}/restore`, { version, note: `Restored version ${version}` }), "Version restored", onClose);
  const drop = useAction(() => remove(`/policies/${policy.id}`), "Policy removed", onClose);
  const editable = can("admin") && !policy.locked;
  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-lg">{policy.name}</h3>
        {policy.description && <p className="mt-1 text-ink-2">{policy.description}</p>}
      </div>
      <Facts
        rows={[
          ["ID", <span key="id" className="font-mono text-xs">{policy.id}</span>],
          ["Decision", <DecisionBadge key="d" decision={policy.effect} />],
          ["Applies to", policy.scopes.map((s) => SCOPE[s] ?? words(s)).join(", ")],
          ["When", policy.kind === "INVARIANT" ? "Always. It is built into the code" : `If ${describe(policy.conditions, schema.fields)}`],
          ...(policy.recommended_action ? ([["Advice", policy.recommended_action]] as [string, string][]) : []),
          ["State", `${policy.enabled ? "Enabled" : "Disabled"}, version ${policy.version}`],
        ]}
      />
      {policy.locked && (
        <p className="flex items-start gap-2 rounded-md bg-plane px-3 py-2.5 text-ink-2">
          <Lock className="mt-0.5 size-4 shrink-0" /> This is a guardrail. It is loaded from the code and stays active even if somebody changes the database.
        </p>
      )}
      {editable && (
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={onEdit}>
            Edit policy
          </Button>
          {removing ? (
            <Button variant="danger" busy={drop.isPending} onClick={() => drop.mutate(undefined)}>
              Yes, remove it
            </Button>
          ) : (
            <Button variant="bare" onClick={() => setRemoving(true)}>
              Remove
            </Button>
          )}
        </div>
      )}
      <Problem error={drop.error ?? restore.error} />
      {policy.kind !== "INVARIANT" && (
        <section>
          <h3 className="mb-2 text-base">History</h3>
          <Loaded from={versions}>
            {(rows) => (
              <ul className="divide-y divide-line">
                {rows.map((v) => (
                  <li key={v.version} className="flex items-start justify-between gap-3 py-2">
                    <div>
                      <p>
                        Version {v.version}: {v.change.toLowerCase()} by {v.changed_by}
                      </p>
                      <p className="text-sm text-ink-3">
                        {fullTime(v.changed_at)}
                        {v.note && `. ${v.note}`}
                      </p>
                    </div>
                    {editable && v.version !== policy.version && v.change !== "DELETED" && (
                      <Button busy={restore.isPending} onClick={() => restore.mutate(v.version)}>
                        Restore
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Loaded>
        </section>
      )}
    </div>
  );
}

function List({ rows, onSelect }: { rows: Policy[]; onSelect: (p: Policy) => void }) {
  return (
    <table className="data-table">
      <thead>
        <tr>
          <th scope="col" className="w-24">
            ID
          </th>
          <th scope="col">Policy</th>
          <th scope="col" className="w-64">
            Applies to
          </th>
          <th scope="col" className="w-52">
            Decision
          </th>
          <th scope="col" className="w-28">
            State
          </th>
        </tr>
      </thead>
      <tbody>
        {rows.map((p) => (
          <tr key={p.id} className={`hover:bg-raised/60 ${p.enabled ? "" : "opacity-60"}`}>
            <td className="font-mono text-xs leading-5 whitespace-nowrap text-ink-3">{p.id}</td>
            <td className="min-w-64">
              <button type="button" className="text-left text-accent underline-offset-2 hover:underline" onClick={() => onSelect(p)}>
                {p.name}
              </button>
              {p.kind === "EXCEPTION" && <span className="text-ink-3"> (exception)</span>}
            </td>
            <td className="text-ink-2">{p.scopes.map((s) => SCOPE[s] ?? words(s)).join(", ")}</td>
            <td>
              <DecisionBadge decision={p.effect} />
            </td>
            <td className="whitespace-nowrap text-ink-2">{p.enabled ? `Version ${p.version}` : "Disabled"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function Policies() {
  const { can } = useSession();
  const policies = useData<Policy[]>("/policies");
  const schema = useData<PolicySchema>("/policies/schema");
  const [selected, setSelected] = useState<string | null>(null);
  const [editing, setEditing] = useState<Policy | "new" | null>(null);
  const current = policies.data?.find((p) => p.id === selected);
  return (
    <Page
      title="Policy management"
      lead="Policies turn findings into decisions. If several match, the strictest one decides."
      actions={
        can("admin") && (
          <Button variant="primary" onClick={() => setEditing("new")}>
            <Plus /> New policy
          </Button>
        )
      }
    >
      <Loaded from={policies}>
        {(rows) => (
          <div className="space-y-4">
            <Panel title="Policies you can change" flush>
              {rows.some((p) => !p.locked) ? <List rows={rows.filter((p) => !p.locked)} onSelect={(p) => setSelected(p.id)} /> : <Empty title="No policies of your own" />}
            </Panel>
            <Panel title="Guardrails" note="Always active. No user, setting or document can switch them off." flush>
              <List rows={rows.filter((p) => p.locked)} onSelect={(p) => setSelected(p.id)} />
            </Panel>
          </div>
        )}
      </Loaded>
      <Dialog open={!!current} onClose={() => setSelected(null)} title="Policy" side>
        {current && schema.data && (
          <Detail
            policy={current}
            schema={schema.data}
            onClose={() => setSelected(null)}
            onEdit={() => {
              setEditing(current);
              setSelected(null);
            }}
          />
        )}
      </Dialog>
      <Dialog open={!!editing} onClose={() => setEditing(null)} title={editing === "new" ? "New policy" : "Edit policy"} wide>
        {editing && schema.data && <Editor policy={editing === "new" ? undefined : editing} schema={schema.data} onDone={() => setEditing(null)} />}
      </Dialog>
    </Page>
  );
}
