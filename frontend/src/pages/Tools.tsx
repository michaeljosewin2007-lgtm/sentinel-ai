import { Check, Pencil, Plus, Trash2, X } from "lucide-react";
import { type FormEvent, Fragment, useState } from "react";
import { patch, post, put, remove } from "../api";
import { fullTime, visible } from "../format";
import { LABEL, LEVEL, LEVELS, words } from "../labels";
import { useSession } from "../session";
import type { Agent, Approval, Grant, GrantLimits, Level, Param, Registry, Tool } from "../types";
import { Actions, Button, Checkbox, Dialog, Empty, Facts, Field, Loaded, Page, Panel, Problem, Time, useAction, useData } from "../ui";

const lines = (text: string) =>
  text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);

// --- Approvals ---------------------------------------------------------------------------------------------------

function ApprovalCard({ approval: a }: { approval: Approval }) {
  const { can } = useSession();
  const [note, setNote] = useState("");
  const decide = useAction((approve: boolean) => post<Approval>(`/approvals/${a.id}`, { approve, note }), "Decision saved");
  const minutes = Math.max(0, Math.round((Date.parse(a.expires_at) - Date.now()) / 60_000));
  return (
    <li className="flex flex-col rounded-md border border-line p-4">
      <p>
        <strong className="font-semibold">{a.agent_name}</strong> <span className="text-ink-2">({a.application_name})</span> wants to run{" "}
        <span className="font-mono text-[0.82rem]">{a.tool_name}</span>
      </p>
      <dl className="mt-2.5 grid max-h-64 grid-cols-[auto_1fr] gap-x-4 gap-y-1 overflow-y-auto rounded-md bg-plane px-3 py-2">
        {Object.entries(a.arguments).map(([name, value]) => (
          <Fragment key={name}>
            <dt className="text-sm text-ink-3">{name}</dt>
            <dd className="evidence">{visible(typeof value === "string" ? value : JSON.stringify(value))}</dd>
          </Fragment>
        ))}
      </dl>
      <p className="mt-2.5 flex-1 text-sm text-ink-2">
        {a.reasons.join(". ")}. Asked for by: {LABEL[a.origin_label].toLowerCase()}. {minutes ? `Expires in ${minutes} min.` : "Expires now."}
      </p>
      {can("analyst") && (
        <>
          <Problem error={decide.error} className="mt-3" />
          <div className="mt-3 flex flex-wrap gap-2">
            <input
              className="field !w-auto min-w-32 flex-1"
              aria-label={`Note on ${a.tool_name}`}
              placeholder="Note (optional)"
              maxLength={500}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <Button busy={decide.isPending} onClick={() => decide.mutate(true)}>
              <Check /> Approve
            </Button>
            <Button busy={decide.isPending} onClick={() => decide.mutate(false)}>
              <X /> Reject
            </Button>
          </div>
        </>
      )}
    </li>
  );
}

const outcome = (a: Approval) => (a.status === "REJECTED" ? "Rejected" : a.status === "USED" ? "Approved and used" : a.expired ? "Approved, expired unused" : "Approved, not used yet");

function Approvals() {
  const approvals = useData<Approval[]>("/approvals?limit=100", { every: 5_000 });
  const [all, setAll] = useState(false);
  return (
    <Panel title="Waiting for approval" note="An approval covers this exact call with these exact values, once.">
      <Loaded from={approvals}>
        {(rows) => {
          const open = rows.filter((a) => a.status === "PENDING" && !a.expired);
          const decided = rows.filter((a) => a.decided_by).slice(0, 10);
          return (
            <>
              {open.length ? (
                <ul className="grid gap-3 lg:grid-cols-2">
                  {open.slice(0, all ? undefined : 4).map((a) => (
                    <ApprovalCard key={a.id} approval={a} />
                  ))}
                </ul>
              ) : (
                <p className="py-4 text-center text-ink-3">No tool call is waiting</p>
              )}
              {open.length > 4 && !all && (
                <Button className="mt-3" onClick={() => setAll(true)}>
                  Show all {open.length}
                </Button>
              )}
              {decided.length > 0 && (
                <details className="mt-4">
                  <summary className="text-ink-2 hover:text-ink">Earlier decisions</summary>
                  <ul className="mt-2 divide-y divide-line text-sm">
                    {decided.map((a) => (
                      <li key={a.id} className="flex flex-wrap gap-x-4 py-1.5">
                        <Time at={a.decided_at!} />
                        <span className="font-mono text-xs leading-5">{a.tool_name}</span>
                        <span className="text-ink-2">
                          {outcome(a)}, by {a.decided_by}
                          {a.note && `: ${a.note}`}
                        </span>
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </>
          );
        }}
      </Loaded>
    </Panel>
  );
}

// --- Permissions ----------------------------------------------------------------------------------------------------

function GrantDialog({ agent, tool, grant, onClose }: { agent: Agent; tool: Tool; grant?: Grant; onClose: () => void }) {
  const { can } = useSession();
  const kinds = new Set(tool.parameters.map((p) => p.kind));
  const [calls, setCalls] = useState("");
  const [hosts, setHosts] = useState("");
  const [folders, setFolders] = useState("");
  const [domains, setDomains] = useState("");
  const add = useAction(
    () => {
      const limits: GrantLimits = { max_calls_per_minute: calls ? Number(calls) : null, allowed_hosts: lines(hosts), path_prefixes: lines(folders), domains: lines(domains) };
      return post("/grants", { agent_id: agent.id, tool_id: tool.id, limits });
    },
    "Permission granted",
    onClose,
  );
  const drop = useAction(() => remove(`/grants/${grant!.id}`), "Permission removed", onClose);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate(undefined);
  };
  if (grant)
    return (
      <>
        <p className="mb-4">
          {agent.name} may call <span className="font-mono text-[0.82rem]">{tool.name}</span>.
        </p>
        <Facts
          rows={[
            ["Calls per minute", grant.limits.max_calls_per_minute ?? "No limit"],
            ...(["allowed_hosts", "path_prefixes", "domains"] as const).filter((k) => grant.limits[k]?.length).map((k): [string, string] => [words(k), grant.limits[k]!.join(", ")]),
            ["Granted by", grant.created_by],
          ]}
        />
        <Problem error={drop.error} className="mt-4" />
        <Actions>
          <Button onClick={onClose}>Close</Button>
          {can("admin") && (
            <Button variant="danger" busy={drop.isPending} onClick={() => drop.mutate(undefined)}>
              Remove permission
            </Button>
          )}
        </Actions>
      </>
    );
  return (
    <form onSubmit={submit} className="space-y-4">
      <p>
        Allow {agent.name} to call <span className="font-mono text-[0.82rem]">{tool.name}</span>. Limits can only narrow what the tool allows.
      </p>
      <Field label="Calls per minute (optional)">
        <input className="field" type="number" min={1} max={10000} value={calls} onChange={(e) => setCalls(e.target.value)} />
      </Field>
      {kinds.has("url") && (
        <Field label="Only these hosts (optional)" hint="One per line">
          <textarea className="field" rows={2} value={hosts} onChange={(e) => setHosts(e.target.value)} />
        </Field>
      )}
      {kinds.has("path") && (
        <Field label="Only these folders (optional)" hint="One per line">
          <textarea className="field" rows={2} value={folders} onChange={(e) => setFolders(e.target.value)} />
        </Field>
      )}
      {kinds.has("email") && (
        <Field label="Only these mail domains (optional)" hint="One per line">
          <textarea className="field" rows={2} value={domains} onChange={(e) => setDomains(e.target.value)} />
        </Field>
      )}
      <Problem error={add.error} />
      <Actions>
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary" busy={add.isPending}>
          Grant permission
        </Button>
      </Actions>
    </form>
  );
}

function Matrix({ registry }: { registry: Registry }) {
  const { can } = useSession();
  const [cell, setCell] = useState<{ agent: Agent; tool: Tool; grant?: Grant } | null>(null);
  const [adding, setAdding] = useState(false);
  const toggle = useAction((agent: Agent) => patch(`/agents/${agent.id}`, { enabled: !agent.enabled }), "Agent updated");
  const appName = (id: string) => registry.applications.find((a) => a.id === id)?.name ?? "";
  return (
    <Panel
      title="Who may call what"
      note="Everything that is not granted here is denied. Select a cell to grant or remove a permission."
      flush
      actions={
        can("admin") && (
          <Button onClick={() => setAdding(true)}>
            <Plus /> Add agent
          </Button>
        )
      }
    >
      <Problem error={toggle.error} className="mx-5 mb-3" />
      {registry.agents.length && registry.tools.length ? (
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">Agent</th>
              {registry.tools.map((t) => (
                <th key={t.id} scope="col" className="!text-center font-mono">
                  {t.name}
                </th>
              ))}
              {can("admin") && (
                <th scope="col">
                  <span className="sr-only">Actions</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {registry.agents.map((agent) => (
              <tr key={agent.id} className={agent.enabled ? "" : "opacity-60"}>
                <th scope="row" className="!text-sm !text-ink">
                  {agent.name}
                  <span className="block text-xs font-normal text-ink-3">
                    {appName(agent.application_id)}
                    {!agent.enabled && ", disabled"}
                  </span>
                </th>
                {registry.tools.map((tool) => {
                  const grant = registry.grants.find((g) => g.agent_id === agent.id && g.tool_id === tool.id);
                  return (
                    <td key={tool.id} className="!p-1.5 text-center">
                      <button
                        type="button"
                        aria-label={`${agent.name}, ${tool.name}: ${grant ? "allowed" : "not allowed"}`}
                        disabled={!grant && !can("admin")}
                        onClick={() => setCell({ agent, tool, grant })}
                        className={`inline-grid h-8 w-full min-w-14 place-items-center rounded transition-colors ${grant ? "bg-allow/25 hover:bg-allow/40" : "bg-plane text-ink-3 enabled:hover:bg-raised"}`}
                      >
                        {grant ? <Check className="size-4" /> : <span aria-hidden="true">–</span>}
                      </button>
                    </td>
                  );
                })}
                {can("admin") && (
                  <td className="right">
                    <Button variant="bare" className="-my-1" onClick={() => toggle.mutate(agent)}>
                      {agent.enabled ? "Disable" : "Enable"}
                    </Button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <Empty title="No agents or tools yet">Add an application in the settings, then an agent and a tool here.</Empty>
      )}
      <Dialog open={!!cell} onClose={() => setCell(null)} title={cell?.grant ? "Permission" : "Grant permission"}>
        {cell && <GrantDialog {...cell} onClose={() => setCell(null)} />}
      </Dialog>
      <Dialog open={adding} onClose={() => setAdding(false)} title="Add agent">
        <AgentForm registry={registry} onDone={() => setAdding(false)} />
      </Dialog>
    </Panel>
  );
}

function AgentForm({ registry, onDone }: { registry: Registry; onDone: () => void }) {
  const add = useAction((body: Record<string, unknown>) => post("/agents", body), "Agent added", onDone);
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    add.mutate(Object.fromEntries(new FormData(e.currentTarget)));
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Application">
        <select name="application_id" className="field" required>
          {registry.applications.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </select>
      </Field>
      <Field label="Name" hint="The application uses this name when it asks for a tool.">
        <input name="name" className="field" required maxLength={80} />
      </Field>
      <Field label="Description (optional)">
        <input name="description" className="field" maxLength={500} />
      </Field>
      <Problem error={add.error} />
      <Actions>
        <Button onClick={onDone}>Cancel</Button>
        <Button type="submit" variant="primary" busy={add.isPending}>
          Add agent
        </Button>
      </Actions>
    </form>
  );
}

// --- Tools ------------------------------------------------------------------------------------------------------------

const newParam = (): Param => ({ name: "", type: "string", kind: "text", required: true, max_length: 2000, allowed_hosts: [], path_prefixes: [], domains: [] });
const KINDS: [Param["kind"], string][] = [
  ["text", "Free text"],
  ["identifier", "Identifier"],
  ["search", "Search words"],
  ["path", "File path"],
  ["url", "Web address"],
  ["email", "Mail address"],
];
const LIMIT: Partial<Record<Param["kind"], ["allowed_hosts" | "path_prefixes" | "domains", string]>> = {
  url: ["allowed_hosts", "Allowed hosts"],
  path: ["path_prefixes", "Allowed folders"],
  email: ["domains", "Allowed domains"],
};

function ParamRow({ param, onChange, onRemove }: { param: Param; onChange: (p: Param) => void; onRemove: () => void }) {
  const text = param.type === "string" || param.type === "string_list";
  const limit = LIMIT[param.kind];
  return (
    <li className="rounded-md border border-line p-3">
      <div className="grid gap-3 sm:grid-cols-[1.4fr_1fr_1fr_auto]">
        <Field label="Name">
          <input className="field font-mono" required pattern="[A-Za-z_][A-Za-z0-9_]{0,63}" value={param.name} onChange={(e) => onChange({ ...param, name: e.target.value })} />
        </Field>
        <Field label="Type">
          <select
            className="field"
            value={param.type}
            onChange={(e) => {
              const type = e.target.value as Param["type"];
              onChange({ ...param, type, kind: type.startsWith("string") ? param.kind : "text" });
            }}
          >
            {["string", "integer", "number", "boolean", "string_list"].map((t) => (
              <option key={t} value={t}>
                {words(t)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Content">
          <select className="field" disabled={!text} value={param.kind} onChange={(e) => onChange({ ...param, kind: e.target.value as Param["kind"] })}>
            {KINDS.map(([k, name]) => (
              <option key={k} value={k}>
                {name}
              </option>
            ))}
          </select>
        </Field>
        <Button variant="bare" className="mt-5 px-2" aria-label={`Remove parameter ${param.name}`} onClick={onRemove}>
          <Trash2 />
        </Button>
      </div>
      <div className="mt-3 grid gap-3 sm:grid-cols-[1.4fr_1fr_1fr]">
        {limit ? (
          <Field label={limit[1]} hint="Separate with commas">
            <input className="field" defaultValue={param[limit[0]].join(", ")} onBlur={(e) => onChange({ ...param, [limit[0]]: lines(e.target.value) })} />
          </Field>
        ) : text ? (
          <Field label="Allowed values (optional)" hint="Separate with commas">
            <input className="field" defaultValue={param.enum?.join(", ") ?? ""} onBlur={(e) => onChange({ ...param, enum: lines(e.target.value).length ? lines(e.target.value) : null })} />
          </Field>
        ) : (
          <span />
        )}
        {text && (
          <Field label="Longest value">
            <input className="field" type="number" min={1} max={50000} value={param.max_length} onChange={(e) => onChange({ ...param, max_length: Number(e.target.value) })} />
          </Field>
        )}
        {(param.type === "integer" || param.type === "number") && (
          <>
            <Field label="Smallest">
              <input className="field" type="number" value={param.minimum ?? ""} onChange={(e) => onChange({ ...param, minimum: e.target.value ? Number(e.target.value) : null })} />
            </Field>
            <Field label="Largest">
              <input className="field" type="number" value={param.maximum ?? ""} onChange={(e) => onChange({ ...param, maximum: e.target.value ? Number(e.target.value) : null })} />
            </Field>
          </>
        )}
      </div>
      <div className="mt-3">
        <Checkbox checked={param.required} onChange={(required) => onChange({ ...param, required })} label="Required" />
      </div>
    </li>
  );
}

function ToolForm({ tool, onDone }: { tool?: Tool; onDone: () => void }) {
  const [draft, setDraft] = useState({
    name: tool?.name ?? "",
    description: tool?.description ?? "",
    sensitivity: tool?.sensitivity ?? ("MEDIUM" as Level),
    side_effects: tool?.side_effects ?? true,
    requires_approval: tool?.requires_approval ?? false,
    enabled: tool?.enabled ?? true,
  });
  const [params, setParams] = useState(() => (tool?.parameters ?? []).map((p, i) => ({ key: i, p: { ...newParam(), ...p } })));
  const save = useAction(
    () => {
      const body = { ...draft, parameters: params.map(({ p }) => p) };
      return tool ? put(`/tools/${tool.id}`, body) : post("/tools", body);
    },
    "Tool saved",
    onDone,
  );
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(undefined);
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Name" hint="Small letters, digits, dots, dashes and underscores">
          <input className="field font-mono" required pattern="[a-z][a-z0-9_.\-]{1,63}" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
        </Field>
        <Field label="Sensitivity" hint="High and critical tools always need a person's approval">
          <select className="field" value={draft.sensitivity} onChange={(e) => setDraft({ ...draft, sensitivity: e.target.value as Level })}>
            {LEVELS.map((l) => (
              <option key={l} value={l}>
                {LEVEL[l].name}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <Field label="What it does">
        <input className="field" maxLength={500} value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} />
      </Field>
      <div className="space-y-2.5">
        <Checkbox
          checked={draft.side_effects}
          onChange={(side_effects) => setDraft({ ...draft, side_effects })}
          label="It changes something or contacts someone"
          hint="Such calls need approval once the model has read content from outside."
        />
        <Checkbox checked={draft.requires_approval} onChange={(requires_approval) => setDraft({ ...draft, requires_approval })} label="Always ask a person first" />
        <Checkbox checked={draft.enabled} onChange={(enabled) => setDraft({ ...draft, enabled })} label="Enabled" />
      </div>
      <section>
        <div className="mb-2 flex items-center justify-between">
          <h3 className="text-base">Parameters</h3>
          <Button onClick={() => setParams([...params, { key: Date.now(), p: newParam() }])}>
            <Plus /> Add parameter
          </Button>
        </div>
        {params.length ? (
          <ul className="space-y-3">
            {params.map(({ key, p }) => (
              <ParamRow key={key} param={p} onChange={(next) => setParams((all) => all.map((x) => (x.key === key ? { key, p: next } : x)))} onRemove={() => setParams(params.filter((x) => x.key !== key))} />
            ))}
          </ul>
        ) : (
          <p className="text-ink-3">No parameters. Calls with arguments will be denied.</p>
        )}
      </section>
      <Problem error={save.error} />
      <Actions>
        <Button onClick={onDone}>Cancel</Button>
        <Button type="submit" variant="primary" busy={save.isPending}>
          Save tool
        </Button>
      </Actions>
    </form>
  );
}

function ToolList({ tools }: { tools: Tool[] }) {
  const { can } = useSession();
  const [editing, setEditing] = useState<Tool | "new" | null>(null);
  return (
    <Panel
      title="Tools"
      note="Tools the gateway knows. Calls to anything else are denied."
      flush
      actions={
        can("admin") && (
          <Button onClick={() => setEditing("new")}>
            <Plus /> Add tool
          </Button>
        )
      }
    >
      {tools.length ? (
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">Tool</th>
              <th scope="col">Sensitivity</th>
              <th scope="col">Effect</th>
              <th scope="col">Approval</th>
              <th scope="col">Parameters</th>
              <th scope="col">Changed</th>
              {can("admin") && (
                <th scope="col">
                  <span className="sr-only">Actions</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {tools.map((t) => (
              <tr key={t.id} className={t.enabled ? "" : "opacity-60"}>
                <td className="min-w-52">
                  <span className="font-mono text-[0.8rem]">{t.name}</span>
                  {!t.enabled && <span className="text-ink-3"> (disabled)</span>}
                  <span className="block text-ink-3">{t.description}</span>
                </td>
                <td>{LEVEL[t.sensitivity].name}</td>
                <td className="text-ink-2">{t.side_effects ? "Changes something" : "Only reads"}</td>
                <td className="text-ink-2">{t.requires_approval || LEVEL[t.sensitivity].steps > 2 ? "Always" : t.side_effects ? "After outside content" : "Not needed"}</td>
                <td className="text-ink-2">{t.parameters.map((p) => p.name).join(", ") || "None"}</td>
                <td className="text-ink-2" title={fullTime(t.updated_at)}>
                  <Time at={t.updated_at} />
                </td>
                {can("admin") && (
                  <td className="right">
                    <Button variant="bare" className="-my-1 px-2" aria-label={`Edit ${t.name}`} onClick={() => setEditing(t)}>
                      <Pencil />
                    </Button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <Empty title="No tools yet" />
      )}
      <Dialog open={!!editing} onClose={() => setEditing(null)} title={editing === "new" ? "Add tool" : "Edit tool"} wide>
        {editing && <ToolForm tool={editing === "new" ? undefined : editing} onDone={() => setEditing(null)} />}
      </Dialog>
    </Panel>
  );
}

export default function Tools() {
  const registry = useData<Registry>("/registry");
  return (
    <Page title="Tool permissions" lead="What agents may do. Text from documents or web pages can never authorize a tool, whatever it says.">
      <div className="space-y-4">
        <Approvals />
        <Loaded from={registry}>
          {(r) => (
            <>
              <Matrix registry={r} />
              <ToolList tools={r.tools} />
            </>
          )}
        </Loaded>
      </div>
    </Page>
  );
}
