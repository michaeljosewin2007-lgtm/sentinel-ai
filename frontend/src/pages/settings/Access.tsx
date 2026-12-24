import { Plus } from "lucide-react";
import { type FormEvent, useState } from "react";
import { patch, post, remove } from "../../api";
import { fullTime } from "../../format";
import { words } from "../../labels";
import type { ApiKey, Application, Registry } from "../../types";
import { Actions, Button, Checkbox, CopyButton, Dialog, Empty, Field, Loaded, Panel, Problem, Tag, Time, useAction, useData } from "../../ui";

function KeyForm({ application, scopes, onDone }: { application: Application; scopes: Record<string, string>; onDone: () => void }) {
  const [name, setName] = useState("");
  const [chosen, setChosen] = useState(["inspect", "authorize", "output"]);
  const [days, setDays] = useState("90");
  const add = useAction(() => post<ApiKey & { key: string }>(`/applications/${application.id}/keys`, { name, scopes: chosen, expires_in_days: days ? Number(days) : null }));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate(undefined);
  };
  if (add.data)
    return (
      <>
        <p>Copy the key now. The gateway keeps only a fingerprint and can't show it again.</p>
        <div className="mt-3 flex items-center gap-2 rounded-md bg-plane py-2 pr-2 pl-3">
          <code className="min-w-0 flex-1 font-mono text-xs break-all">{add.data.key}</code>
          <CopyButton text={add.data.key} label="Copy key" />
        </div>
        <p className="mt-3 text-sm text-ink-3">Give it to the application as an environment variable. Don't put it into code or into a browser.</p>
        <Actions>
          <Button variant="primary" onClick={onDone}>
            I stored the key
          </Button>
        </Actions>
      </>
    );
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Name" hint="For example the server that will use it">
        <input className="field" required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <fieldset>
        <legend className="mb-1.5 text-sm text-ink-2">It may</legend>
        <div className="space-y-1.5">
          {Object.entries(scopes).map(([key, text]) => (
            <Checkbox
              key={key}
              checked={chosen.includes(key)}
              onChange={(on) => setChosen(on ? [...chosen, key] : chosen.filter((s) => s !== key))}
              label={text}
              hint={key === "assert:trusted" ? "Only for servers that write the instructions themselves" : undefined}
            />
          ))}
        </div>
      </fieldset>
      <Field label="Valid for">
        <select className="field" value={days} onChange={(e) => setDays(e.target.value)}>
          <option value="30">30 days</option>
          <option value="90">90 days</option>
          <option value="365">One year</option>
          <option value="">No end date</option>
        </select>
      </Field>
      <Problem error={add.error} />
      <Actions>
        <Button onClick={onDone}>Cancel</Button>
        <Button type="submit" variant="primary" busy={add.isPending} disabled={!chosen.length}>
          Create key
        </Button>
      </Actions>
    </form>
  );
}

function ApplicationForm({ onDone }: { onDone: () => void }) {
  const add = useAction((body: Record<string, unknown>) => post("/applications", body), "Application added", onDone);
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    add.mutate(Object.fromEntries(new FormData(e.currentTarget)));
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Name">
        <input name="name" className="field" required maxLength={80} />
      </Field>
      <Field label="Environment" hint="Policies can treat environments differently.">
        <select name="environment" className="field" defaultValue="production">
          {["production", "staging", "development"].map((e) => (
            <option key={e} value={e}>
              {words(e)}
            </option>
          ))}
        </select>
      </Field>
      <Field label="Description (optional)">
        <input name="description" className="field" maxLength={500} />
      </Field>
      <Problem error={add.error} />
      <Actions>
        <Button onClick={onDone}>Cancel</Button>
        <Button type="submit" variant="primary" busy={add.isPending}>
          Add application
        </Button>
      </Actions>
    </form>
  );
}

const keyState = (key: ApiKey) => (key.revoked_at ? "Revoked" : key.expires_at && Date.parse(key.expires_at) < Date.now() ? "Expired" : null);

function Keys({ keys }: { keys: ApiKey[] }) {
  const revoke = useAction((id: string) => remove(`/keys/${id}`), "Key revoked");
  const [confirming, setConfirming] = useState<string | null>(null);
  if (!keys.length) return <p className="px-5 pb-4 text-ink-3">No keys yet</p>;
  return (
    <>
      <Problem error={revoke.error} className="mx-5 mb-3" />
      <table className="data-table">
        <thead>
          <tr>
            <th scope="col">Key</th>
            <th scope="col">Rights</th>
            <th scope="col">Last used</th>
            <th scope="col">Valid until</th>
            <th scope="col">
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {keys.map((k) => {
            const state = keyState(k);
            return (
              <tr key={k.id} className={state ? "opacity-60" : ""}>
                <td>
                  {k.name}
                  <span className="block font-mono text-xs text-ink-3">{k.prefix}…</span>
                </td>
                <td>
                  <span className="flex flex-wrap gap-1">
                    {k.scopes.map((s) => (
                      <Tag key={s}>{s}</Tag>
                    ))}
                  </span>
                </td>
                <td className="text-ink-2">{k.last_used_at ? <Time at={k.last_used_at} /> : "Never"}</td>
                <td className="whitespace-nowrap text-ink-2">{state ?? (k.expires_at ? <span title={fullTime(k.expires_at)}>{fullTime(k.expires_at).split(",")[0]}</span> : "No end date")}</td>
                <td className="right">
                  {!state &&
                    (confirming === k.id ? (
                      <Button variant="danger" className="-my-1" busy={revoke.isPending} onClick={() => revoke.mutate(k.id)}>
                        Revoke for good
                      </Button>
                    ) : (
                      <Button variant="bare" className="-my-1" onClick={() => setConfirming(k.id)}>
                        Revoke
                      </Button>
                    ))}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </>
  );
}

export default function Access() {
  const registry = useData<Registry>("/registry");
  const keys = useData<ApiKey[]>("/keys");
  const [adding, setAdding] = useState(false);
  const [target, setTarget] = useState<Application | null>(null);
  const toggle = useAction((a: Application) => patch(`/applications/${a.id}`, { disabled: !a.disabled }), "Application updated");
  return (
    <Loaded from={registry}>
      {(r) => (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-ink-2">Every application signs its calls with its own key. Switching an application off stops all of its keys at once.</p>
            <Button variant="primary" onClick={() => setAdding(true)}>
              <Plus /> Add application
            </Button>
          </div>
          <Problem error={toggle.error} />
          {r.applications.length ? (
            r.applications.map((a) => (
              <Panel
                key={a.id}
                title={a.name}
                note={[words(a.environment), a.description, a.disabled && "Switched off"].filter(Boolean).join(". ")}
                flush
                actions={
                  <>
                    <Button variant="bare" onClick={() => toggle.mutate(a)}>
                      {a.disabled ? "Switch on" : "Switch off"}
                    </Button>
                    <Button onClick={() => setTarget(a)} disabled={a.disabled}>
                      <Plus /> Create key
                    </Button>
                  </>
                }
              >
                <Loaded from={keys}>{(all) => <Keys keys={all.filter((k) => k.application_id === a.id)} />}</Loaded>
              </Panel>
            ))
          ) : (
            <Panel>
              <Empty title="No applications yet">Add the first application, then create a key for it.</Empty>
            </Panel>
          )}
          <Dialog open={adding} onClose={() => setAdding(false)} title="Add application">
            <ApplicationForm onDone={() => setAdding(false)} />
          </Dialog>
          <Dialog open={!!target} onClose={() => setTarget(null)} title={`Create key for ${target?.name ?? ""}`}>
            {target && <KeyForm application={target} scopes={r.scopes} onDone={() => setTarget(null)} />}
          </Dialog>
        </div>
      )}
    </Loaded>
  );
}
