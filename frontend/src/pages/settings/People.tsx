import { Plus } from "lucide-react";
import { type FormEvent, useState } from "react";
import { patch, post } from "../../api";
import { useSession } from "../../session";
import type { Role, User } from "../../types";
import { Actions, Button, Dialog, Field, Loaded, Panel, Problem, Time, useAction, useData } from "../../ui";

const ROLES: [Role, string, string][] = [
  ["viewer", "Viewer", "Sees everything, changes nothing"],
  ["analyst", "Analyst", "Also reviews, approves tool calls and runs tests"],
  ["admin", "Administrator", "Also changes policies, tools, keys and people"],
];

function UserForm({ onDone }: { onDone: () => void }) {
  const add = useAction((body: Record<string, unknown>) => post("/users", body), "Person added", onDone);
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    add.mutate(Object.fromEntries(new FormData(e.currentTarget)));
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="User name" hint="Small letters, digits, dots and dashes">
        <input name="username" className="field" required pattern="[a-z0-9][a-z0-9._\-]{2,63}" autoComplete="off" />
      </Field>
      <Field label="First password" hint="At least 12 characters. The person can change it under Your account.">
        <input name="password" type="password" className="field" required minLength={12} maxLength={200} autoComplete="new-password" />
      </Field>
      <Field label="Role">
        <select name="role" className="field" defaultValue="viewer">
          {ROLES.map(([key, name, text]) => (
            <option key={key} value={key}>
              {name}: {text.toLowerCase()}
            </option>
          ))}
        </select>
      </Field>
      <Problem error={add.error} />
      <Actions>
        <Button onClick={onDone}>Cancel</Button>
        <Button type="submit" variant="primary" busy={add.isPending}>
          Add person
        </Button>
      </Actions>
    </form>
  );
}

export default function People() {
  const { me } = useSession();
  const users = useData<User[]>("/users");
  const [adding, setAdding] = useState(false);
  const change = useAction(({ id, ...body }: { id: string; role?: Role; disabled?: boolean }) => patch(`/users/${id}`, body), "Saved. The person has to sign in again");
  return (
    <Panel
      title="People"
      note="Roles build on each other. You can't change your own role or status."
      flush
      actions={
        <Button onClick={() => setAdding(true)}>
          <Plus /> Add person
        </Button>
      }
    >
      <Problem error={change.error} className="mx-5 mb-3" />
      <Loaded from={users}>
        {(rows) => (
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">User name</th>
                <th scope="col">Role</th>
                <th scope="col">Last sign-in</th>
                <th scope="col">Added</th>
                <th scope="col">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((u) => (
                <tr key={u.id} className={u.disabled ? "opacity-60" : ""}>
                  <td>
                    {u.username}
                    {u.username === me.username && <span className="text-ink-3"> (you)</span>}
                    {u.disabled && <span className="text-ink-3"> (switched off)</span>}
                  </td>
                  <td className="w-72">
                    <select
                      className="field -my-1"
                      aria-label={`Role of ${u.username}`}
                      value={u.role}
                      disabled={u.username === me.username || change.isPending}
                      onChange={(e) => change.mutate({ id: u.id, role: e.target.value as Role })}
                    >
                      {ROLES.map(([key, name]) => (
                        <option key={key} value={key}>
                          {name}
                        </option>
                      ))}
                    </select>
                    <span className="mt-2 block text-xs text-ink-3">{ROLES.find(([key]) => key === u.role)?.[2]}</span>
                  </td>
                  <td className="text-ink-2">{u.last_login_at ? <Time at={u.last_login_at} /> : "Never"}</td>
                  <td className="text-ink-2">
                    <Time at={u.created_at} />
                  </td>
                  <td className="right">
                    {u.username !== me.username && (
                      <Button variant="bare" className="-my-1" onClick={() => change.mutate({ id: u.id, disabled: !u.disabled })}>
                        {u.disabled ? "Switch on" : "Switch off"}
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Loaded>
      <Dialog open={adding} onClose={() => setAdding(false)} title="Add person">
        <UserForm onDone={() => setAdding(false)} />
      </Dialog>
    </Panel>
  );
}
