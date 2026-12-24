import { type FormEvent, useState } from "react";
import { post } from "../../api";
import { useSession } from "../../session";
import { Button, Field, Panel, Problem, useAction } from "../../ui";

export default function Account() {
  const { me } = useSession();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeated, setRepeated] = useState("");
  const change = useAction(
    () => post("/auth/password", { current_password: current, new_password: next }),
    "Password changed. Other devices were signed out",
    () => {
      setCurrent("");
      setNext("");
      setRepeated("");
    },
  );
  const different = repeated !== "" && repeated !== next;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (next === repeated) change.mutate(undefined);
  };
  return (
    <Panel title="Change password" note={`Signed in as ${me.username}`} className="max-w-md">
      <form onSubmit={submit} className="space-y-4">
        <input type="text" name="username" autoComplete="username" value={me.username} readOnly hidden />
        <Field label="Current password">
          <input className="field" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        </Field>
        <Field label="New password" hint="At least 12 characters">
          <input className="field" type="password" autoComplete="new-password" required minLength={12} maxLength={200} value={next} onChange={(e) => setNext(e.target.value)} />
        </Field>
        <Field label="New password again" error={different ? "The two passwords are different" : undefined}>
          <input className="field" type="password" autoComplete="new-password" required aria-invalid={different} value={repeated} onChange={(e) => setRepeated(e.target.value)} />
        </Field>
        <Problem error={change.error} />
        <Button type="submit" variant="primary" busy={change.isPending} disabled={different}>
          Change password
        </Button>
      </form>
    </Panel>
  );
}
