import { useMutation } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { post } from "../api";
import { Mark } from "../shell";
import type { Me } from "../types";
import { Button, Field, Problem } from "../ui";

export default function Login({ onSignedIn }: { onSignedIn: (me: Me) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const login = useMutation({ mutationFn: () => post<Me>("/auth/login", { username, password }), onSuccess: onSignedIn });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    login.mutate();
  };
  return (
    <main className="grid min-h-dvh place-items-center p-5">
      <div className="w-full max-w-[380px]">
        <Mark className="size-11" />
        <h1 className="mt-5 text-2xl tracking-[-0.015em]">Sentinel AI</h1>
        <p className="mt-1 text-lg text-ink-2">Trust the model. Verify the input. Control the actions.</p>
        <form onSubmit={submit} className="mt-7 space-y-4">
          <Field label="User name">
            <input className="field" autoComplete="username" required autoFocus value={username} onChange={(e) => setUsername(e.target.value)} />
          </Field>
          <Field label="Password">
            <input
              className="field"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </Field>
          <Problem error={login.error} />
          <Button type="submit" variant="primary" busy={login.isPending} className="min-h-10 w-full">
            Sign in
          </Button>
        </form>
        <p className="mt-6 text-sm text-ink-3">
          Accounts are created by an administrator, the first one with <code className="font-mono text-xs">sentinel create-user</code> on the
          server.
        </p>
      </div>
    </main>
  );
}
