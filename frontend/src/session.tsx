/** Who is signed in, what they may do, and the password check before sensitive changes. */
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { createContext, type FormEvent, type ReactNode, useContext, useEffect, useRef, useState } from "react";
import { ApiError, connection, get, post } from "./api";
import Login from "./pages/Login";
import type { Me, Role } from "./types";
import { Actions, Button, Dialog, Field, Problem } from "./ui";

const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };
interface Session {
  me: Me;
  /** Roles build on each other: an admin can do everything an analyst can. */
  can: (role: Role) => boolean;
  signOut: () => Promise<void>;
}
const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error("useSession needs a signed-in user");
  return session;
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [failure, setFailure] = useState<unknown>(null);
  const client = useQueryClient();

  const accept = (user: Me) => {
    connection.setToken(user.csrf_token);
    setMe(user);
  };
  useEffect(() => {
    connection.onSignedOut(() => {
      client.clear();
      setMe(null);
    });
    get<Me>("/auth/me").then(accept, (error) => (error instanceof ApiError && error.status === 401 ? setMe(null) : setFailure(error)));
  }, [client]);

  if (failure) return <Problem error={failure} className="mx-auto mt-[20vh] max-w-md" />;
  if (me === undefined) return null;
  if (me === null) return <Login onSignedIn={accept} />;
  const signOut = async () => {
    await post("/auth/logout");
    client.clear();
    setMe(null);
  };
  return (
    <SessionContext value={{ me, can: (role) => RANK[me.role] >= RANK[role], signOut }}>
      {children}
      <PasswordCheck />
    </SessionContext>
  );
}

/** Opens when the gateway asks for the password again, then lets the interrupted change continue. */
function PasswordCheck() {
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const answer = useRef<(confirmed: boolean) => void>(() => {});
  const check = useMutation({ mutationFn: () => post<Me>("/auth/elevate", { password }) });

  useEffect(() => {
    connection.onPasswordNeeded(
      () =>
        new Promise<boolean>((resolve) => {
          answer.current = resolve;
          setOpen(true);
        }),
    );
  }, []);
  const finish = (confirmed: boolean) => {
    setOpen(false);
    setPassword("");
    check.reset();
    answer.current(confirmed);
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    await check.mutateAsync().then(
      () => finish(true),
      () => setPassword(""),
    );
  };
  return (
    <Dialog open={open} onClose={() => finish(false)} title="Confirm it's you">
      <form onSubmit={submit}>
        <p className="mb-4 text-ink-2">This change affects security. Enter your password to continue.</p>
        <Field label="Password">
          <input
            className="field"
            type="password"
            autoComplete="current-password"
            required
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </Field>
        <Problem error={check.error} className="mt-3" />
        <Actions>
          <Button onClick={() => finish(false)}>Cancel</Button>
          <Button type="submit" variant="primary" busy={check.isPending}>
            Continue
          </Button>
        </Actions>
      </form>
    </Dialog>
  );
}
