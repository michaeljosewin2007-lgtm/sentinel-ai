/** A pretend gateway for component tests: answers by method and path, and remembers what was sent. */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { vi } from "vitest";
import { App } from "./App";
import type { Role } from "./types";

type Answer = unknown | ((sent: Sent) => unknown);
export interface Sent {
  method: string;
  path: string;
  query: URLSearchParams;
  body: unknown;
  headers: Record<string, string>;
}
export class Refused {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly message = "Refused",
  ) {}
}

export function gateway(answers: Record<string, Answer>) {
  const sent: Sent[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (address: string, init: RequestInit = {}) => {
      const url = new URL(address, "http://gateway.test");
      const request: Sent = {
        method: init.method ?? "GET",
        path: url.pathname.replace("/api/v1", ""),
        query: url.searchParams,
        body: typeof init.body === "string" ? JSON.parse(init.body) : init.body,
        headers: (init.headers ?? {}) as Record<string, string>,
      };
      sent.push(request);
      const key = `${request.method} ${request.path}`;
      const found = answers[key];
      const answer = found === undefined ? new Refused(404, "not_found", `No answer for ${key}`) : typeof found === "function" ? await found(request) : found;
      if (answer instanceof Refused) return Response.json({ error: { code: answer.code, message: answer.message } }, { status: answer.status });
      return answer === null ? new Response(null, { status: 204 }) : Response.json(answer);
    }),
  );
  return { sent, last: (key: string) => sent.findLast((s) => `${s.method} ${s.path}` === key) };
}

export const me = (role: Role) => ({ username: `${role}-test`, role, csrf_token: "csrf-1", elevated: false });
/** Answers that every page needs. */
export const signedIn = (role: Role) => ({
  "GET /auth/me": me(role),
  "GET /approvals": [],
  "GET /documents": [],
});

export function open(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}
