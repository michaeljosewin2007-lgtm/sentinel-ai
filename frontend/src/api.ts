/** One place for all calls to the gateway: session cookie, CSRF token, password confirmation and readable errors. */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details: { field: string; message: string }[] = [],
  ) {
    super(message);
  }
}

let csrf = "";
let askForPassword: () => Promise<boolean> = async () => false;
let onSignedOut: () => void = () => {};

export const connection = {
  setToken: (token: string) => void (csrf = token),
  onPasswordNeeded: (ask: () => Promise<boolean>) => void (askForPassword = ask),
  onSignedOut: (handler: () => void) => void (onSignedOut = handler),
};

async function request<T>(method: string, path: string, body?: unknown, confirmed = false): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== "GET") headers["x-csrf-token"] = csrf;
  const form = body instanceof FormData;
  if (body !== undefined && !form) headers["content-type"] = "application/json";
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : form ? body : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "offline", "The gateway can't be reached. Check that it is running.");
  }
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  if (response.ok) return data as T;

  const error = data?.error ?? {};
  if (error.code === "elevation_required" && !confirmed) {
    if (await askForPassword()) return request<T>(method, path, body, true);
    throw new ApiError(403, "cancelled", "Nothing was changed.");
  }
  if (response.status === 401 && !path.startsWith("/auth/login")) onSignedOut();
  throw new ApiError(response.status, error.code ?? "failed", error.message ?? "The gateway sent an unexpected answer.", error.details);
}

export const get = <T>(path: string) => request<T>("GET", path);
export const post = <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {});
export const put = <T>(path: string, body: unknown) => request<T>("PUT", path, body);
export const patch = <T>(path: string, body: unknown) => request<T>("PATCH", path, body);
export const remove = (path: string) => request<void>("DELETE", path);
export const upload = <T>(path: string, form: FormData) => request<T>("POST", path, form);

/** Query string without empty values. Lists become repeated parameters. */
export function query(values: Record<string, string | number | string[] | null | undefined>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values))
    for (const v of Array.isArray(value) ? value : [value]) if (v !== null && v !== undefined && v !== "") params.append(key, String(v));
  const text = params.toString();
  return text ? `?${text}` : "";
}
