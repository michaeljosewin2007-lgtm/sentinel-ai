import { readFileSync } from "node:fs";
import { type APIRequestContext, expect, type Page } from "@playwright/test";

export const PORT = 8112;
type Role = "admin" | "analyst" | "viewer";
interface Secrets {
  api_key: string;
  accounts: Record<Role, { username: string; password: string }>;
}
/** Written by the test gateway when it starts. */
export const secrets = (): Secrets => JSON.parse(readFileSync(`../.secrets/e2e-${PORT}.json`, "utf8"));

export async function signIn(page: Page, role: Role, path = "/") {
  await page.goto(path);
  await page.getByLabel("User name").fill(secrets().accounts[role].username);
  await page.getByLabel("Password").fill(secrets().accounts[role].password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("User name")).toHaveCount(0);
}

/** Types the password again if the gateway asks for it. It asks once in a while, not every time. */
export async function confirmPassword(page: Page, role: Role = "admin") {
  const field = page.getByRole("dialog", { name: "Confirm it's you" }).getByLabel("Password");
  await field.waitFor({ timeout: 1_500 }).then(
    async () => {
      await field.fill(secrets().accounts[role].password);
      await page.getByRole("button", { name: "Continue" }).click();
    },
    () => {},
  );
}

/** What an application does: calls the gateway with its key. */
export async function asApplication(request: APIRequestContext, path: string, data: unknown, key = secrets().api_key) {
  const response = await request.post(`/api/v1${path}`, { data, headers: { Authorization: `Bearer ${key}` } });
  return { status: response.status(), body: await response.json() };
}

/** Collects everything the browser complains about, including blocked scripts and styles. */
export function watch(page: Page): string[] {
  const problems: string[] = [];
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("console", (message) => {
    // The first call asks who is signed in. Before the sign-in the answer is 401.
    if (["error", "warning"].includes(message.type()) && !message.text().includes("401")) problems.push(message.text());
  });
  return problems;
}
