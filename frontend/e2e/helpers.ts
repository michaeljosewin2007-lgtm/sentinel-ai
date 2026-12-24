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

/** Texts that are drawn over each other, such as a note on top of a table. */
export const overlaps = (page: Page) =>
  page.evaluate(() => {
    const texts = [...document.querySelectorAll<HTMLElement>("main *")].flatMap((element) => {
      const box = element.getBoundingClientRect();
      // Closed sections and texts for screen readers are not drawn.
      if (!element.checkVisibility() || element.closest("details:not([open])") !== null || box.width <= 1 || element.closest(".sr-only")) return [];
      const own = [...element.childNodes].filter((n) => n.nodeType === Node.TEXT_NODE && n.textContent!.trim());
      const range = document.createRange();
      return own.flatMap((node) => {
        range.selectNodeContents(node);
        return [...range.getClientRects()].filter((r) => r.width > 2 && r.height > 2).map((r) => ({ r, text: node.textContent!.trim().slice(0, 40) }));
      });
    });
    const found = new Set<string>();
    texts.forEach((a, i) => {
      for (const b of texts.slice(i + 1)) {
        const x = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
        const y = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
        // Line boxes are taller than the letters, so a small vertical overlap is normal.
        if (x > 3 && y > 0.35 * Math.min(a.r.height, b.r.height)) found.add(`"${a.text}" over "${b.text}"`);
      }
    });
    return [...found];
  });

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
