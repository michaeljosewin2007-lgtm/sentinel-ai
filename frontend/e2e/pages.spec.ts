import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { overlaps, signIn, watch } from "./helpers";

const PAGES: [path: string, heading: string, ready: string][] = [
  ["/", "Overview", "Recent incidents"],
  ["/events", "Live security events", "demo-assistant"],
  ["/inspect", "Prompt inspection", "Nothing inspected yet"],
  ["/trust", "Trust boundaries", "Recent content"],
  ["/tools", "Tool permissions", "Who may call what"],
  ["/leakage", "Data leakage", "Recent findings"],
  ["/documents", "Document security", "supplier-note"],
  ["/lab", "Testing lab", "New run"],
  ["/policies", "Policy management", "Guardrails"],
  ["/reports", "Reports", "Policies that applied"],
  ["/settings", "Settings", "Risk levels"],
  ["/settings?tab=access", "Settings", "demo-assistant"],
  ["/settings?tab=people", "Settings", "viewer-test"],
  ["/settings?tab=audit", "Settings", "Signed in"],
  ["/settings?tab=account", "Settings", "Current password"],
];

test("every page works on a large screen, without browser errors or accessibility problems", async ({ page }) => {
  test.setTimeout(90_000);
  const problems = watch(page);
  await signIn(page, "admin");
  for (const [path, heading, ready] of PAGES) {
    await test.step(path, async () => {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
      await expect(page.getByText(ready).first()).toBeVisible();
      expect.soft(await overlaps(page), path).toEqual([]);
      const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
      expect.soft(violations.map((v) => `${path} ${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`)).toEqual([]);
    });
  }
  expect(problems).toEqual([]);
});

test("every page fits a phone, and the menu works there", async ({ page }) => {
  test.setTimeout(60_000);
  const problems = watch(page);
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page, "admin");
  for (const [path, heading, ready] of PAGES) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
    await expect(page.getByText(ready).first()).toBeAttached();
    expect.soft(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), path).toBeLessThanOrEqual(0);
  }
  await page.getByRole("button", { name: "Menu", exact: true }).click();
  await page.getByRole("link", { name: "Trust boundaries" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Trust boundaries" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Trust boundaries" })).toBeHidden();
  expect(problems).toEqual([]);
});

test("the sign-in protects the dashboard", async ({ page, context }) => {
  const answer = await page.goto("/policies");
  const headers = answer!.headers();
  expect(headers["content-security-policy"]).toContain("default-src 'none'");
  expect(headers["x-content-type-options"]).toBe("nosniff");
  await page.getByLabel("User name").fill("admin-test");
  await page.getByLabel("Password").fill("not the password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toBeVisible();

  await signIn(page, "viewer", "/policies");
  await expect(page.getByRole("heading", { level: 1, name: "Policy management" })).toBeVisible();
  await expect(page.getByRole("button", { name: "New policy" })).toHaveCount(0);
  const cookie = (await context.cookies()).find((c) => c.name === "sentinel_session")!;
  expect(cookie).toMatchObject({ httpOnly: true, sameSite: "Strict" });
  expect((await page.request.get("/api/v1/users")).status()).toBe(403);
  // A change without the CSRF token is refused, even with a valid session cookie.
  expect((await page.request.post("/api/v1/console/inspect", { data: { text: "hello" } })).status()).toBe(403);

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel("User name")).toBeVisible();
  await context.addCookies([cookie]);
  expect((await page.request.get("/api/v1/auth/me")).status()).toBe(401);
});

test("an event can be opened and closed with the keyboard alone", async ({ page }) => {
  await signIn(page, "analyst", "/events");
  const first = page.locator("tbody button").first();
  await first.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Event" });
  await expect(dialog).toBeVisible();
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => !document.activeElement || document.activeElement === document.body || !!document.activeElement.closest("dialog"))).toBe(true);
  }
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(first).toBeFocused();
});
