import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("sign-in protects the workspace and API Integration contains only external providers", async ({ page }) => {
  await page.goto("/#api-integration");
  await expect(page.getByRole("heading", { name: "Sign in to PersistGuard", exact: true })).toBeVisible();
  await expect(page.locator(".sidebar")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Connect API", exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Access token", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("contentinfo", { name: "PersistGuard footer" })).toBeVisible();
  await connect(page, "platform", "/#api-integration");
  await expect(page.locator(".topbar-label")).toHaveText("Operations");
  await expect(page.getByRole("heading", { name: "API Integrations", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "PersistGuard API", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "API platforms", exact: true })).toBeVisible();
  await expect(page.getByText("Your PersistGuard account already provides access to your workspace.", { exact: false })).toBeVisible();
  await expect(page.getByRole("link", { name: "API Integrations", exact: true })).toHaveAttribute("aria-current", "page");
  await page.screenshot({ path: test.info().outputPath("external-integrations.png"), fullPage: true });
});

for (const role of ["admin", "analyst", "viewer"] as const) {
  test(`${role} has role-scoped API Integration navigation and direct-link access`, async ({ page }) => {
    if (role === "viewer") await page.setViewportSize({ width: 390, height: 844 });
    await connect(page, role, "/#api-integration");
    if (role === "admin") {
      await expect(page.getByRole("link", { name: "API Integrations", exact: true })).toBeVisible();
      await expect(page.getByRole("heading", { name: "API Integrations", exact: true })).toBeVisible();
    } else {
      await expect(page.getByRole("link", { name: "API Integrations", exact: true })).toHaveCount(0);
      await expect(page.getByRole("heading", { name: "Access denied", exact: true })).toBeVisible();
      await expect(page.getByText("API Integrations are available to administrators only.", { exact: true })).toBeVisible();
      await expect(page.getByRole("heading", { name: "API platforms", exact: true })).toHaveCount(0);
      await expect(page.getByRole("heading", { name: "VirusTotal", exact: true })).toHaveCount(0);
    }
  });
}

test("API Integrations remain hidden for Analyst and Viewer even after direct hash navigation", async ({ page }) => {
  for (const role of ["analyst", "viewer"] as const) {
    await connect(page, role, "/#cases");
    await page.evaluate(() => { window.location.hash = "#api-integration"; });
    await expect(page.getByRole("heading", { name: "Access denied", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "API Integrations", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "API platforms", exact: true })).toHaveCount(0);
    await page.getByRole("button", { name: "User menu", exact: true }).click();
    await page.getByRole("button", { name: "Log out", exact: true }).click();
  }
});

test("wrong credentials show a generic error and repeated submits produce one login", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Username", { exact: true }).fill("unknown-user");
  await page.getByLabel("Password", { exact: true }).fill("do-not-echo-this-password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("Username or password is incorrect.");
  await expect(page.getByLabel("Password", { exact: true })).toHaveValue("");
  await expect(page.getByText("do-not-echo-this-password")).toHaveCount(0);
  let release!: () => void; const pending = new Promise<void>(resolve => { release = resolve; });
  let submissions = 0;
  await page.route("**/pg-api/auth/login", async route => { submissions++; await pending; await route.continue(); });
  await page.getByLabel("Username", { exact: true }).fill("viewer-deadbeef");
  await page.getByLabel("Password", { exact: true }).fill("Fixture-signin-only-2026!");
  await page.locator("form").evaluate(form => {
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
  await expect(page.getByRole("button", { name: "Signing in…", exact: true })).toBeDisabled();
  await expect.poll(() => submissions).toBe(1); release();
  await expect(page.getByText("Signed-in workspace", { exact: true })).toBeVisible();
  expect(submissions).toBe(1);
});

test("an unavailable session service offers retry without showing tenant data", async ({ page }) => {
  await page.route("**/pg-api/auth/session", route => route.fulfill({ status: 503, json: { detail: "Sign-in service is unavailable." } }), { times: 1 });
  await page.goto("/#tenant");
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("Sign-in service is unavailable.");
  await expect(page.locator(".sidebar")).toHaveCount(0);
  await page.getByRole("button", { name: "Retry session check", exact: true }).click();
  await expect(page.getByLabel("Username", { exact: true })).toBeVisible();
  await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
});
