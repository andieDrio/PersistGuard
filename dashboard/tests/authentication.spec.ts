import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("THEME01 workspace enforces the original light theme and exposes no theme switcher", async ({ page }) => {
  await page.addInitScript(() => window.localStorage.setItem("persistguard.theme", "dark"));
  await page.goto("/");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.getByRole("button", { name: /mode/i })).toHaveCount(0);
});

test("AUTHGUI01 Super Admin opens tenant data with no external API keys", async ({ page }) => {
  await connect(page,"platform","/#tenant");
  await expect(page.getByRole("button",{name:"Create tenant",exact:true})).toBeVisible();
  await expect(page.getByLabel("Current tenant")).toBeEnabled();
  await expect(page.getByText("Super Admin",{exact:true})).toBeVisible();
  await page.getByRole("link",{name:"Dashboard",exact:true}).click();
  await expect(page.getByText("Platform overview · All authorized companies",{exact:true})).toBeVisible();
  await page.getByRole("link",{name:"API Integrations",exact:true}).click();
  await expect(page.getByText("Not configured",{exact:true})).toBeVisible();
  await expect(page.getByRole("button",{name:"Connect API",exact:true})).toHaveCount(0);
});

test("AUTHGUI02 persistent cookie is HttpOnly; passwords and tokens never enter browser storage", async ({ page, context }) => {
  await connect(page,"admin");
  const cookie=(await context.cookies()).find(cookie=>cookie.name==="pg_browser_session")!;
  expect(cookie.httpOnly).toBe(true); expect(cookie.sameSite).toBe("Strict");
  expect(cookie.expires).toBeGreaterThan(Date.now()/1000+27000);
  expect(await page.evaluate(()=>document.cookie)).not.toContain("pg_browser_session");
  const stored=await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]));
  expect(stored).not.toContain(cookie.value); expect(stored).not.toContain("Fixture-signin-only-2026!");
  await page.reload(); await expect(page.getByText("Signed-in workspace",{exact:true})).toBeVisible();
});

test("AUTHGUI03 logout in one tab clears protected content in another tab", async ({ page, context }) => {
  await connect(page,"admin","/#alerts");
  const other=await context.newPage(); await other.goto("/#alerts");
  await expect(other.getByRole("button",{name:"View evidence",exact:true})).toBeVisible();
  await page.getByRole("button",{name:"User menu",exact:true}).click();
  await page.getByRole("button",{name:"Log out",exact:true}).click();
  for(const tab of [page,other]){
    await expect(tab.getByRole("heading",{name:"Sign in to PersistGuard",exact:true})).toBeVisible();
    await expect(tab.getByRole("button",{name:"View evidence",exact:true})).toHaveCount(0);
  }
});

test("AUTHGUI04 missing session cookies return to sign-in before a deep link reveals data", async ({ page, context }) => {
  await connect(page,"viewer","/#alerts"); await context.clearCookies();
  await page.reload();
  await expect(page.getByRole("heading",{name:"Sign in to PersistGuard",exact:true})).toBeVisible();
  await expect(page.getByRole("button",{name:"View evidence",exact:true})).toHaveCount(0);
  await expect(page.getByRole("status",{name:"Tenant-wide historical suppression total"})).toHaveCount(0);
});

test("AUTHGUI05 a revoked account session fails closed on restoration", async ({ page }) => {
  await connect(page,"admin");
  await page.route("**/pg-api/auth/session",route=>route.fulfill({status:403,json:{detail:"No active local account"}}));
  await page.reload();
  await expect(page.getByRole("heading",{name:"Sign in to PersistGuard",exact:true})).toBeVisible();
  await expect(page.locator(".sidebar")).toHaveCount(0);
});

test("AUTHGUI06 late old-session reads cannot populate a newly signed-in account", async ({ page }) => {
  await connect(page,"platform","/#alerts");
  let release!:()=>void, started!:()=>void;
  const pending=new Promise<void>(resolve=>{release=resolve;});
  const ready=new Promise<void>(resolve=>{started=resolve;});
  await page.route("**/pg-api/alerts?*",async route=>{started();await pending;await route.fulfill({json:{suppressed_total:999,alerts:[],counts:{},total:0,page_size:25}}).catch(()=>{});},{times:1});
  await page.getByRole("button",{name:"Refresh alerts",exact:true}).click();await ready;
  const aborted=page.waitForEvent("requestfailed",request=>request.url().includes("/pg-api/alerts?"));
  await page.getByRole("button",{name:"User menu",exact:true}).click();
  await page.getByRole("button",{name:"Log out",exact:true}).click();await aborted;
  await expect(page.getByRole("heading",{name:"Sign in to PersistGuard",exact:true})).toBeVisible();
  release();
  await connect(page,"viewer","/#alerts");
  await expect(page.locator(".suppression-summary")).toHaveCount(0);
  await page.getByRole("button", { name: "View evidence", exact: true }).click();
  await page.getByText("Suppressed evidence history", { exact: true }).click();
  await expect(page.getByRole("region", { name: "Suppressed observations", exact: true })).toContainText("of 26 observations");
  await expect(page.getByText("999",{exact:true})).toHaveCount(0);
  await expect(page.getByLabel("Current tenant")).toBeDisabled();
});

test("AUTHGUI07 network failure during logout is retryable and does not claim success", async ({ page }) => {
  await connect(page,"viewer");
  await page.route("**/pg-api/auth/logout",route=>route.abort(),{times:1});
  await page.getByRole("button",{name:"User menu",exact:true}).click();
  await page.getByRole("button",{name:"Log out",exact:true}).click();
  await expect(page.getByRole("button",{name:"Retry sign out",exact:true})).toBeVisible();
  await expect(page.locator(".sidebar")).toHaveCount(0);
  await page.getByRole("button",{name:"Retry sign out",exact:true}).click();
  await expect(page.getByRole("heading",{name:"Sign in to PersistGuard",exact:true})).toBeVisible();
  await page.reload();await expect(page.getByRole("button",{name:"Sign in",exact:true})).toBeVisible();
});

test("AUTHGUI08 sign-in keyboard flow, narrow screen, and locked footer remain usable", async ({ page }) => {
  await page.setViewportSize({width:390,height:844});await page.goto("/");
  await expect(page.getByLabel("Username",{exact:true})).toBeFocused();
  await page.getByLabel("Username",{exact:true}).fill("viewer-deadbeef");
  await page.keyboard.press("Tab");await expect(page.getByLabel("Password",{exact:true})).toBeFocused();
  await page.keyboard.type("Fixture-signin-only-2026!");await page.keyboard.press("Enter");
  await expect(page.getByText("Signed-in workspace",{exact:true})).toBeVisible();
  await expect(page.getByRole("contentinfo",{name:"PersistGuard footer"})).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.screenshot({path:test.info().outputPath("signed-in-mobile.png"),fullPage:true});
});

test("AUTHGUI09 username and password form uses password-manager semantics without email login", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByLabel("Username",{exact:true})).toHaveAttribute("autocomplete","username");
  await expect(page.getByLabel("Password",{exact:true})).toHaveAttribute("autocomplete","current-password");
  await expect(page.getByLabel("Email",{exact:true})).toHaveCount(0);
  await expect(page.getByRole("button",{name:"Connect API",exact:true})).toHaveCount(0);
  await page.screenshot({path:test.info().outputPath("sign-in-desktop.png"),fullPage:true});
});

test("AUTHGUI10 cookie mutations include CSRF and the selected tenant is still server verified", async ({ page }) => {
  await connect(page,"admin","/#alerts");
  await page.getByLabel("Alert status for Regression fixture",{exact:true}).selectOption("resolved");
  const resolution=page.getByRole("dialog",{name:"Resolve alert"});
  await resolution.getByLabel("Resolution comment").fill("Authenticated analyst verified remediation.");
  const request=page.waitForRequest(request=>request.url().includes("/pg-api/alerts/")&&request.method()==="PATCH");
  await resolution.getByRole("button",{name:"Confirm resolution"}).click();
  const sent=await request;expect(sent.headers()["x-csrf-token"]).toBeTruthy();expect(sent.headers().authorization).toBeUndefined();
  await expect(page.getByRole("status").filter({hasText:"Alert resolved. Resolution comment and analyst recorded."})).toBeVisible();
  const response=await page.request.get("/pg-api/session",{headers:{"X-PersistGuard-Tenant":"a5366cf5-8242-4fd9-9a5e-cb7d7f018580"}});
  expect(response.status()).toBe(403);
});

test("AUTHGUI11 browser API session survives React Strict Mode effect replay", async ({ page }) => {
  const sessionRequest = page.waitForRequest(request => request.url().includes("/pg-api/session"));
  await connect(page, "platform", "/#dashboard");
  await sessionRequest;
  await expect(page.getByText("Browser session ended", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry workspace", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Dashboard", exact: true })).toBeVisible();
});
