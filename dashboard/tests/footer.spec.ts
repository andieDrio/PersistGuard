import { expect, test, type Page } from "@playwright/test";
import { connect } from "./fixtures/connect";

async function footerBounds(page: Page) {
  const footer = page.getByRole("contentinfo", { name: "PersistGuard footer" });
  const scrollArea = page.viewportSize()!.width > 680 ? page.locator(".workspace > main") : page.getByRole("region", { name: "PersistGuard workspace" });
  const [bounds, scrollBounds, viewport] = await Promise.all([
    footer.boundingBox(),
    scrollArea.boundingBox(),
    page.evaluate(() => ({ width: innerWidth, height: innerHeight, scrollY })),
  ]);
  expect(bounds).not.toBeNull();
  expect(scrollBounds).not.toBeNull();
  expect(bounds!.x).toBeCloseTo(0, 0);
  expect(bounds!.width).toBeCloseTo(viewport.width, 0);
  expect(bounds!.y + bounds!.height).toBeCloseTo(viewport.height, 0);
  expect(scrollBounds!.y + scrollBounds!.height).toBeCloseTo(bounds!.y, 0);
  expect(viewport.scrollY).toBe(0);
  return bounds;
}

test("admin can reach the last sidebar link on a short desktop", async ({ page }) => {
  await page.setViewportSize({ width: 1366, height: 540 });
  await connect(page, "admin");
  const sidebar = page.locator(".sidebar");
  const links = sidebar.locator(".side-body");
  const integration = page.getByRole("link", { name: "API Integrations", exact: true });
  await expect(integration).toBeAttached();
  await links.hover();
  await page.mouse.wheel(0, 500);
  await expect.poll(() => links.evaluate(el => el.scrollTop)).toBeGreaterThan(0);
  await expect(integration).toBeInViewport({ ratio: 1 });
  await integration.click();
  await expect(page.getByRole("heading", { name: "API Integrations", exact: true })).toBeVisible();
  await expect(page.locator(".topbar-label")).toHaveText(/^Operations$/);
  await expect(page.locator(".topbar").getByRole("button", { name: "Connect API", exact: true })).toHaveCount(0);
  expect((await sidebar.boundingBox())?.y).toBeCloseTo(0, 0);
  await footerBounds(page);
});

for (const [name, viewport] of [
  ["desktop", { width: 1366, height: 768 }],
  ["mobile", { width: 390, height: 844 }],
] as const) {
  test(`footer stays below the ${name} scrollbar at the end of Scan history`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await page.route("**/pg-api/scan-jobs?*", route => route.fulfill({ json: Array.from({ length: 30 }, (_, index) => ({
      id: index === 0 ? "9d0be757-f8b9-4cbe-856e-dff4ba0c4e95" : `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`,
      endpoint_id: "bca1da67-0a54-48e8-b857-f037a467cf41", status: "partial", scan_type: "persistence_full_scan", created_at: "2026-01-01T00:00:00Z",
    })) }));
    await connect(page, "admin");
    const footer = page.getByRole("contentinfo", { name: "PersistGuard footer" });
    const navigation = page.locator(".topbar");
    await expect(page.getByRole("heading", { name: "Dashboard", exact: true })).toBeVisible();
    await expect(navigation.locator(".topbar-label")).toHaveText(/^Operations$/);
    await expect(footer.getByText("Cybersecurity is everyone Responsibility")).toBeVisible();
    await expect(footer.getByText(/^Powered by: apm @ \d{4}$/)).toBeVisible();
    const shortPageFooter = await footerBounds(page);

    await page.getByRole("link", { name: "Scan history", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Scan history", exact: true })).toBeVisible();
    await expect(navigation.locator(".topbar-label")).toHaveText(/^Operations$/);
    await expect(page.locator("tbody tr")).toHaveCount(7);
    const scrollArea = page.viewportSize()!.width > 680 ? page.locator(".workspace > main") : page.getByRole("region", { name: "PersistGuard workspace" });
    await scrollArea.press("Home");
    await expect.poll(() => scrollArea.evaluate(el => el.scrollTop)).toBe(0);
    expect(await scrollArea.evaluate(el => el.scrollHeight - el.clientHeight)).toBeGreaterThan(0);
    await scrollArea.press("End");
    await expect.poll(() => scrollArea.evaluate(el =>
      Math.abs(el.scrollHeight - el.clientHeight - el.scrollTop),
    )).toBeLessThanOrEqual(1);
    expect(await footerBounds(page)).toEqual(shortPageFooter);

    const sidebar = await page.locator(".sidebar").boundingBox();
    const topbar = await page.locator(".topbar").boundingBox();
    expect(sidebar?.y).toBeCloseTo(0, 0);
    expect(topbar?.y).toBeCloseTo(name === "mobile" ? sidebar!.height : 0, 0);
  });
}
