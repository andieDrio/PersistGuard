import { expect, test } from "@playwright/test";

test("global toasts coalesce duplicate notices and auto-dismiss after five seconds", async ({ page }) => {
  await page.goto("/");
  await page.clock.install();
  await page.evaluate(() => {
    for (let index = 0; index < 2; index += 1) {
      window.dispatchEvent(new CustomEvent("pg-toast", {
        detail: { message: "Duplicate toast regression", kind: "success" },
      }));
    }
  });

  const toast = page.getByRole("status").filter({ hasText: "Duplicate toast regression" });
  await expect(toast).toHaveCount(1);
  await expect(toast).toBeVisible();
  await page.clock.fastForward(5000);
  await expect(toast).toHaveCount(0);
});