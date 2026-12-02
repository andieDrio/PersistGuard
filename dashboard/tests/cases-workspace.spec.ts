import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("analyst can create a case, open its details, and navigate Issues and Executions", async ({ page }) => {
  await connect(page, "analyst", "/#alerts");
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Cases", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Create case", exact: true }).click();
  const create = page.getByRole("dialog");
  await create.getByLabel("Case Name").fill("IOC investigation 185.199.108.153");
  await create.getByRole("button", { name: "Create case", exact: true }).click();
  const caseLink = page.locator(".case-open-link");
  await expect(caseLink).toBeVisible();
  await caseLink.click();
  const detail = page.getByRole("dialog", { name: /IOC investigation 185\.199\.108\.153/ });
  await expect(detail.getByText("Case Description", { exact: true })).toBeVisible();
  await expect(detail.getByText("Creation Date", { exact: true })).toBeVisible();
  await detail.getByRole("button", { name: /Issues & Insights/ }).click();
  await expect(detail.getByRole("heading", { name: "Issues & linked evidence" })).toBeVisible();
  await detail.getByRole("button", { name: /Executions/ }).click();
  await expect(detail.getByRole("heading", { name: "Executions", exact: true })).toBeVisible();
  await expect(detail.getByText("No scan executions are linked through case evidence.", { exact: true })).toBeVisible();
});