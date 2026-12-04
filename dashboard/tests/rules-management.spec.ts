import { expect, test, type Page } from "@playwright/test";
import { connect } from "./fixtures/connect";

const ruleId = "a42c9e71-29e1-4a10-ae81-98c9c6a10001";
const base = "/pg-api/detection-rules";

type Rule = {
  id: string; revision: number; name: string; source: "services"; field: "command";
  pattern: string; score: number; enabled: boolean; tested: boolean;
  draft_version: number; published_version: number | null;
};

async function stubRules(page: Page, initial?: Rule) {
  let current = initial ?? null;
  await page.route("**/pg-api/detection-rules**", async route => {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();
    const path = url.pathname;
    const send = (status: number, body: unknown) => route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
    if (method === "GET" && path === base) return send(200, { can_manage: true, rules: current ? [current] : [] });
    if (method === "POST" && path === `${base}/test`) return send(200, { matched_indices: [0] });
    if (method === "POST" && path === base) {
      const body = request.postDataJSON();
      current = { ...body, id: ruleId, revision: 1, enabled: false, tested: true, draft_version: 1, published_version: null };
      return send(201, current);
    }
    if (method === "PUT" && path === `${base}/${ruleId}`) {
      const body = request.postDataJSON();
      current = { ...current!, ...body, revision: current!.revision + 1, draft_version: current!.draft_version + 1, tested: true };
      return send(200, current);
    }
    if (method === "POST" && path === `${base}/${ruleId}/test`) return send(200, { rule: current, matched_indices: [0] });
    if (method === "PUT" && path === `${base}/${ruleId}/activation`) {
      const body = request.postDataJSON();
      current = { ...current!, revision: current!.revision + 1, enabled: body.enabled, published_version: body.enabled ? current!.draft_version : current!.published_version };
      return send(200, current);
    }
    if (method === "DELETE" && path === `${base}/${ruleId}`) {
      current = null;
      return send(200, { deleted: true });
    }
    return route.continue();
  });
}

test("New Rule requires a passing preview before saving", async ({ page }) => {
  await stubRules(page);
  await connect(page, "admin");
  await page.getByRole("link", { name: "Rules and Detection", exact: true }).click();
  await page.getByRole("button", { name: "New rule", exact: true }).click();

  const editor = page.getByRole("dialog", { name: "New rule" });
  await expect(editor).toBeVisible();
  await editor.getByLabel("Rule name").fill("Previewed service rule");
  await editor.getByLabel("Contains text").fill("fixture-agent.exe");
  await expect(editor.getByRole("button", { name: "Save draft", exact: true })).toBeDisabled();

  await editor.getByRole("button", { name: "Test Rule", exact: true }).click();
  await expect(editor.getByText(/1 of 2 samples matched/)).toBeVisible();
  await expect(editor.getByRole("button", { name: "Save draft", exact: true })).toBeEnabled();

  await editor.getByRole("button", { name: "Save draft", exact: true }).click();
  await expect(editor).toHaveCount(0);
  await expect(page.getByRole("row").filter({ hasText: "Previewed service rule" })).toBeVisible();
  await expect(page.getByText("Rule draft saved and tested.", { exact: true })).toBeVisible();
});

test("admin can enable, disable, and delete a custom rule with explicit confirmations", async ({ page }) => {
  await stubRules(page, { id: ruleId, revision: 1, name: "Lifecycle rule", source: "services", field: "command", pattern: "fixture-agent.exe", score: 40, enabled: false, tested: true, draft_version: 1, published_version: null });
  await connect(page, "admin");
  await page.getByRole("link", { name: "Rules and Detection", exact: true }).click();
  const row = page.getByRole("row").filter({ hasText: "Lifecycle rule" });

  await row.getByRole("button", { name: "Enable Lifecycle rule", exact: true }).click();
  const enableDialog = page.getByRole("dialog", { name: "Enable rule" });
  await expect(enableDialog).toBeVisible();
  await enableDialog.getByRole("button", { name: "Confirm enable", exact: true }).click();
  await expect(row.getByText("Active v1", { exact: true })).toBeVisible();
  await expect(row.getByRole("button", { name: "Delete Lifecycle rule", exact: true })).toBeDisabled();

  await row.getByRole("button", { name: "Disable Lifecycle rule", exact: true }).click();
  const disableDialog = page.getByRole("dialog", { name: "Disable rule" });
  await expect(disableDialog).toBeVisible();
  await disableDialog.getByRole("button", { name: "Confirm disable", exact: true }).click();
  await expect(row.getByText("Disabled", { exact: true })).toBeVisible();

  await row.getByRole("button", { name: "Delete Lifecycle rule", exact: true }).click();
  const deleteDialog = page.getByRole("dialog", { name: "Delete rule" });
  await expect(deleteDialog).toBeVisible();
  await deleteDialog.getByRole("button", { name: "Delete permanently", exact: true }).click();
  await expect(row).toHaveCount(0);
  await expect(page.getByText("Rule deleted.", { exact: true })).toBeVisible();
});

for (const role of ["analyst", "viewer"] as const) {
  test(`${role} cannot create or manage custom rules`, async ({ page }) => {
    await connect(page, role);
    await page.getByRole("link", { name: "Rules and Detection", exact: true }).click();
    await expect(page.getByRole("button", { name: "New rule", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^(Enable|Disable|Edit|Delete) / })).toHaveCount(0);
  });
}


test("Edit Rule opens the modal and requires a fresh test before saving changes", async ({ page }) => {
  await stubRules(page, { id: ruleId, revision: 3, name: "Editable service rule", source: "services", field: "command", pattern: "old-agent.exe", score: 30, enabled: false, tested: true, draft_version: 2, published_version: 1 });
  await connect(page, "admin");
  await page.getByRole("link", { name: "Rules and Detection", exact: true }).click();
  const row = page.getByRole("row").filter({ hasText: "Editable service rule" });
  await row.getByRole("button", { name: "Edit Editable service rule", exact: true }).click();

  const editor = page.getByRole("dialog", { name: "Edit rule" });
  await expect(editor).toBeVisible();
  await expect(editor.getByLabel("Contains text")).toHaveValue("old-agent.exe");
  await editor.getByLabel("Contains text").fill("updated-agent.exe");
  await expect(editor.getByRole("button", { name: "Save draft", exact: true })).toBeDisabled();
  await editor.getByRole("button", { name: "Test Rule", exact: true }).click();
  await expect(editor.getByText(/1 of 2 samples matched/)).toBeVisible();
  await editor.getByRole("button", { name: "Save draft", exact: true }).click();

  await expect(editor).toHaveCount(0);
  await expect(row.getByText("updated-agent.exe", { exact: true })).toBeVisible();
  await expect(page.getByText("Rule draft saved and tested.", { exact: true })).toBeVisible();
});
