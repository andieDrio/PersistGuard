import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";

test("dashboard shows top open cases and top hosts beneath metric cards", async ({ page }) => {
  await connect(page, "analyst", "/#dashboard");

  await page.route("**/pg-api/workspace?*", async route => {
    const url = new URL(route.request().url());
    if (url.searchParams.get("section") !== "dashboard") return route.continue();
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        tenant: { name: "Regression Tenant", count: 1 },
        can_manage: true,
        platform_admin: false,
        endpoint_counts: { total: 12, new_installed: 2, connected: 9, disconnected: 3 },
        os_counts: { windows: 8, macos: 1, linux: 1, server: 1, android: 1, ios: 0 },
        alert_counts: { new: 4, in_progress: 2, resolved: 8 },
        indicator_count: 6,
        case_counts: { new: 2, in_progress: 1, resolved: 3 },
        recent_activity: [],
        activity_timezone: "Asia/Manila",
        top_open_cases: [
          { id: "case-1", title: "Suspicious PowerShell execution", status: "new", created_at: "2026-12-02T02:00:00Z", issue_count: 3, score: 89, severity: "high", hostname: "OG8-ASR-LAPTOP" }
        ],
        top_hosts: [
          { hostname: "OG8-ASR-LAPTOP", cases: 5, open_cases: 3, resolved_cases: 2 }
        ]
      })
    });
  });

  await page.reload();
  await expect(page.getByRole("heading", { name: "Top Open Cases (Top 10)" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Top Hosts (Top 10) | Last 30 days" })).toBeVisible();
  await expect(page.getByText("Suspicious PowerShell execution")).toBeVisible();
  await expect(page.getByRole("cell", { name: "OG8-ASR-LAPTOP", exact: true })).toBeVisible();
  await expect(page.getByText("89", { exact: true })).toBeVisible();
});

test("dashboard omits the Recent Activity panel", async ({ page }) => {
  await connect(page, "analyst", "/#dashboard");
  await page.route("**/pg-api/workspace?*", async route => {
    const url = new URL(route.request().url());
    if (url.searchParams.get("section") !== "dashboard") return route.continue();
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      tenant: { name: "Regression Tenant", count: 1 }, can_manage: true,
      recent_activity: [{ id: "activity-1", kind: "alert", title: "Recent alert fixture", tenant: "Regression Tenant", occurred_at: "2026-12-03T01:00:00Z", href: "#alerts", severity: "high" }],
      activity_timezone: "Asia/Manila"
    }) });
  });
  await page.reload();
  await expect(page.getByText("Recent alert fixture", { exact: true })).toHaveCount(0);
});
