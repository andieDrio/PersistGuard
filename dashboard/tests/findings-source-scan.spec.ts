import { expect, test } from "@playwright/test";
import { connect } from "./fixtures/connect";
const scanId = "9d0be757-f8b9-4cbe-856e-dff4ba0c4e95";
test("analyst opens exact source evidence from an automatic alert outside loaded scan history", async ({ page }) => {
  await connect(page,"analyst","/#alerts");
  await page.getByRole("searchbox",{name:"Search alerts by Alert ID or endpoint"}).fill("Regression");
  await page.getByLabel("Alert severity").selectOption("high");
  await page.getByRole("button",{name:"View evidence",exact:true}).click();
  const evidence=page.getByRole("dialog",{name:"Alert evidence"});
  const service=evidence.getByRole("article").filter({hasText:"Fixture service finding"});
  await service.getByRole("link",{name:"Open source scan",exact:true}).press("Enter");
  const details=page.getByRole("complementary",{name:"Scan details"});
  await expect(page.getByRole("heading",{name:"Source scan",exact:true})).toBeFocused();
  await expect(details.getByText("Fixture service finding",{exact:true})).toBeVisible();
  await expect(details.getByText("Fixture task finding",{exact:true})).toHaveCount(0);
  await expect(details.getByRole("button",{name:"Attach to case"})).toHaveCount(0);
  await page.getByRole("link",{name:"Back to Alert Detection"}).click();
  await expect(page.getByRole("heading",{name:"Alert Detection",exact:true})).toBeVisible();
  await expect(page.getByRole("searchbox",{name:"Search alerts by Alert ID or endpoint"})).toHaveValue("Regression");
  await expect(page.getByLabel("Alert severity")).toHaveValue("high");
});
test("viewer can follow a deep link and receives an honest unavailable state",async({page})=>{
  await connect(page,"viewer",`/#scan-history?scan=${scanId}&source=services&artifact=0`);
  const details=page.getByRole("complementary",{name:"Scan details"});
  await expect(details.getByText("Fixture service finding",{exact:true})).toBeVisible();
  await expect(details.getByRole("button",{name:"Attach to case"})).toHaveCount(0);
  await page.evaluate(()=>{window.location.hash="#scan-history?scan=00000000-0000-0000-0000-000000000099&source=services&artifact=0";});
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("This endpoint, scan, or assessment is unavailable.");
});
