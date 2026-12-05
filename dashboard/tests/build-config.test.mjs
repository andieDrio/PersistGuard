import test from "node:test";
import assert from "node:assert/strict";
import { resolveDashboardDistDir } from "../build-config.mjs";

test("uses isolated build output for the manual fixture dashboard", () => {
  assert.equal(resolveDashboardDistDir("manual-fixture"), ".next-3426");
});

test("uses isolated build output for the Stage B candidate dashboard", () => {
  assert.equal(resolveDashboardDistDir("stageb-candidate"), ".next-3432");
});

test("keeps the default Next.js build directory for ordinary test runs", () => {
  assert.equal(resolveDashboardDistDir(undefined), ".next");
});

test("rejects unknown dashboard instance names", () => {
  assert.throws(() => resolveDashboardDistDir("production"), /Unsupported dashboard instance/);
});
