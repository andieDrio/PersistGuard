const DASHBOARD_DIST_DIRS = Object.freeze({
  "manual-fixture": ".next-3426",
  "stageb-candidate": ".next-3432",
});

export function resolveDashboardDistDir(instance) {
  if (instance === undefined || instance === "") return ".next";
  const directory = DASHBOARD_DIST_DIRS[instance];
  if (!directory) {
    throw new Error(`Unsupported dashboard instance: ${instance}`);
  }
  return directory;
}
