"use client";

import { useEffect } from "react";

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  useEffect(() => {
    // PersistGuard uses its original light appearance consistently across all routes.
    document.documentElement.dataset.theme = "light";
    window.localStorage.removeItem("persistguard.theme");
  }, []);

  return <>{children}</>;
}
