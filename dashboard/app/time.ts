export const PH_TIME_ZONE = "Asia/Manila";

// PST means Philippine Standard Time here, never America/Los_Angeles.
export function pstFormatter(_locale?: string, options: Intl.DateTimeFormatOptions = {}) {
  const formatter = new Intl.DateTimeFormat("en-PH", { ...options, timeZone: PH_TIME_ZONE, timeZoneName: undefined });
  return { format: (value: Date | number) => `${formatter.format(value)} PST` };
}

export const philippineTime = (value: string) => pstFormatter(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
