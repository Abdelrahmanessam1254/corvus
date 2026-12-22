// Relative times and day counts for the console. Takes the locale and the current time as arguments.
// No imports, so the Node tests in web/tests can load this file directly.
export function relTime(iso: string | undefined, locale: string, now: number): string {
  if (!iso) return "–";
  const timestamp = Date.parse(iso);
  if (Number.isNaN(timestamp)) return "–";
  const diff = (now - timestamp) / 1000;
  const rtf = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
  const abs = Math.abs(diff);
  const sign = diff > 0 ? -1 : 1;
  if (abs < 45) return rtf.format(0, "second");
  if (abs < 3600) {
    const minutes = Math.round(abs / 60);
    if (minutes < 60) return rtf.format(sign * minutes, "minute");
  }
  if (abs < 86400) {
    const hours = Math.round(abs / 3600);
    if (hours < 24) return rtf.format(sign * hours, "hour");
  }
  if (abs < 86400 * 30) return rtf.format(sign * Math.round(abs / 86400), "day");
  return new Date(timestamp).toLocaleDateString(locale);
}

export function daysUntil(iso: string | undefined, now = Date.now()): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : Math.floor((t - now) / 86400000);
}

/** HH:MM(:SS) in 24h, independent of locale quirks (ko-KR renders "13시 3분"). */
export function fmtClock(ms: number, seconds = true): string {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}${seconds ? ":" + p(d.getSeconds()) : ""}`;
}

/** Date and time in the medium style of a locale; a number is epoch milliseconds. "–" when missing or unparseable. */
export function fmtDateTime(t: string | number | undefined, locale: string): string {
  if (t == null || t === "") return "–";
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) return "–";
  return d.toLocaleString(locale, { dateStyle: "medium", timeStyle: "medium" });
}
