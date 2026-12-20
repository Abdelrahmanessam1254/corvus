import type { LimitsKey } from "../limits.i18n";

export const limitsStrings: Record<LimitsKey, string> = {
  maxUpload: "Maximale uploadgrootte",
  maxUploadHint: "Leeg: standaard 100 MB. 0: onbeperkt.",
  upstreamTimeout: "Upstream-time-out",
  upstreamTimeoutHint: "Hoelang er wordt gewacht tot de backend antwoordt of het verzoek accepteert. Leeg: standaard (60 s, WebSocket 1 h).",
  gzip: "Compressie",
  gzipDesc: "Tekstantwoorden (HTML, CSS, JS, JSON, …) comprimeren met gzip, of met Brotli of Zstandard als de gateway ze aanbiedt (CORVUS_COMPRESSION) en de browser ze ondersteunt.",
};
