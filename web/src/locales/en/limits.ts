import type { LimitsKey } from "../limits.i18n";

export const limitsStrings: Record<LimitsKey, string> = {
  maxUpload: "Maximum upload size",
  maxUploadHint: "Empty: default 100 MB. 0: unlimited.",
  upstreamTimeout: "Upstream timeout",
  upstreamTimeoutHint: "How long to wait for the backend to answer or accept the request. Empty: default (60 s, WebSocket 1 h).",
  gzip: "Compression",
  gzipDesc: "Compress text responses (HTML, CSS, JS, JSON, …) with gzip, or with Brotli or Zstandard when the gateway offers them (CORVUS_COMPRESSION) and the browser supports them.",
};
