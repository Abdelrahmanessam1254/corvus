import type { Http3Key } from "../http3.i18n";

export const http3Strings: Record<Http3Key, string> = {
  http3Desc: "同时通过 QUIC(UDP 443)以 HTTP/3 提供 HTTPS。需要在 Docker 中发布 UDP 443 端口并在防火墙中放行。",
  http3Off: "此网关已关闭 HTTP/3(CORVUS_HTTP3=off)。此主机仅通过 TCP 响应。",
};
