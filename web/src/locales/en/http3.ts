import type { Http3Key } from "../http3.i18n";

export const http3Strings: Record<Http3Key, string> = {
  http3Desc: "Also serve HTTPS as HTTP/3 over QUIC (UDP 443). UDP port 443 must be published in Docker and open in the firewall.",
  http3Off: "HTTP/3 is turned off for this gateway (CORVUS_HTTP3=off). This host is served over TCP only.",
};
