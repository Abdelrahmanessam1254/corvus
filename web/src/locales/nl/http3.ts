import type { Http3Key } from "../http3.i18n";

export const http3Strings: Record<Http3Key, string> = {
  http3Desc: "HTTPS ook als HTTP/3 via QUIC (UDP 443) aanbieden. UDP-poort 443 moet in Docker gepubliceerd en in de firewall open zijn.",
  http3Off: "HTTP/3 staat uit voor deze gateway (CORVUS_HTTP3=off). Deze host antwoordt alleen via TCP.",
};
