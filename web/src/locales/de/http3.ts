import type { Http3Key } from "../http3.i18n";

export const http3Strings: Record<Http3Key, string> = {
  http3Desc: "HTTPS zusätzlich als HTTP/3 über QUIC (UDP 443) anbieten. UDP-Port 443 muss in Docker veröffentlicht und in der Firewall offen sein.",
  http3Off: "HTTP/3 ist für dieses Gateway ausgeschaltet (CORVUS_HTTP3=off). Dieser Host antwortet nur über TCP.",
};
