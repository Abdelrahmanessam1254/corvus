import type { Http3Key } from "../http3.i18n";

export const http3Strings: Record<Http3Key, string> = {
  http3Desc: "Отдавать HTTPS также по HTTP/3 поверх QUIC (UDP 443). UDP-порт 443 должен быть опубликован в Docker и открыт в межсетевом экране.",
  http3Off: "HTTP/3 выключен для этого шлюза (CORVUS_HTTP3=off). Этот хост отвечает только по TCP.",
};
