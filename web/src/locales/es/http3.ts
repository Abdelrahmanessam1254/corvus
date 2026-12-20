import type { Http3Key } from "../http3.i18n";

export const http3Strings: Record<Http3Key, string> = {
  http3Desc: "Servir también HTTPS como HTTP/3 sobre QUIC (UDP 443). El puerto UDP 443 debe publicarse en Docker y estar abierto en el cortafuegos.",
  http3Off: "HTTP/3 está desactivado en esta pasarela (CORVUS_HTTP3=off). Este host solo responde por TCP.",
};
