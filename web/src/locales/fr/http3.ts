import type { Http3Key } from "../http3.i18n";

export const http3Strings: Record<Http3Key, string> = {
  http3Desc: "Servir aussi HTTPS en HTTP/3 sur QUIC (UDP 443). Le port UDP 443 doit être publié dans Docker et ouvert dans le pare-feu.",
  http3Off: "HTTP/3 est désactivé sur cette passerelle (CORVUS_HTTP3=off). Cet hôte ne répond qu’en TCP.",
};
