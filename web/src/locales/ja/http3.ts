import type { Http3Key } from "../http3.i18n";

export const http3Strings: Record<Http3Key, string> = {
  http3Desc: "HTTPS を QUIC(UDP 443)上の HTTP/3 でも提供します。Docker で UDP 443 番ポートを公開し、ファイアウォールで開けてください。",
  http3Off: "このゲートウェイでは HTTP/3 がオフです(CORVUS_HTTP3=off)。このホストも TCP でのみ応答します。",
};
