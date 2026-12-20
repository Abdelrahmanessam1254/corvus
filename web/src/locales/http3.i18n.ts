// HTTP/3 (QUIC) per proxy host — Korean source strings + translations.
export const koHttp3 = {
  http3Desc: "HTTPS를 QUIC(UDP 443) 위의 HTTP/3로도 제공합니다. Docker에서 UDP 443 포트를 게시하고 방화벽에서 열어야 합니다.",
  http3Off: "이 게이트웨이는 HTTP/3가 꺼져 있습니다(CORVUS_HTTP3=off). 이 호스트도 TCP로만 응답합니다.",
} as const;

export type Http3Key = keyof typeof koHttp3;
