import type { NetworkSettings } from "../api";

/**
 * The notice under the HTTP/3 switch of a proxy host: the gateway was started with
 * CORVUS_HTTP3=off, so a host with HTTP/3 on is still served over TCP only. Nothing while
 * the host has it off, or when the network settings are unknown (an older backend, or no
 * permission to read them).
 */
export function http3Notice(on: boolean | undefined, net: Pick<NetworkSettings, "http3"> | null | undefined): "http3Off" | null {
  if (!on || !net?.http3) return null;
  return net.http3.enabled ? null : "http3Off";
}
