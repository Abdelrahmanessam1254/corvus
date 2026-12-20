// DNS credential naming lives outside the React components so the Node tests can import it.
import type { DnsCredential } from "../api";
import type { DnsProvider } from "../hooks/useDnsProviders";

/** Next free automatic name ("Cloudflare", "Cloudflare 2", ...), as the server picks it. */
export function autoCredName(list: DnsCredential[], providers: DnsProvider[], provider: string): string {
  const base = providers.find((p) => p.id === provider)?.name ?? provider;
  const used = new Set(list.map((c) => c.name));
  let name = base;
  for (let i = 2; used.has(name); i++) name = `${base} ${i}`;
  return name;
}

/** Rows of the credentials textarea: a pasted key JSON (Google Cloud) or a PEM key spans many lines. */
export function credRows(creds: string): number {
  return Math.min(14, Math.max(4, creds.split("\n").length));
}
