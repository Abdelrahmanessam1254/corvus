/** Suggested security exceptions and the impact preview (ADR-010 M2): the console's side of
 * POST /api/security-exceptions/suggest and /preview (control/internal/exceptions). */
import type { RuleCondition } from "../api";

/** The narrowest exception for a refused request, and the ways to widen it. */
export interface Suggestion {
  detection: string; where?: string; category?: string;
  host_id: number; host: string; method: string; path: string; pattern?: string;
  client?: string; network?: string;
  warnings: string[]; name: string; review_at: string; ref: string; status: number; ts: number;
}

export interface SuggestChoices {
  /** The exact path or the pattern with id-like segments as [^/]+. */
  path: "exact" | "pattern";
  /** The one detection or its category. */
  skip: "detection" | "category";
  /** Only the request's method. */
  method: boolean;
  /** Everyone, the request's address, or its /24 (IPv4) or /48 (IPv6). */
  client: "any" | "ip" | "net";
}

export const defaultChoices: SuggestChoices = { path: "exact", skip: "detection", method: true, client: "any" };

/** The body of POST /api/security-exceptions for a suggestion and the choices made (as
 * Suggestion.Exception in control/internal/exceptions). */
export function inputFrom(s: Suggestion, c: SuggestChoices, reason: string, reviewAt: string | null) {
  const g: RuleCondition[] = [];
  const cond = (field: string, operator: string, value: string[]) => ({ field, operator, value }) as RuleCondition;
  if (c.path === "pattern" && s.pattern) g.push(cond("http.path_normalized", "matches", [s.pattern]));
  else g.push(cond("http.path_normalized", "eq", [s.path]));
  if (c.method && s.method) g.push(cond("http.method", "in", [s.method]));
  if (c.client === "ip" && s.client) g.push(cond("ip.src", "in", [s.client]));
  else if (c.client === "net" && s.network) g.push(cond("ip.src", "in", [s.network]));
  const skip = c.skip === "category" && s.category ? s.category : s.detection;
  return {
    name: s.name, reason: reason.trim(), enabled: true, scope: "hosts" as const, host_ids: [s.host_id],
    match: { groups: [g] }, skips: [skip], review_at: reviewAt, expires_at: null,
    origin: { kind: "suggest", ref: s.ref },
  };
}

/** The answer of POST /api/security-exceptions/preview. */
export interface PreviewResult {
  from: string; to: string; files: number; scanned: number; in_scope: number; skipped: number; refused: number;
  clients: number; later_banned: number; other_detections: number; attack_clients: number; attack_share: number; attack_warning: boolean;
  clients_capped?: boolean; truncated?: "records" | "time"; approx: string[]; elapsed_ms: number;
  samples: { ts: number; host: string; method: string; path: string; status: number; ip: string; detection: string; why?: string; rid?: string }[];
}
export interface PreviewAnswer { preview: PreviewResult; log_mode: string; warnings: string[] }

/** What the console says about a preview: the attack warning (above 30% of the clients),
 * a partial run, the approximations, and whether clean requests were stored at all. */
export function previewSummary(a: PreviewAnswer) {
  const p = a.preview;
  return {
    attack: p.attack_warning || (p.clients > 0 && p.attack_clients / p.clients > 0.3),
    sharePct: Math.round(p.attack_share * 100),
    partial: p.truncated ?? null,
    approx: p.approx ?? [],
    /** "notable": only requests with a detection, an error or a refusal are stored. */
    notableOnly: a.log_mode !== "all",
    none: p.skipped === 0,
  };
}

/** A date input value (YYYY-MM-DD, local) from an ISO time. */
export function dateInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/** An ISO time (local midday) from a date input value, or null when empty or invalid. */
export function fromDateInput(v: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return null;
  const d = new Date(`${v}T12:00:00`);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}
