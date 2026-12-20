// Behaviour scenarios (ADR-007 M1): the console's pure helpers.
import type { ScenarioLimits, ScenarioMode, ScenarioNumbers } from "../api";

export const SCENARIO_MODES: readonly ScenarioMode[] = ["off", "simulate", "on"];

/** The limits corvus-control enforces (internal/scenario/settings.go), used until the API answered. */
export const SCENARIO_LIMITS: ScenarioLimits = { threshold: [2, 500], window_s: [10, 3600], duration_s: [60, 2592000] };

export type ScenarioField = keyof ScenarioNumbers;

/** Fields outside the limits (or not whole numbers), in form order. */
export function scenarioErrors(v: ScenarioNumbers, lim: ScenarioLimits = SCENARIO_LIMITS): ScenarioField[] {
  const out: ScenarioField[] = [];
  for (const f of ["threshold", "window_s", "duration_s"] as const) {
    const n = v[f];
    if (!Number.isInteger(n) || n < lim[f][0] || n > lim[f][1]) out.push(f);
  }
  return out;
}

/**
 * What a scenario does right now. "on" acts only while automatic bans are enabled; with them
 * off, corvus-control sends it to the gateway as a simulation ("on_paused").
 */
export type ScenarioState = "off" | "simulate" | "on" | "on_paused";
export function scenarioState(mode: ScenarioMode, autobanEnabled: boolean): ScenarioState {
  if (mode === "on") return autobanEnabled ? "on" : "on_paused";
  return mode === "simulate" ? "simulate" : "off";
}

/** Whether the numbers differ from the defaults. */
export function isCustomised(v: ScenarioNumbers, d: ScenarioNumbers): boolean {
  return v.threshold !== d.threshold || v.window_s !== d.window_s || v.duration_s !== d.duration_s;
}

/** A sample path "404 /wp-admin/" as status and path; a path without a status keeps status "". */
export function samplePath(p: string): { status: string; path: string } {
  const m = /^(\d{3}) (.*)$/.exec(p);
  return m ? { status: m[1], path: m[2] } : { status: "", path: p };
}

/** A duration in seconds as the largest whole unit: 900 → "15m", 14400 → "4h", 86400 → "1d", 45 → "45s". */
export function fmtSpan(s: number): string {
  if (s > 0 && s % 86400 === 0) return `${s / 86400}d`;
  if (s > 0 && s % 3600 === 0) return `${s / 3600}h`;
  if (s > 0 && s % 60 === 0) return `${s / 60}m`;
  return `${s}s`;
}

/** The security exceptions page with a new exception for this scenario (and client) filled in. */
export function exceptionLink(exceptionId: string, key?: string): string {
  const q = new URLSearchParams({ skip: exceptionId });
  if (key) q.set("ip", key);
  return `/security-exceptions?${q.toString()}`;
}

/** The skip id and address of a link from exceptionLink, if the skip is one of known. */
export function exceptionPrefill(search: string, known: (id: string) => boolean): { skip: string; ip: string } | null {
  const q = new URLSearchParams(search);
  const skip = q.get("skip") ?? "";
  if (!skip || !known(skip)) return null;
  return { skip, ip: (q.get("ip") ?? "").trim() };
}
