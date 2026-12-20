/** The decision panel of a request log row (ADR-010 M2): what decided a request, from the
 * "why" field the gateway logs since 1.12.0 ($corvus_why) or, for older records, from the
 * other fields, in the order the gateway checks requests (as Deciding in
 * control/internal/exceptions). The why field is never trusted: only the shapes the
 * gateway writes are read, anything else is "unknown". */
import type { LogLine } from "../api";
import { detection, isEvasion } from "./exceptions.ts";

export type VerdictKind =
  | "passed" | "excepted" | "backend" | "ban" | "rule" | "challengeRule" | "underAttack" | "retry" | "bot" | "botChallenge"
  | "exploit" | "signature" | "uninspected" | "evasion" | "tooLarge" | "login" | "budget" | "ratelimit" | "waitroom" | "unknown";

export interface Verdict {
  kind: VerdictKind;
  /** The skip id of the detection that decided (exploits:<category>, body:<id>), when there is one. */
  detection?: string;
  /** Where it was found: "header", "body", "decoded" (the decoded request target). */
  where?: string;
  /** The security rule (block or challenge rule). */
  rule?: string;
  /** Whether an exception can be suggested for it (POST /api/security-exceptions/suggest). */
  suggestable: boolean;
}

// "<check>" or "<check>@<where>"; check: ban, budget, login, challenge, under_attack, bot,
// rule:<id>, exploits:<category>, body:<id>
const WHY = /^([a-z_]{1,32}(?::[a-z0-9_-]{1,64})?)(?:@([a-z_]{1,32}(?::[0-9]{1,12})?))?$/;

/** The "why" value of a 1.12.0 record whose attack pattern was logged only: Corvus did
 * not refuse the request, any 403 came from the backend (traffic.WhyNone). */
export const WHY_NONE = "-";

/** A logged path is cut at this many bytes (traffic.MaxPath): a path this long may be
 * only the start of the request's path, so no exception is suggested for it. */
export const MAX_LOGGED_PATH = 200;

/** Whether a logged path may have been cut (its UTF-8 length reaches MAX_LOGGED_PATH). */
export const pathMayBeCut = (path: string | undefined) => new TextEncoder().encode(path ?? "").length >= MAX_LOGGED_PATH;

/** The deciding check of a "why" value: [check, where], or null when it is not in a known shape. */
export function parseWhy(why: string | undefined): [string, string] | null {
  if (!why) return null;
  const m = WHY.exec(why);
  return m ? [m[1], m[2] ?? ""] : null;
}

const action = (r: string) => r.slice(r.lastIndexOf(":") + 1);
const banned = (ban?: string) => !!ban && ban !== "c";

/** The deciding check of a record without "why" (before 1.12.0), as [check, where]. */
function legacy(l: LogLine): [string, string] | null {
  if (banned(l.ban)) return ["ban", ""];
  const r = l.sec_rule ?? "";
  const a = r.includes(":") ? action(r) : "";
  if (r === "bot:block") return ["bot", ""];
  if (r === "bot:challenge") return ["challenge", "bot"];
  if (r === "ua:bot_retry") return ["under_attack", "retry"];
  if (r === "ua:challenge") return ["challenge", "under_attack"];
  if (!r.startsWith("login:") && !r.startsWith("ua:") && !r.startsWith("bot:")) {
    if (a === "block") return [`rule:${r.slice(0, -6)}`, ""];
    if (a === "challenge") return ["challenge", `rule:${r.slice(0, -10)}`];
  }
  const x = l.exploit ?? l.rule ?? "";
  if (x && !x.startsWith("exempt:") && l.status === 403) return [`exploits:${x}`, ""];
  let bd = l.body ?? "";
  if (bd && !bd.startsWith("skip:")) {
    const header = bd.startsWith("header:");
    if (header) bd = bd.slice(7);
    const i = bd.lastIndexOf(":");
    if (i > 0 && bd.slice(i + 1) === "block") {
      const id = bd.slice(0, i) === "too-large" ? "too_large" : bd.slice(0, i);
      return [`body:${id}`, header ? "header" : ""];
    }
  }
  if (r === "login:required") return ["login", ""];
  if (l.rl === "REJECTED") return ["ratelimit", ""];
  if (l.wr === "queue" || l.wr === "wait" || l.wr === "full" || l.wr === "cookie-check") return ["waitroom", ""];
  if (l.status === 429) return ["budget", ""];
  return null;
}

/** What decided the request of a log line. */
export function verdictOf(l: LogLine): Verdict {
  const no = (kind: VerdictKind, extra: Partial<Verdict> = {}): Verdict => ({ kind, suggestable: false, ...extra });
  let d: [string, string] | null;
  if (l.why === WHY_NONE) {
    d = null;
  } else if (l.why) {
    d = parseWhy(l.why);
    if (!d) return no("unknown");
  } else {
    d = legacy(l);
  }
  if (!d) {
    if (l.exc && l.exc.includes(">")) return no("excepted");
    return no(l.status >= 400 ? "backend" : "passed");
  }
  const [id, where] = d;
  const rootPath = l.path === "/" || l.path === "";
  const can = !!l.rid && !rootPath && !pathMayBeCut(l.path);
  if (id === "ban") return no("ban");
  if (id === "login") return no("login");
  if (id === "budget") return no("budget");
  if (id === "ratelimit") return no("ratelimit");
  if (id === "waitroom") return no("waitroom");
  if (id === "bot") return no("bot");
  if (id === "under_attack") return no("retry");
  if (id.startsWith("rule:")) return no("rule", { rule: id.slice(5) });
  if (id === "challenge") {
    if (where.startsWith("rule:")) return no("challengeRule", { rule: where.slice(5) });
    return no(where === "bot" ? "botChallenge" : "underAttack");
  }
  if (id.startsWith("exploits:")) return { kind: "exploit", detection: id, where, suggestable: can && !!detection(id) };
  if (id === "body:too_large") return { kind: "tooLarge", detection: id, suggestable: can };
  if (isEvasion(id)) return no("evasion", { detection: id });
  if (id === "body:encoded") return { kind: "uninspected", detection: id, suggestable: can };
  if (id.startsWith("body:") && /^body:[a-z0-9][a-z0-9-]{0,63}$/.test(id)) return { kind: "signature", detection: id, where, suggestable: can };
  return no("unknown");
}
