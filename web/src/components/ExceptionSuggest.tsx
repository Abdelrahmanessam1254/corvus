import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { AlertTriangle, Info, Search, ShieldOff } from "lucide-react";
import { ApiError, api, type LogLine } from "../api";
import { ErrorBox, useSubmit } from "./common";
import { Button } from "./ui/button";
import { Badge, Callout, Skeleton } from "./ui/display";
import { Field, IdField, Input, Segmented, SwitchRow, Textarea } from "./ui/form";
import { Sheet, SheetCancel } from "./ui/overlay";
import { Table, THead, Td, Th, Tr } from "./ui/table";
import { ConfirmWarnings } from "./ExceptionConfirm";
import { useI18n, type Key, type TFn } from "../i18n";
import { EXC_LIMITS, confirmRequired, labelKey, warningsOf, type WarnClass } from "../lib/exceptions";
import {
  dateInput, defaultChoices, fromDateInput, inputFrom, previewSummary, type PreviewAnswer, type SuggestChoices, type Suggestion,
} from "../lib/suggest";
import { cn, fmtDateTime, fmtNum, toMs } from "../lib/utils";

/** The label of a skip id (exc_<id>), or the id itself when the console has none. */
export function idLabel(t: TFn, id: string): string {
  const k = labelKey(id) as Key;
  const s = t(k);
  return s === k ? id : s;
}

/** The impact preview of an exception body (POST /api/security-exceptions/preview): run
 * once when `auto` is set and on demand, cancellable while it runs. */
export function ImpactPreview({ body, auto = false }: { body: unknown; auto?: boolean }) {
  const { t, lang } = useI18n();
  const [res, setRes] = useState<PreviewAnswer | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const ctl = useRef<AbortController | null>(null);
  const ran = useRef(false);
  const titleId = useId();
  const run = useCallback(async () => {
    ctl.current?.abort();
    const c = new AbortController();
    ctl.current = c;
    setBusy(true); setErr(null);
    try {
      setRes(await api.post<PreviewAnswer>("/api/security-exceptions/preview", body, { signal: c.signal }));
    } catch (e) {
      if (!(e instanceof Error && e.name === "AbortError")) setErr(e);
    } finally {
      if (ctl.current === c) { ctl.current = null; setBusy(false); }
    }
  }, [body]);
  const cancel = () => { ctl.current?.abort(); ctl.current = null; setBusy(false); };
  useEffect(() => {
    if (auto && !ran.current) { ran.current = true; void run(); }
  }, [auto, run]);
  useEffect(() => () => ctl.current?.abort(), []);

  const sum = res ? previewSummary(res) : null;
  const p = res?.preview;
  const known = err instanceof ApiError && (err.kind === "busy" || err.kind === "history_off");
  return (
    <section aria-labelledby={titleId} className="space-y-3 rounded-lg border border-line p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 id={titleId} className="text-sm font-semibold text-fg">{t("pvTitle")}</h3>
          <p className="text-xs text-fg-subtle">{t("pvDesc")}</p>
        </div>
        {busy ? <Button size="sm" onClick={cancel}>{t("cancel")}</Button>
          : <Button size="sm" onClick={() => void run()}><Search className="h-3.5 w-3.5" />{t("pvRun")}</Button>}
      </div>
      <div role="status" aria-live="polite" className="text-xs text-fg-muted">{busy ? t("pvRunning") : ""}</div>
      {busy && !p && <Skeleton className="h-16" />}
      {err != null && (known ? <Callout tone="neutral" icon={Info}>{t(err instanceof ApiError && err.kind === "busy" ? "pvBusy" : "pvHistoryOff")}</Callout> : <ErrorBox error={err} />)}
      {p && sum && (
        <div className={cn("space-y-3", busy && "opacity-60")}>
          {sum.attack && (
            <Callout tone="danger" icon={AlertTriangle} title={t("pvAttack")}>{t("pvAttackDesc", { pct: sum.sharePct })}</Callout>
          )}
          {sum.none ? <p className="text-sm text-fg-muted">{t("pvNone")}</p> : (
            <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[max-content_1fr]">
              <dt className="text-fg-subtle">{t("pvSkipped")}</dt><dd className="num">{fmtNum(p.skipped)} <span className="text-xs text-fg-subtle">({t("pvRefused", { n: fmtNum(p.refused) })})</span></dd>
              <dt className="text-fg-subtle">{t("pvClients")}</dt><dd className="num">{fmtNum(p.clients)}</dd>
              <dt className="text-fg-subtle">{t("pvLaterBanned")}</dt><dd className="num">{fmtNum(p.later_banned)}</dd>
              <dt className="text-fg-subtle">{t("pvOther")}</dt><dd className="num">{fmtNum(p.other_detections)}</dd>
            </dl>
          )}
          <ul className="space-y-1 text-xs text-fg-subtle">
            <li>{t("pvWindow", { n: fmtNum(p.scanned), files: p.files })}</li>
            {sum.partial && <li className="text-warn">{t(sum.partial === "time" ? "pvPartialTime" : "pvPartialRecords")}</li>}
            {p.clients_capped && <li>{t("pvClientsCapped")}</li>}
            {sum.notableOnly && <li>{t("pvNotable")}</li>}
            {sum.approx.map((a) => <li key={a}>{t("pvApprox")} {t(`pvApprox_${a}` as Key)}</li>)}
          </ul>
          {p.samples.length > 0 && (
            <details>
              <summary className="cursor-pointer text-xs font-semibold text-fg-muted">{t("pvSamples", { n: p.samples.length })}</summary>
              <Table>
                <THead><tr><Th>{t("when")}</Th><Th>{t("request")}</Th><Th>{t("status")}</Th><Th>IP</Th><Th>{t("pvDetection")}</Th></tr></THead>
                <tbody>
                  {p.samples.map((s, i) => (
                    <Tr key={i}>
                      <Td className="whitespace-nowrap font-mono text-xs">{fmtDateTime(toMs(s.ts), lang)}</Td>
                      <Td className="max-w-[16rem] truncate font-mono text-xs" title={`${s.host}${s.path}`}>{s.method} {s.path}</Td>
                      <Td className="text-xs">{s.status}</Td>
                      <Td className="font-mono text-xs">{s.ip}</Td>
                      <Td className="text-xs">{idLabel(t, s.detection)}</Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </details>
          )}
        </div>
      )}
    </section>
  );
}

/** "Create exception…" from a refused request: the suggestion of corvus-control, the ways to
 * widen it, a reason, the review date, the impact preview (run once on its own), then save
 * and deploy, or continue in the full editor. */
export function SuggestSheet({ line, onClose }: { line: LogLine | null; onClose: () => void }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [sg, setSg] = useState<Suggestion | null>(null);
  const [loadErr, setLoadErr] = useState<unknown>(null);
  const [ch, setCh] = useState<SuggestChoices>(defaultChoices);
  const [reason, setReason] = useState("");
  const [review, setReview] = useState("");
  const [tried, setTried] = useState(false);
  const [confirming, setConfirming] = useState<WarnClass[] | null>(null);
  const save = useSubmit();
  const open = !!line;

  useEffect(() => {
    if (!line?.rid) return;
    let gone = false;
    setSg(null); setLoadErr(null); setCh(defaultChoices); setReason(""); setTried(false);
    api.post<{ suggestion: Suggestion }>("/api/security-exceptions/suggest", { rid: line.rid, t: Math.floor(Number(toMs(line.ts)) / 1000) })
      .then((r) => { if (!gone) { setSg(r.suggestion); setReview(dateInput(r.suggestion.review_at)); } })
      .catch((e) => { if (!gone) setLoadErr(e); });
    return () => { gone = true; };
  }, [line]);

  const body = sg ? inputFrom(sg, ch, reason, fromDateInput(review)) : null;
  // the preview reads only where and what: it is not re-run for every key in the reason
  const scopeKey = body ? JSON.stringify([body.match, body.skips]) : "";
  // computed in the same render as the key below: a preview mounted for a new scope must
  // not start with the body of the previous one
  const previewBody = useMemo(() => (body ? { ...body, reason: "", name: "" } : null), [scopeKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const warnings = (): WarnClass[] => (body ? warningsOf(body) : []);
  const send = async (confirm: WarnClass[]) => {
    if (!body) return;
    const r = await save.run(() => api.post("/api/security-exceptions", { ...body, confirm }), { success: t("savedDeployed"), silentError: true });
    if (r !== undefined) { window.dispatchEvent(new Event("corvus:refresh")); onClose(); }
  };
  const submit = async () => {
    if (!body) return;
    if (!reason.trim()) { setTried(true); return; }
    const w = warnings();
    if (w.length) { setConfirming(w); return; }
    await send([]);
  };
  // corvus-control asked for a confirmation the console did not know about: ask now
  const asked = save.error instanceof ApiError ? confirmRequired(save.error.fields) : [];
  const toEditor = () => {
    if (!body) return;
    navigate("/security-exceptions", { state: { exceptionDraft: body } });
    onClose();
  };

  const skipName = sg ? idLabel(t, ch.skip === "category" && sg.category ? sg.category : sg.detection) : "";
  const req = sg ? (ch.method ? t("sgReqMethod", { method: sg.method, path: ch.path === "pattern" && sg.pattern ? sg.pattern : sg.path })
    : t("sgReqAny", { path: ch.path === "pattern" && sg.pattern ? sg.pattern : sg.path })) : "";
  const client = sg ? (ch.client === "ip" ? sg.client : ch.client === "net" ? sg.network : "") : "";
  const notFound = loadErr instanceof ApiError && (loadErr.status === 404 || loadErr.status === 504 || loadErr.kind === "not_suggestable");

  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()} onSubmit={submit} width="max-w-[46rem]" dirty={!!reason.trim()} error={save.error}
      title={t("sgTitle")} description={line?.rid ? t("sgDesc", { ref: line.rid }) : undefined}
      footer={<>
        <SheetCancel />
        <Button disabled={!sg} onClick={toEditor}>{t("sgOpenEditor")}</Button>
        <Button type="submit" variant="primary" disabled={!sg} loading={save.busy}>{t("saveAndDeploy")}</Button>
      </>}>
      <div className="space-y-5 px-6 py-5">
        {!sg && !loadErr && <div role="status" className="space-y-2"><span className="text-sm text-fg-muted">{t("sgLoading")}</span><Skeleton className="h-24" /></div>}
        {loadErr != null && (notFound
          ? <Callout tone="neutral" icon={Info}>{loadErr instanceof ApiError && loadErr.kind === "not_suggestable" ? t(`sgNot_${loadErr.reason ?? "unknown"}` as Key) : t(loadErr instanceof ApiError && loadErr.status === 504 ? "logRefTimeout" : "logRefNotFound")}</Callout>
          : <ErrorBox error={loadErr} />)}
        {save.error != null && !asked.length && <ErrorBox error={save.error} />}
        {sg && (<>
          <Callout tone="warn" icon={ShieldOff}>
            {client ? t("sgWhoClient", { client, req, host: sg.host, skip: skipName }) : t("sgWhoAnyone", { req, host: sg.host, skip: skipName })}
          </Callout>
          <Field label={t("excPath")} hint={sg.pattern ? undefined : t("sgPatternNone")}>
            <Segmented<"exact" | "pattern"> label={t("excPath")} value={ch.path} onChange={(v) => setCh({ ...ch, path: v })}
              options={[{ value: "exact", label: <span className="font-mono text-xs">{sg.path}</span> },
                { value: "pattern", label: <span className="font-mono text-xs">{sg.pattern || t("sgNoPattern")}</span>, disabled: !sg.pattern }]} />
          </Field>
          <Field label={t("sgSkip")}>
            <Segmented<"detection" | "category"> label={t("sgSkip")} value={ch.skip} onChange={(v) => setCh({ ...ch, skip: v })}
              options={[{ value: "detection", label: idLabel(t, sg.detection) },
                { value: "category", label: sg.category ? t("sgCategory", { name: idLabel(t, sg.category) }) : t("sgNoCategory"), disabled: !sg.category }]} />
          </Field>
          <SwitchRow label={t("sgMethodOnly", { method: sg.method })} checked={ch.method} onChange={(v) => setCh({ ...ch, method: v })} />
          <Field label={t("sgClient")} hint={t("sgClientHint")}>
            <Segmented<"any" | "ip" | "net"> label={t("sgClient")} value={ch.client} onChange={(v) => setCh({ ...ch, client: v })}
              options={[{ value: "any", label: t("sgClientAny") },
                { value: "ip", label: sg.client ? <span className="font-mono text-xs">{sg.client}</span> : t("sgClientIp"), disabled: !sg.client },
                { value: "net", label: sg.network ? <span className="font-mono text-xs">{sg.network}</span> : t("sgClientNet"), disabled: !sg.network }]} />
          </Field>
          {sg.where === "header" && <p className="text-xs text-fg-subtle">{t("sgWhereHeader")}</p>}
          {warnings().length > 0 && <div className="flex flex-wrap gap-1">{warnings().map((w) => <Badge key={w} tone="warn">{t(`badge_${w}` as Key)}</Badge>)}</div>}
          {previewBody != null && <ImpactPreview key={scopeKey} body={previewBody} auto />}
          <IdField label={t("excReason")} required hint={t("excReasonHint")} error={tried && !reason.trim() ? t("excReasonRequired") : undefined}>
            {(id) => <Textarea id={id} rows={2} value={reason} maxLength={EXC_LIMITS.reason} invalid={tried && !reason.trim()} onChange={(e) => setReason(e.target.value)} />}
          </IdField>
          <IdField label={t("excReview")} hint={t("sgReviewHint")}>
            {(id) => <Input id={id} type="date" className="w-44" value={review} onChange={(e) => setReview(e.target.value)} />}
          </IdField>
        </>)}
      </div>
      <ConfirmWarnings classes={confirming ?? (asked.length ? asked : null)} onCancel={() => { setConfirming(null); save.setError(null); }}
        onConfirm={async (c) => { setConfirming(null); await send([...new Set([...warnings(), ...c])]); }} />
    </Sheet>
  );
}
