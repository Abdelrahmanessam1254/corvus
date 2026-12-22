import { Fragment, useState } from "react";
import { Link } from "react-router-dom";
import { Ban, ChevronDown, ChevronRight, Pencil, Radar, RotateCcw, ShieldOff, TriangleAlert } from "lucide-react";
import { api, type Scenario, type ScenarioMode, type ScenarioNumbers, type ScenariosStatus } from "../api";
import { ErrorBox, PageHeader, RefreshError, useSubmit } from "../components/common";
import { Button } from "../components/ui/button";
import { Badge, Callout, Card, EmptyState, TableSkeleton } from "../components/ui/display";
import { IdField, NumberInput, Segmented, fieldErr } from "../components/ui/form";
import { ConfirmDialog, Sheet, SheetCancel, useDirty } from "../components/ui/overlay";
import { RowButton, Table, THead, Td, Th, Tr } from "../components/ui/table";
import { useResource } from "../hooks/useResource";
import { useCan } from "../lib/rbac";
import { useI18n, type Key, type TFn } from "../i18n";
import { SCENARIO_LIMITS, SCENARIO_MODES, exceptionLink, fmtSpan, isCustomised, samplePath, scenarioErrors, scenarioState } from "../lib/scenarios";
import { fmtDateTime, fmtNum, relTime } from "../lib/utils";

const modeKey: Record<ScenarioMode, Key> = { off: "bhModeOff", simulate: "bhModeSimulate", on: "bhModeOn" };
const nameOf = (t: TFn, sc: Scenario) => {
  const k = `bhName_${sc.name.replace(/-/g, "_")}` as Key;
  const s = t(k);
  return s === k ? sc.id : s;
};
const textOf = (t: TFn, sc: Scenario) => {
  const k = `bhText_${sc.name.replace(/-/g, "_")}` as Key;
  const s = t(k);
  return s === k ? sc.match : s;
};

export default function Behaviour() {
  const { t, lang } = useI18n();
  const { can } = useCan();
  const res = useResource<ScenariosStatus>("/api/scenarios", { poll: 30000 });
  const [open, setOpen] = useState<string | null>(null);
  const [confirmOn, setConfirmOn] = useState<Scenario | null>(null);
  const [editing, setEditing] = useState<{ sc: Scenario; v: ScenarioNumbers } | null>(null);
  const dirty = useDirty(editing);
  const [resetting, setResetting] = useState<Scenario | null>(null);
  const mode = useSubmit({ toastAll: true });
  const edit = useSubmit();
  const reset = useSubmit({ toastAll: true });
  const banNow = useSubmit({ toastAll: true });
  const d = res.data;
  const lim = d?.limits ?? SCENARIO_LIMITS;

  const setMode = async (sc: Scenario, m: ScenarioMode) => {
    const r = await mode.run(() => api.put(`/api/scenarios/${sc.name}`, { mode: m }), { success: t("savedOk"), deployed: false });
    if (r !== undefined) res.reload();
  };
  const onMode = (sc: Scenario, m: ScenarioMode) => {
    if (m === sc.settings.mode) return;
    if (m === "on") setConfirmOn(sc);
    else void setMode(sc, m);
  };
  const editErrs = editing ? scenarioErrors(editing.v, lim) : [];
  const onEdit = async () => {
    if (!editing || editErrs.length) return;
    const r = await edit.run(() => api.put(`/api/scenarios/${editing.sc.name}`, editing.v), { success: t("savedOk"), deployed: false });
    if (r !== undefined) { setEditing(null); res.reload(); }
  };
  const onReset = async () => {
    if (!resetting) return;
    const r = await reset.run(() => api.post(`/api/scenarios/${resetting.name}/reset`, {}), { success: t("bhResetOk"), deployed: false });
    if (r !== undefined) res.reload();
  };
  const ban = async (sc: Scenario, key: string) => {
    await banNow.run(() => api.post("/api/bans", { ip: key, duration_s: sc.settings.duration_s, reason: t("bhBanReason", { name: nameOf(t, sc) }) }), { success: t("bannedOk") });
  };
  const evictions = d?.evictions_24h ?? 0;
  const errors = d?.errors_24h ?? 0;
  const rangeHint = (f: keyof ScenarioNumbers) => t("bhRangeHint", { min: lim[f][0], max: lim[f][1] });
  const outOfRange = (f: keyof ScenarioNumbers) => (editErrs.includes(f) ? t("bhOutOfRange", { min: lim[f][0], max: lim[f][1] }) : undefined);

  return (
    <>
      <PageHeader title={t("navBehaviour")} description={t("bhDesc")} />
      <div className="space-y-4">
        <Callout icon={Radar}>{t("bhSimBanner")}</Callout>
        {d && !d.autoban_enabled && d.scenarios.some((s) => s.settings.mode === "on") && (
          <Callout tone="warn" icon={TriangleAlert} action={<Link to="/bans" className="shrink-0 text-sm text-brand hover:underline">{t("bhAutobanLink")}</Link>}>{t("bhAutobanOff")}</Callout>
        )}
        <Card>
          <RefreshError res={res} className="m-3" />
          {mode.error != null && <div className="p-3"><ErrorBox error={mode.error} /></div>}
          {res.loading ? <TableSkeleton cols={5} rows={2} /> : res.error && !d ? <div className="p-4"><ErrorBox error={res.error} /></div> : !d?.scenarios.length ? (
            <EmptyState icon={Radar} title={t("noResults")} />
          ) : (
            <Table>
              <THead><tr>
                <Th>{t("bhScenario")}</Th><Th className="w-[18rem]">{t("bhMode")}</Th>
                <Th className="hidden text-right md:table-cell">{t("bhWouldBan")}<span className="block text-2xs font-normal text-fg-subtle">{t("bhPeriods")}</span></Th>
                <Th className="hidden text-right md:table-cell">{t("bhBanned")}<span className="block text-2xs font-normal text-fg-subtle">{t("bhPeriods")}</span></Th>
                <Th className="relative w-12"><span className="sr-only">{t("actions")}</span></Th>
              </tr></THead>
              <tbody>
                {d.scenarios.map((sc) => {
                  const st = scenarioState(sc.settings.mode, d.autoban_enabled);
                  const expanded = open === sc.id;
                  return (
                    <Fragment key={sc.id}>
                      <Tr data-scenario={sc.name}>
                        <Td className="align-top">
                          <RowButton expanded={expanded} onClick={() => setOpen(expanded ? null : sc.id)} className="flex items-start gap-1.5">
                            {expanded ? <ChevronDown className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /> : <ChevronRight className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />}
                            <span>
                              <span className="font-medium">{nameOf(t, sc)}</span>
                              <span className="ml-1.5 font-mono text-2xs text-fg-subtle">{sc.id}</span>
                            </span>
                          </RowButton>
                          <p className="mt-1 max-w-[40rem] text-xs text-fg-muted">{textOf(t, sc)}</p>
                          <p className="mt-1 text-xs text-fg-subtle">
                            {t("bhRuleText", { n: sc.settings.threshold, w: fmtSpan(sc.settings.window_s) })} · {t("bhFirstBan", { d: fmtSpan(sc.settings.duration_s) })}
                            {isCustomised(sc.settings, sc.defaults) && <Badge className="ml-1.5">{t("bhCustom")}</Badge>}
                          </p>
                        </Td>
                        <Td className="align-top">
                          <Segmented<ScenarioMode> label={`${t("bhMode")}: ${nameOf(t, sc)}`} value={sc.settings.mode} onChange={(m) => onMode(sc, m)}
                            options={SCENARIO_MODES.map((m) => ({ value: m, label: t(modeKey[m]), disabled: !can || mode.busy }))} />
                          {st === "on_paused" && <p className="mt-1 text-xs text-warn">{t("bhOnPaused")}</p>}
                        </Td>
                        <Td className="num hidden text-right align-top md:table-cell">
                          {fmtNum(sc.stats.sim_24h)} / {fmtNum(sc.stats.sim_7d)}
                          {sc.stats.dropped_24h > 0 && <span className="block text-2xs text-warn" title={t("bhDropped")}>{t("bhDropped")}: {fmtNum(sc.stats.dropped_24h)}</span>}
                        </Td>
                        <Td className="num hidden text-right align-top md:table-cell">{fmtNum(sc.stats.on_24h)} / {fmtNum(sc.stats.on_7d)}</Td>
                        <Td className="align-top">{can && (
                          <div className="relative flex justify-end gap-1.5">
                            <Button size="sm" variant="ghost" onClick={() => { edit.setError(null); setEditing({ sc, v: { threshold: sc.settings.threshold, window_s: sc.settings.window_s, duration_s: sc.settings.duration_s } }); }}>
                              <Pencil className="h-3.5 w-3.5" aria-hidden />{t("bhEdit")}<span className="sr-only">: {nameOf(t, sc)}</span>
                            </Button>
                          </div>
                        )}</Td>
                      </Tr>
                      {expanded && (
                        <tr className="border-b border-line bg-surface-2/40">
                          <td colSpan={5} className="px-4 py-3">
                            <h3 className="text-xs font-semibold text-fg-muted">{t("bhSamples")}</h3>
                            <p className="mb-2 text-2xs text-fg-subtle">{t("bhSamplesHint")}</p>
                            {!sc.samples.length ? <p className="text-sm text-fg-subtle">{t("bhNoSamples")}</p> : (
                              <div className="relative overflow-x-auto">
                                <table className="w-full text-sm">
                                  <thead><tr className="text-left text-xs text-fg-subtle">
                                    <th className="py-1 pr-3 font-medium">{t("bhClient")}</th><th className="py-1 pr-3 font-medium">{t("bhHost")}</th>
                                    <th className="py-1 pr-3 text-right font-medium">{t("bhCount")}</th><th className="py-1 pr-3 font-medium">{t("bhPaths")}</th>
                                    <th className="py-1 pr-3 font-medium">{t("bhTime")}</th><th className="py-1"><span className="sr-only">{t("actions")}</span></th>
                                  </tr></thead>
                                  <tbody>
                                    {sc.samples.map((s, i) => (
                                      <tr key={`${s.key}-${s.t}-${i}`} className="border-t border-line align-top">
                                        <td className="py-1.5 pr-3 font-mono text-xs">{s.key}
                                          <Badge tone={s.mode === "on" ? "danger" : "warn"} className="ml-1.5">{s.mode === "on" ? t("bhSampleOn") : t("bhSampleSim")}</Badge>
                                        </td>
                                        <td className="py-1.5 pr-3 text-xs">{s.host}</td>
                                        <td className="num py-1.5 pr-3 text-right text-xs">{s.n}</td>
                                        <td className="py-1.5 pr-3 font-mono text-2xs text-fg-muted">
                                          {s.paths.map((p, j) => { const sp = samplePath(p); return <div key={j}>{sp.status && <span className="mr-1 text-fg-subtle">{sp.status}</span>}{sp.path}</div>; })}
                                        </td>
                                        <td className="py-1.5 pr-3 text-xs text-fg-muted" title={fmtDateTime(s.t, lang)}>{relTime(s.t, lang)}</td>
                                        <td className="py-1.5">{can && (
                                          <div className="relative flex flex-wrap justify-end gap-1.5">
                                            {s.mode !== "on" && <Button size="sm" variant="ghost" disabled={banNow.busy} onClick={() => void ban(sc, s.key)}><Ban className="h-3.5 w-3.5" aria-hidden />{t("bhBanNow")}<span className="sr-only">: {s.key}</span></Button>}
                                            <Link to={exceptionLink(sc.exception_id, s.key)} className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-brand hover:underline">
                                              <ShieldOff className="h-3.5 w-3.5" aria-hidden />{t("bhAddException")}<span className="sr-only">: {s.key}</span>
                                            </Link>
                                          </div>
                                        )}</td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </Table>
          )}
          {d && (
            <div className="space-y-2 border-t border-line px-4 py-3 text-xs text-fg-subtle">
              {evictions > 0 && <Callout tone="warn">{t("bhEvictions", { n: fmtNum(evictions) })}</Callout>}
              {errors > 0 && <Callout tone="warn">{t("bhErrors", { n: fmtNum(errors) })}</Callout>}
              {d.poll_error && <p className="text-warn">{t("bhPollError", { e: d.poll_error })}</p>}
              <p>{d.last_poll ? t("bhLastPoll", { t: relTime(d.last_poll, lang) }) : t("bhNoPoll")} · {t("bhPerNode")}</p>
            </div>
          )}
        </Card>
      </div>

      <ConfirmDialog open={!!confirmOn} onOpenChange={(o) => !o && setConfirmOn(null)} title={confirmOn ? t("bhConfirmOnTitle", { name: nameOf(t, confirmOn) }) : ""}
        confirmLabel={t("bhConfirmOn")} onConfirm={async () => { if (confirmOn) await setMode(confirmOn, "on"); }}>
        {confirmOn && (
          <div className="space-y-2 text-sm">
            <p>{t("bhConfirmOnDesc", { n: fmtNum(confirmOn.stats.sim_7d), d: fmtSpan(confirmOn.settings.duration_s) })}</p>
            {d && !d.autoban_enabled && <p className="text-warn">{t("bhConfirmOnPaused")}</p>}
          </div>
        )}
      </ConfirmDialog>

      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditing(null)} onSubmit={onEdit} dirty={dirty} title={editing ? t("bhEditTitle", { name: nameOf(t, editing.sc) }) : ""}
        description={editing ? textOf(t, editing.sc) : undefined}
        footer={<>
          <Button className="mr-auto" onClick={() => { if (editing) { setResetting(editing.sc); setEditing(null); } }}><RotateCcw className="h-4 w-4" aria-hidden />{t("bhReset")}</Button>
          <SheetCancel />
          <Button type="submit" variant="primary" loading={edit.busy} disabled={editErrs.length > 0}>{t("save")}</Button>
        </>}>
        {editing && (
          <div className="space-y-4">
            {edit.error != null && !fieldErr(edit.error, "threshold", "window_s", "duration_s") && <ErrorBox error={edit.error} />}
            <IdField label={t("bhThreshold")} hint={rangeHint("threshold")} error={outOfRange("threshold") ?? fieldErr(edit.error, "threshold")}>
              {(id) => <NumberInput id={id} min={lim.threshold[0]} max={lim.threshold[1]} value={editing.v.threshold} aria-invalid={!!outOfRange("threshold")}
                onChange={(v) => setEditing({ ...editing, v: { ...editing.v, threshold: v } })} />}
            </IdField>
            <IdField label={t("bhWindow")} hint={rangeHint("window_s")} error={outOfRange("window_s") ?? fieldErr(edit.error, "window_s")}>
              {(id) => <NumberInput id={id} min={lim.window_s[0]} max={lim.window_s[1]} value={editing.v.window_s} aria-invalid={!!outOfRange("window_s")}
                onChange={(v) => setEditing({ ...editing, v: { ...editing.v, window_s: v } })} />}
            </IdField>
            <IdField label={t("bhDuration")} hint={t("bhDurationHint")} error={outOfRange("duration_s") ?? fieldErr(edit.error, "duration_s")}>
              {(id) => <NumberInput id={id} min={lim.duration_s[0] / 60} max={lim.duration_s[1] / 60} value={editing.v.duration_s / 60} aria-invalid={!!outOfRange("duration_s")}
                onChange={(v) => setEditing({ ...editing, v: { ...editing.v, duration_s: Number.isFinite(v) ? Math.round(v * 60) : NaN } })} />}
            </IdField>
          </div>
        )}
      </Sheet>

      <ConfirmDialog open={!!resetting} onOpenChange={(o) => !o && setResetting(null)} title={t("bhReset")} danger={false}
        description={resetting ? t("bhResetConfirm", { name: nameOf(t, resetting), n: resetting.defaults.threshold, w: fmtSpan(resetting.defaults.window_s), d: fmtSpan(resetting.defaults.duration_s) }) : ""}
        confirmLabel={t("bhReset")} onConfirm={onReset} />
    </>
  );
}
