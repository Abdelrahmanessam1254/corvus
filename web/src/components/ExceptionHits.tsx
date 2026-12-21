import { useId } from "react";
import { Callout, Skeleton } from "./ui/display";
import { Sparkline } from "./charts";
import { ErrorBox, RefreshError } from "./common";
import { useResource } from "../hooks/useResource";
import { useI18n } from "../i18n";
import { countedSinceRecently, hitSeries, type ExceptionHits as Hits } from "../lib/exceptions";
import { fmtDateTime, fmtNum, relTime } from "../lib/utils";

/** How often an exception was used: the last 24 hours, the last 7 days with the hours as
 * a small chart, and the last match (GET /api/security-exceptions/{id}/hits). */
export function ExceptionHits({ id }: { id: number }) {
  const { t, lang } = useI18n();
  const res = useResource<Hits>(`/api/security-exceptions/${id}/hits`, { poll: 30000 });
  const titleId = useId();
  const h = res.data;
  if (res.missing) return null;
  return (
    <section aria-labelledby={titleId} className="space-y-3 border-b border-line px-6 py-5">
      <div>
        <h3 id={titleId} className="text-sm font-semibold text-fg">{t("excHitsTitle")}</h3>
        <p className="mt-1 text-xs text-fg-subtle">{t("excHitsDesc")}</p>
      </div>
      <RefreshError res={res} />
      {!h ? (res.error ? <ErrorBox error={res.error} /> : <Skeleton className="h-12 w-full" />) : !h.counted ? (
        <Callout tone="neutral" title={t("excHitsOff")}>{t("excHitsOffDesc")}</Callout>
      ) : (<>
        <dl className="grid grid-cols-3 gap-3">
          <div><dt className="text-xs text-fg-subtle">{t("excHits24h")}</dt><dd className="num text-lg font-semibold text-fg">{fmtNum(h.hits_24h ?? 0)}</dd></div>
          <div><dt className="text-xs text-fg-subtle">{t("excHits7d")}</dt><dd className="num text-lg font-semibold text-fg">{fmtNum(h.hits_7d ?? 0)}</dd></div>
          <div>
            <dt className="text-xs text-fg-subtle">{t("excLastHitLabel")}</dt>
            <dd className="text-sm text-fg" title={h.last_hit_at ? fmtDateTime(h.last_hit_at, lang) : undefined}>{h.last_hit_at ? relTime(h.last_hit_at, lang) : t("excNeverHit")}</dd>
          </div>
        </dl>
        {(h.hits_7d ?? 0) > 0 && (
          <div role="img" aria-label={`${t("excHitsChart")}: ${fmtNum(h.hits_7d ?? 0)}`}><Sparkline values={hitSeries(h)} height={36} /></div>
        )}
        {h.stale && <Callout tone="neutral" title={t("excStale")}>{t("excStaleDesc", { n: h.stale_after_days })}</Callout>}
        {h.since && countedSinceRecently(h, Date.now()) && <p className="text-xs text-fg-subtle">{t("excHitsSince", { when: fmtDateTime(h.since, lang) })}</p>}
      </>)}
    </section>
  );
}
