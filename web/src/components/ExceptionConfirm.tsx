import { AlertTriangle } from "lucide-react";
import { ConfirmDialog } from "./ui/overlay";
import { useI18n, type Key } from "../i18n";
import type { WarnClass } from "../lib/exceptions";

/** The confirmation dialog for the warning classes of a security exception (all hosts,
 * capacity hole, client-controlled condition, body inspection off). */
export function ConfirmWarnings({ classes, onCancel, onConfirm }: { classes: WarnClass[] | null; onCancel: () => void; onConfirm: (c: WarnClass[]) => Promise<void> }) {
  const { t } = useI18n();
  return (
    <ConfirmDialog open={!!classes} onOpenChange={(o) => !o && onCancel()} title={t("excConfirmTitle")} description={t("excConfirmDesc")}
      confirmLabel={t("excConfirm")} onConfirm={() => onConfirm(classes ?? [])}>
      <ul className="space-y-2">
        {(classes ?? []).map((c) => (
          <li key={c} className="flex items-start gap-2 text-sm">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
            <span><span className="font-medium">{t(`badge_${c}` as Key)}</span>: {t(`warn_${c}` as Key)}</span>
          </li>
        ))}
      </ul>
    </ConfirmDialog>
  );
}
