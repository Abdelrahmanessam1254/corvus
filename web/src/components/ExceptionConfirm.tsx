import { useState } from "react";
import { AlertTriangle } from "lucide-react";
import { ConfirmDialog } from "./ui/overlay";
import { useI18n, type Key } from "../i18n";
import type { WarnClass } from "../lib/exceptions";
import { confirmGuard } from "../lib/confirmGuard";

/** The confirmation dialog for the warning classes of a security exception (all hosts,
 * capacity hole, client-controlled condition, body inspection off). onCancel runs only when
 * the user cancels, not when the dialog closes after onConfirm: a save that corvus-control
 * answered with confirm_required for another class must still be asked about. */
export function ConfirmWarnings({ classes, onCancel, onConfirm }: { classes: WarnClass[] | null; onCancel: () => void; onConfirm: (c: WarnClass[]) => Promise<void> }) {
  const { t } = useI18n();
  const [guard] = useState(confirmGuard);
  return (
    <ConfirmDialog open={!!classes} onOpenChange={(o) => !o && guard.closed(onCancel)} title={t("excConfirmTitle")} description={t("excConfirmDesc")}
      confirmLabel={t("excConfirm")} onConfirm={() => guard.confirm(() => onConfirm(classes ?? []))}>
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
