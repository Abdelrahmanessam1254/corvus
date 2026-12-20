/** Tells a confirmation dialog's own close after "Confirm" apart from the user cancelling.
 *
 * ConfirmDialog closes itself (onOpenChange(false)) once onConfirm has finished. When that
 * close runs the cancel handler, it undoes what onConfirm left behind: a security exception
 * saved after a console confirmation, which corvus-control answered with confirm_required
 * for another class, had that requirement cleared again and the second confirmation never
 * showed. With the guard, only a real cancel (button, Escape, outside click) cancels. */
export interface ConfirmGuard {
  /** Runs the confirm action; the close that follows it is not a cancel. */
  confirm(run: () => void | Promise<void>): Promise<void>;
  /** The dialog closed: calls onCancel unless the close followed a confirm. */
  closed(onCancel: () => void): void;
}

export function confirmGuard(): ConfirmGuard {
  let confirmed = false;
  return {
    async confirm(run) {
      confirmed = true;
      try {
        await run();
      } catch (e) {
        confirmed = false; // the dialog stays open; a later close is the user's
        throw e;
      }
    },
    closed(onCancel) {
      if (confirmed) { confirmed = false; return; }
      onCancel();
    },
  };
}
