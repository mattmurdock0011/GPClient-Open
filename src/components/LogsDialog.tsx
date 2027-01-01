import { useEffect, useMemo, useRef, useState } from "react";
import type { Dictionary } from "../i18n";
import type { LogEntry } from "../types/vpn";
import { IconClose } from "./Icons";

interface LogsDialogProps {
  open: boolean;
  logs: LogEntry[];
  dict: Dictionary;
  onClose: () => void;
  onClear: () => void;
}

export function LogsDialog({ open, logs, dict, onClose, onClear }: LogsDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const copyTimerRef = useRef<number | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) dlg.showModal();
    if (!open && dlg.open) dlg.close();
  }, [open]);

  const formatted = useMemo(
    () =>
      logs.length === 0
        ? dict.settings.diagnostics.logsEmpty
        : logs.map((l) => `[${l.timestamp}] [${l.level}] ${l.message}`).join("\n"),
    [logs, dict.settings.diagnostics.logsEmpty]
  );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(formatted);
      setCopied(true);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        setCopied(false);
      }, 1600);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog app-dialog-wide"
      aria-labelledby="logs-dialog-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <div className="dialog-header">
        <h2 id="logs-dialog-title" className="dialog-title">
          {dict.settings.diagnostics.logsModalTitle}
        </h2>
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={onClose}
          aria-label={dict.common.close}
        >
          <IconClose />
        </button>
      </div>

      <div className="dialog-body">
        <pre className="log-viewer" tabIndex={0}>{formatted}</pre>
      </div>

      <div className="dialog-footer">
        <button type="button" className="btn" onClick={handleCopy}>
          {copied ? dict.common.copied : dict.common.copy}
        </button>
        <button type="button" className="btn" onClick={onClear}>
          {dict.common.clear}
        </button>
        <button type="button" className="btn btn-primary" onClick={onClose}>
          {dict.common.close}
        </button>
      </div>
    </dialog>
  );
}
