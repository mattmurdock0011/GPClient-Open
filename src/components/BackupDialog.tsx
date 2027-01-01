import { useEffect, useRef, useState } from "react";
import type { Dictionary } from "../i18n";
import { vpnApi } from "../services/tauriApi";
import type { SaveProfileInput, VpnProfile } from "../types/vpn";
import { createEncryptedBackupFile, decryptBackupFile } from "../utils/backupVault";
import { IconClose, IconDownload, IconEye, IconEyeOff } from "./Icons";

interface BackupDialogProps {
  open: boolean;
  profiles: VpnProfile[];
  os?: string;
  biometricRequired: boolean;
  withBiometricGuard?: <T>(fn: () => Promise<T>) => Promise<T>;
  dict: Dictionary;
  onClose: () => void;
  onRestoreProfiles: (inputs: SaveProfileInput[]) => Promise<number>;
}

export function BackupDialog({
  open,
  profiles,
  os,
  biometricRequired,
  withBiometricGuard,
  dict,
  onClose,
  onRestoreProfiles,
}: BackupDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const exportTabRef = useRef<HTMLButtonElement>(null);
  const importTabRef = useRef<HTMLButtonElement>(null);
  const fileReadGenRef = useRef<number>(0);
  const opGenRef = useRef<number>(0);

  const [mode, setMode] = useState<"export" | "import">("export");
  const [passphrase, setPassphrase] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [includePasswords, setIncludePasswords] = useState(true);
  const [importFileText, setImportFileText] = useState("");
  const [importFileName, setImportFileName] = useState("");
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      opGenRef.current += 1;
      setMode("export");
      setPassphrase("");
      setShowPass(false);
      setIncludePasswords(true);
      setImportFileText("");
      setImportFileName("");
      setBusy(false);
      setStatusMsg(null);
      setError(null);
      dlg.showModal();
    }
    if (!open && dlg.open) {
      opGenRef.current += 1;
      fileReadGenRef.current += 1;
      setPassphrase("");
      setShowPass(false);
      setImportFileText("");
      setImportFileName("");
      setBusy(false);
      dlg.close();
    }
  }, [open]);

  const t = dict.backupDialog;

  const handleExport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    const exportableProfiles = profiles.filter((p) => !p.managed);
    if (exportableProfiles.length === 0) {
      setError(t.errNoProfiles);
      return;
    }
    if (passphrase.trim().length < 6) {
      setError(t.errPassphraseShort);
      return;
    }
    const opGen = ++opGenRef.current;
    setBusy(true);
    try {
      let passwordsById: Record<string, string | null> = {};
      if (includePasswords) {
        const idsWithPasswords = exportableProfiles
          .filter((p) => p.hasSavedPassword)
          .map((p) => p.id);
        if (idsWithPasswords.length > 0) {
          // Rust enforces biometric verification ONCE for the entire batch on Android.
          try {
            const fetchPasswords = () => vpnApi.getProfilePasswordsForExport(idsWithPasswords);
            passwordsById =
              biometricRequired && withBiometricGuard
                ? await withBiometricGuard(fetchPasswords)
                : await fetchPasswords();
          } catch (bioErr) {
            if (opGenRef.current !== opGen) return;
            const msg = String(bioErr);
            if (biometricRequired && msg.toLowerCase().includes("biometric")) {
              setError(t.errBiometricDenied);
              return;
            }
            throw bioErr;
          }
        }
      }
      if (opGenRef.current !== opGen) return;
      const encryptedJson = await createEncryptedBackupFile(
        exportableProfiles,
        passwordsById,
        passphrase
      );
      passwordsById = {};
      if (opGenRef.current !== opGen) return;
      const dateStamp = new Date().toISOString().slice(0, 10);
      const outcome = await vpnApi.saveExportedFile(
        `gpclient-backup-${dateStamp}.gpclient`,
        encryptedJson,
        "application/octet-stream",
        os
      );
      if (opGenRef.current !== opGen) return;
      if (outcome !== "cancelled") {
        setPassphrase("");
        setStatusMsg(t.exportDone.replace("{count}", String(exportableProfiles.length)));
      }
    } catch (err) {
      if (opGenRef.current === opGen) setError(String(err));
    } finally {
      if (opGenRef.current === opGen) setBusy(false);
    }
  };

  const handlePickFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    const readGen = ++fileReadGenRef.current;
    if (f.size > 10 * 1024 * 1024) {
      setImportFileName("");
      setImportFileText("");
      setError(t.errInvalidFile);
      return;
    }
    setImportFileName(f.name);
    setError(null);
    setStatusMsg(null);
    const reader = new FileReader();
    reader.onload = () => {
      if (fileReadGenRef.current !== readGen) return;
      setImportFileText(String(reader.result || ""));
    };
    reader.onerror = () => {
      if (fileReadGenRef.current !== readGen) return;
      setImportFileText("");
      setError(t.errInvalidFile);
    };
    reader.readAsText(f);
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    if (!importFileText) {
      setError(t.errNoFile);
      return;
    }
    if (!passphrase.trim()) {
      setError(t.errPassphraseShort);
      return;
    }
    const opGen = ++opGenRef.current;
    setBusy(true);
    try {
      let restored: SaveProfileInput[];
      try {
        restored = await decryptBackupFile(importFileText, passphrase);
      } catch (decErr) {
        if (opGenRef.current !== opGen) return;
        const code = decErr instanceof Error ? decErr.message : String(decErr);
        setError(code === "WRONG_PASSPHRASE" ? t.errWrongPassphrase : t.errInvalidFile);
        return;
      }
      if (opGenRef.current !== opGen) return;
      const count = await onRestoreProfiles(restored);
      if (opGenRef.current !== opGen) return;
      setPassphrase("");
      setStatusMsg(t.importDone.replace("{count}", String(count)));
    } catch (err) {
      if (opGenRef.current === opGen) setError(String(err));
    } finally {
      if (opGenRef.current === opGen) setBusy(false);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog"
      aria-labelledby="backup-dialog-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <form onSubmit={mode === "export" ? handleExport : handleImport} noValidate>
        <div className="dialog-header">
          <h2 id="backup-dialog-title" className="dialog-title">{t.title}</h2>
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
          <div className="segmented" role="tablist" aria-label={t.title}>
            <button
              ref={exportTabRef}
              id="backup-tab-export"
              type="button"
              role="tab"
              disabled={busy}
              tabIndex={mode === "export" ? 0 : -1}
              aria-selected={mode === "export"}
              aria-controls="backup-tabpanel"
              className={`segmented-btn ${mode === "export" ? "active" : ""}`}
              onClick={() => {
                if (busy) return;
                setMode("export");
                setPassphrase("");
                setShowPass(false);
                setError(null);
                setStatusMsg(null);
              }}
              onKeyDown={(e) => {
                if (busy) return;
                if (e.key === "ArrowRight" || e.key === "ArrowLeft" || e.key === "End") {
                  e.preventDefault();
                  setMode("import");
                  setPassphrase("");
                  setShowPass(false);
                  setError(null);
                  setStatusMsg(null);
                  importTabRef.current?.focus();
                }
              }}
            >
              {t.exportTab}
            </button>
            <button
              ref={importTabRef}
              id="backup-tab-import"
              type="button"
              role="tab"
              disabled={busy}
              tabIndex={mode === "import" ? 0 : -1}
              aria-selected={mode === "import"}
              aria-controls="backup-tabpanel"
              className={`segmented-btn ${mode === "import" ? "active" : ""}`}
              onClick={() => {
                if (busy) return;
                setMode("import");
                setPassphrase("");
                setShowPass(false);
                setError(null);
                setStatusMsg(null);
              }}
              onKeyDown={(e) => {
                if (busy) return;
                if (e.key === "ArrowLeft" || e.key === "ArrowRight" || e.key === "Home") {
                  e.preventDefault();
                  setMode("export");
                  setPassphrase("");
                  setShowPass(false);
                  setError(null);
                  setStatusMsg(null);
                  exportTabRef.current?.focus();
                }
              }}
            >
              {t.importTab}
            </button>
          </div>

          <div
            id="backup-tabpanel"
            role="tabpanel"
            aria-labelledby={mode === "export" ? "backup-tab-export" : "backup-tab-import"}
            className="backup-tabpanel"
          >
          <p className="setting-desc" style={{ margin: 0 }}>
            {mode === "export" ? t.exportDesc : t.importDesc}
          </p>

          {error && (
            <div className="notice-banner error" role="alert">
              {error}
            </div>
          )}
          {statusMsg && (
            <div className="notice-banner" role="status">
              {statusMsg}
            </div>
          )}

          {mode === "import" && (
            <div className="field">
              <button
                type="button"
                className="btn"
                onClick={() => fileRef.current?.click()}
              >
                {importFileName || t.pickBackupBtn}
              </button>
              <input
                ref={fileRef}
                type="file"
                accept=".gpclient,.json,application/json,application/octet-stream,*/*"
                style={{ display: "none" }}
                onChange={handlePickFile}
              />
            </div>
          )}

          {mode === "export" && (
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={includePasswords}
                onChange={(e) => setIncludePasswords(e.target.checked)}
              />
              <span>
                <span className="setting-title" style={{ display: "block" }}>
                  {t.includePasswordsLabel}
                </span>
                <span className="setting-desc">{t.includePasswordsHelp}</span>
              </span>
            </label>
          )}

          <div className="field">
            <label htmlFor="inp-backup-pass">{t.passphraseLabel}</label>
            <div className="password-input-wrap">
              <input
                id="inp-backup-pass"
                type={showPass ? "text" : "password"}
                className="text-input has-trailing-btn"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder={t.passphrasePlaceholder}
                autoComplete="new-password"
              />
              <button
                type="button"
                className="input-trailing-btn"
                aria-label={showPass ? dict.common.hidePassword : dict.common.showPassword}
                aria-pressed={showPass}
                onClick={() => setShowPass((p) => !p)}
              >
                {showPass ? <IconEyeOff /> : <IconEye />}
              </button>
            </div>
          </div>
          </div>
        </div>

        <div className="dialog-footer">
          <button type="button" className="btn" onClick={onClose}>
            {dict.common.close}
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            <IconDownload size={14} />
            <span>{mode === "export" ? t.exportBtn : t.importBtn}</span>
          </button>
        </div>
      </form>
    </dialog>
  );
}
