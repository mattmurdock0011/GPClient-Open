import { useEffect, useMemo, useRef, useState } from "react";
import type { Dictionary } from "../i18n";
import { vpnApi } from "../services/tauriApi";
import {
  PROTOCOL_OPTIONS,
  type SaveProfileInput,
  type TotpCodeSnapshot,
  type VpnProfile,
  type VpnProtocol,
} from "../types/vpn";
import { AppSelect } from "./AppSelect";
import {
  IconCamera,
  IconCheck,
  IconClose,
  IconCopy,
  IconEye,
  IconEyeOff,
  IconQr,
  IconRefresh,
} from "./Icons";

interface ProfileDialogProps {
  open: boolean;
  editing: VpnProfile | null;
  dict: Dictionary;
  onClose: () => void;
  onSave: (input: SaveProfileInput) => Promise<void>;
  onDuplicate?: (profileId: string) => Promise<void>;
  onClearPassword: (profileId: string) => Promise<void>;
  onClearTotp: (profileId: string) => Promise<void>;
  onClearGatewayCache: (profileId: string) => Promise<void>;
}

export function ProfileDialog({
  open,
  editing,
  dict,
  onClose,
  onSave,
  onDuplicate,
  onClearPassword,
  onClearTotp,
  onClearGatewayCache,
}: ProfileDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const totpFileRef = useRef<HTMLInputElement>(null);
  const videoRef = useRef<HTMLVideoElement>(null);
  const scanRafRef = useRef<number | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  const [name, setName] = useState("");
  const [protocol, setProtocol] = useState<VpnProtocol>("gp");
  const [server, setServer] = useState("");
  const [useDirectGateway, setUseDirectGateway] = useState(false);
  const [authGroup, setAuthGroup] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [totpSecret, setTotpSecret] = useState("");
  const [totpNotice, setTotpNotice] = useState<string | null>(null);
  const [totpCameraActive, setTotpCameraActive] = useState(false);
  const [liveTotp, setLiveTotp] = useState<TotpCodeSnapshot | null>(null);
  const [totpCopied, setTotpCopied] = useState(false);
  const [gwLatencies, setGwLatencies] = useState<Record<string, number | null>>({});
  const [probingGw, setProbingGw] = useState(false);
  const [serverCertPin, setServerCertPin] = useState("");
  const [notes, setNotes] = useState("");
  const [customIncludeRoutes, setCustomIncludeRoutes] = useState("");
  const [customExcludeRoutes, setCustomExcludeRoutes] = useState("");
  const [customDns, setCustomDns] = useState("");
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const stopTotpCamera = () => {
    if (scanRafRef.current !== null) {
      cancelAnimationFrame(scanRafRef.current);
      scanRafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((tr) => tr.stop());
      streamRef.current = null;
    }
    setTotpCameraActive(false);
  };

  useEffect(() => {
    return () => stopTotpCamera();
  }, []);

  useEffect(() => {
    if (!open || !editing?.hasTotpSecret) {
      setLiveTotp(null);
      return;
    }
    let active = true;
    const poll = async () => {
      try {
        const snap = await vpnApi.getProfileTotpCode(editing.id);
        if (active) setLiveTotp(snap);
      } catch {
        if (active) setLiveTotp(null);
      }
    };
    void poll();
    const id = window.setInterval(() => void poll(), 1000);
    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, [open, editing?.id, editing?.hasTotpSecret]);

  const protocolSelectOptions = useMemo(
    () =>
      PROTOCOL_OPTIONS.map((opt) => ({
        value: opt.value,
        label: opt.label,
        meta: opt.value,
      })),
    []
  );

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;

    if (open) {
      setError(null);
      setTotpNotice(null);
      setGwLatencies({});
      setProbingGw(false);
      stopTotpCamera();
      setPassword("");
      setTotpSecret("");
      setShowPassword(false);
      if (editing) {
        setName(editing.name);
        setProtocol(editing.protocol);
        setServer(editing.server);
        setUseDirectGateway(editing.useDirectGateway);
        setAuthGroup(editing.authGroup);
        setUsername(editing.username);
        setServerCertPin(editing.serverCertPin);
        setNotes(editing.notes);
        setCustomIncludeRoutes((editing.customIncludeRoutes ?? []).join(", "));
        setCustomExcludeRoutes((editing.customExcludeRoutes ?? []).join(", "));
        setCustomDns((editing.customDns ?? []).join(", "));
        setAdvancedOpen(false);
      } else {
        setName("");
        setProtocol("gp");
        setServer("");
        setUseDirectGateway(false);
        setAuthGroup("");
        setUsername("");
        setServerCertPin("");
        setNotes("");
        setCustomIncludeRoutes("");
        setCustomExcludeRoutes("");
        setCustomDns("");
        setAdvancedOpen(false);
      }
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      stopTotpCamera();
      dlg.close();
    }
  }, [open, editing]);

  const applyScannedTotpQr = (rawText: string): boolean => {
    const trimmed = rawText.trim();
    if (!trimmed.toLowerCase().startsWith("otpauth://")) {
      return false;
    }
    setTotpSecret(trimmed);
    setTotpNotice(dict.profileDialog.totpQrImported);
    setError(null);
    return true;
  };

  const handleStartTotpCamera = async () => {
    setError(null);
    setTotpNotice(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setError(dict.qrTransfer.errCameraUnavailable);
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
        audio: false,
      });
      streamRef.current = stream;
      setTotpCameraActive(true);
      const { default: jsQR } = await import("jsqr");
      window.setTimeout(() => {
        const video = videoRef.current;
        if (!video) return;
        video.srcObject = stream;
        void video.play();
        const canvas = document.createElement("canvas");
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        const tick = () => {
          if (!streamRef.current || !videoRef.current || !ctx) return;
          if (video.readyState >= video.HAVE_ENOUGH_DATA && video.videoWidth > 0) {
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
            const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = jsQR(imgData.data, imgData.width, imgData.height);
            if (code?.data) {
              if (applyScannedTotpQr(code.data)) {
                stopTotpCamera();
                return;
              }
            }
          }
          scanRafRef.current = requestAnimationFrame(tick);
        };
        scanRafRef.current = requestAnimationFrame(tick);
      }, 60);
    } catch {
      stopTotpCamera();
      setError(dict.qrTransfer.errCameraUnavailable);
    }
  };

  const handlePickTotpQrImage = async (file: File | undefined) => {
    if (!file) return;
    setError(null);
    setTotpNotice(null);
    try {
      const [{ default: jsQR }, bitmap] = await Promise.all([
        import("jsqr"),
        createImageBitmap(file),
      ]);
      const canvas = document.createElement("canvas");
      canvas.width = bitmap.width;
      canvas.height = bitmap.height;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      ctx.drawImage(bitmap, 0, 0);
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const decoded = jsQR(imgData.data, imgData.width, imgData.height);
      if (!decoded?.data || !applyScannedTotpQr(decoded.data)) {
        setError(dict.profileDialog.totpQrInvalid);
      }
    } catch {
      setError(dict.profileDialog.totpQrInvalid);
    }
  };

  const handleProbeCachedGateways = async () => {
    if (!editing || editing.cachedGateways.length === 0) return;
    setProbingGw(true);
    try {
      const res = await vpnApi.probeGatewaysLatency(editing.cachedGateways);
      const map: Record<string, number | null> = {};
      for (const item of res) {
        map[item.host] = item.latencyMs;
      }
      setGwLatencies(map);
    } finally {
      setProbingGw(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setError(dict.profileDialog.errNameRequired);
      return;
    }
    if (!server.trim()) {
      setError(dict.profileDialog.errServerRequired);
      return;
    }

    const parseList = (raw: string): string[] =>
      raw
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);

    setSaving(true);
    setError(null);
    try {
      await onSave({
        id: editing?.id ?? null,
        name: name.trim(),
        server: server.trim(),
        protocol,
        useDirectGateway,
        authGroup: authGroup.trim(),
        username: username.trim(),
        password: editing ? (password.length > 0 ? password : null) : password,
        totpSecret: editing ? (totpSecret.trim().length > 0 ? totpSecret.trim() : null) : totpSecret.trim() || null,
        pinned: editing?.pinned ?? false,
        serverCertPin: serverCertPin.trim(),
        notes: notes.trim(),
        customIncludeRoutes: parseList(customIncludeRoutes),
        customExcludeRoutes: parseList(customExcludeRoutes),
        customDns: parseList(customDns),
      });
      onClose();
    } catch (err) {
      setError(String(err));
    } finally {
      setSaving(false);
    }
  };

  const t = dict.profileDialog;

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <form onSubmit={handleSubmit} noValidate>
        <div className="dialog-header">
          <h2 className="dialog-title">{editing ? t.editTitle : t.createTitle}</h2>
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
          {error && (
            <div className="notice-banner error" role="alert">
              {error}
            </div>
          )}

          <div className="field">
            <label htmlFor="prof-name">{t.nameLabel}</label>
            <input
              id="prof-name"
              type="text"
              className="text-input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t.namePlaceholder}
              required
            />
          </div>

          <div className="field">
            <label htmlFor="prof-protocol">{t.protocolLabel}</label>
            <AppSelect<VpnProtocol>
              id="prof-protocol"
              fullWidth
              value={protocol}
              options={protocolSelectOptions}
              onChange={(v) => setProtocol(v)}
            />
          </div>

          <div className="field">
            <label htmlFor="prof-server">{t.serverLabel}</label>
            <input
              id="prof-server"
              type="text"
              className="text-input mono"
              value={server}
              onChange={(e) => setServer(e.target.value)}
              placeholder={t.serverPlaceholder}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              required
            />
          </div>

          {protocol === "gp" && (
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={useDirectGateway}
                onChange={(e) => setUseDirectGateway(e.target.checked)}
              />
              <span className="setting-copy">
                <span className="setting-title">{t.directGatewayLabel}</span>
                <span className="field-help">{t.directGatewayHelp}</span>
              </span>
            </label>
          )}

          {protocol === "gp" &&
            !useDirectGateway &&
            editing &&
            editing.cachedGateways.length > 0 && (
              <div className="cached-gw-row">
                <span className="cached-gw-text">
                  {t.cachedGatewaysSummary
                    .replace("{count}", String(editing.cachedGateways.length))
                    .replace(
                      "{list}",
                      editing.cachedGateways
                        .map((g) => {
                          if (g.host in gwLatencies) {
                            const ms = gwLatencies[g.host];
                            return `${g.name} (${ms != null ? `${ms} ms` : dict.connect.gatewayUnreachable})`;
                          }
                          return g.name;
                        })
                        .join(", ")
                    )}
                </span>
                <span className="cached-gw-actions">
                  <button
                    type="button"
                    className="inline-link-btn"
                    disabled={probingGw}
                    onClick={() => void handleProbeCachedGateways()}
                  >
                    {probingGw ? dict.connect.gatewayProbing : dict.connect.gatewayProbeBtn}
                  </button>
                  <button
                    type="button"
                    className="inline-link-btn"
                    onClick={() => onClearGatewayCache(editing.id)}
                  >
                    {t.clearGatewayCache}
                  </button>
                </span>
              </div>
            )}

          <div className="field-grid-2">
            <div className="field">
              <div className="field-label-row">
                <label htmlFor="prof-username">{t.usernameLabel}</label>
              </div>
              <input
                id="prof-username"
                type="text"
                className="text-input"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={t.usernamePlaceholder}
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
              />
            </div>

            <div className="field">
              <div className="field-label-row">
                <label htmlFor="prof-password">{t.passwordLabel}</label>
                {editing?.hasSavedPassword && (
                  <button
                    type="button"
                    className="inline-link-btn"
                    onClick={() => onClearPassword(editing.id)}
                  >
                    {t.clearSavedPassword}
                  </button>
                )}
              </div>
              <div className="password-input-wrap">
                <input
                  id="prof-password"
                  type={showPassword ? "text" : "password"}
                  className="text-input has-trailing-btn"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={
                    editing?.hasSavedPassword ? t.passwordPlaceholderSaved : t.passwordPlaceholderNew
                  }
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  className="input-trailing-btn"
                  aria-label={showPassword ? dict.common.hidePassword : dict.common.showPassword}
                  aria-pressed={showPassword}
                  onClick={() => setShowPassword((prev) => !prev)}
                >
                  {showPassword ? <IconEyeOff /> : <IconEye />}
                </button>
              </div>
            </div>
          </div>

          <details
            className="disclosure-group"
            open={advancedOpen}
            onToggle={(e) => setAdvancedOpen((e.currentTarget as HTMLDetailsElement).open)}
          >
            <summary className="disclosure-summary">{t.advancedOptions}</summary>
            <div className="disclosure-body">
              <div className="field">
                <div className="field-label-row">
                  <label htmlFor="prof-totp">{t.totpSecretLabel}</label>
                  {editing?.hasTotpSecret && (
                    <button
                      type="button"
                      className="inline-link-btn"
                      onClick={() => onClearTotp(editing.id)}
                    >
                      {t.clearTotpSecret}
                    </button>
                  )}
                </div>
                <input
                  id="prof-totp"
                  type="password"
                  className="text-input mono"
                  value={totpSecret}
                  onChange={(e) => setTotpSecret(e.target.value)}
                  placeholder={
                    editing?.hasTotpSecret ? t.totpSecretSavedPlaceholder : t.totpSecretPlaceholder
                  }
                  autoComplete="off"
                  spellCheck={false}
                />
                <div className="totp-qr-row">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      totpCameraActive ? stopTotpCamera() : void handleStartTotpCamera()
                    }
                  >
                    <IconCamera size={13} />
                    <span>
                      {totpCameraActive ? dict.qrTransfer.stopCameraBtn : t.scanTotpQrBtn}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => totpFileRef.current?.click()}
                  >
                    <IconQr size={13} />
                    <span>{t.pickTotpQrBtn}</span>
                  </button>
                  <input
                    ref={totpFileRef}
                    type="file"
                    accept="image/*"
                    style={{ display: "none" }}
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      e.target.value = "";
                      void handlePickTotpQrImage(f);
                    }}
                  />
                  {liveTotp && (
                    <button
                      type="button"
                      className="totp-live-pill"
                      title={dict.connect.totpLiveCopyHint}
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(liveTotp.code);
                          setTotpCopied(true);
                          window.setTimeout(() => setTotpCopied(false), 1600);
                        } catch {
                          // ignore clipboard failure
                        }
                      }}
                    >
                      <span className="totp-live-digits">
                        {liveTotp.code.slice(0, 3)} {liveTotp.code.slice(3)}
                      </span>
                      <span className="totp-live-ttl">{liveTotp.secondsRemaining}s</span>
                      {totpCopied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                    </button>
                  )}
                </div>
                {totpNotice && <span className="field-help">{totpNotice}</span>}
                {totpCameraActive && (
                  <div className="qr-video-wrap" style={{ maxHeight: 190 }}>
                    <video ref={videoRef} playsInline muted className="qr-video" />
                  </div>
                )}
              </div>

              <div className="field">
                <label htmlFor="prof-group">{t.authGroupLabel}</label>
                <input
                  id="prof-group"
                  type="text"
                  className="text-input"
                  value={authGroup}
                  onChange={(e) => setAuthGroup(e.target.value)}
                  placeholder={t.authGroupPlaceholder}
                />
              </div>

              <div className="field">
                <label htmlFor="prof-pin">{t.certPinLabel}</label>
                <input
                  id="prof-pin"
                  type="text"
                  className="text-input mono"
                  value={serverCertPin}
                  onChange={(e) => setServerCertPin(e.target.value)}
                  placeholder={t.certPinPlaceholder}
                  spellCheck={false}
                />
              </div>

              <div className="field">
                <label htmlFor="prof-inc-routes">{t.customIncludeRoutesLabel}</label>
                <input
                  id="prof-inc-routes"
                  type="text"
                  className="text-input mono"
                  value={customIncludeRoutes}
                  onChange={(e) => setCustomIncludeRoutes(e.target.value)}
                  placeholder={t.customIncludeRoutesPlaceholder}
                  spellCheck={false}
                />
              </div>

              <div className="field">
                <label htmlFor="prof-exc-routes">{t.customExcludeRoutesLabel}</label>
                <input
                  id="prof-exc-routes"
                  type="text"
                  className="text-input mono"
                  value={customExcludeRoutes}
                  onChange={(e) => setCustomExcludeRoutes(e.target.value)}
                  placeholder={t.customExcludeRoutesPlaceholder}
                  spellCheck={false}
                />
              </div>

              <div className="field">
                <label htmlFor="prof-custom-dns">{t.customDnsLabel}</label>
                <input
                  id="prof-custom-dns"
                  type="text"
                  className="text-input mono"
                  value={customDns}
                  onChange={(e) => setCustomDns(e.target.value)}
                  placeholder={t.customDnsPlaceholder}
                  spellCheck={false}
                />
              </div>

              <div className="field">
                <label htmlFor="prof-notes">{t.notesLabel}</label>
                <input
                  id="prof-notes"
                  type="text"
                  className="text-input"
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder={t.notesPlaceholder}
                />
              </div>
            </div>
          </details>
        </div>

        <div className={`dialog-footer ${editing && onDuplicate ? "dialog-footer-split" : ""}`}>
          {editing && onDuplicate && (
            <button
              type="button"
              className="btn"
              disabled={saving}
              onClick={async () => {
                setSaving(true);
                try {
                  await onDuplicate(editing.id);
                  onClose();
                } catch (err) {
                  setError(String(err));
                } finally {
                  setSaving(false);
                }
              }}
            >
              <IconRefresh size={13} />
              <span>{t.duplicateProfileBtn}</span>
            </button>
          )}
          <div className="dialog-footer-actions">
            <button type="button" className="btn" onClick={onClose}>
              {dict.common.cancel}
            </button>
            <button type="submit" className="btn btn-primary" disabled={saving}>
              {dict.common.save}
            </button>
          </div>
        </div>
      </form>
    </dialog>
  );
}
