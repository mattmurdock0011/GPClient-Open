import { useEffect, useMemo, useRef, useState } from "react";
import type { Dictionary } from "../i18n";
import { vpnApi } from "../services/tauriApi";
import {
  draftToSaveProfileInput,
  parseCiscoAnyConnectXml,
  parseOpenConnectCliCommand,
} from "../utils/profileImport";
import {
  PROTOCOL_OPTIONS,
  type ProfileEnvironment,
  type SaveProfileInput,
  type ServerCertInspection,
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
  isAndroid?: boolean;
  desktopHooksEnabled?: boolean;
  dict: Dictionary;
  onClose: () => void;
  onSave: (input: SaveProfileInput) => Promise<void>;
  onImportBatch?: (inputs: SaveProfileInput[]) => Promise<number>;
  onDuplicate?: (profileId: string) => Promise<void>;
  onClearPassword: (profileId: string) => Promise<void>;
  onClearTotp: (profileId: string) => Promise<void>;
  onClearCertPassword?: (profileId: string) => Promise<void>;
  onClearGatewayCache: (profileId: string) => Promise<void>;
}

export function ProfileDialog({
  open,
  editing,
  isAndroid = false,
  desktopHooksEnabled = false,
  dict,
  onClose,
  onSave,
  onImportBatch,
  onDuplicate,
  onClearPassword,
  onClearTotp,
  onClearCertPassword,
  onClearGatewayCache,
}: ProfileDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const totpFileRef = useRef<HTMLInputElement>(null);
  const xmlFileRef = useRef<HTMLInputElement>(null);
  const videoRef = useRef<HTMLVideoElement>(null);
  const scanRafRef = useRef<number | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const cameraSessionRef = useRef<number>(0);
  const initializedKeyRef = useRef<string | null>(null);

  const [name, setName] = useState("");
  const [protocol, setProtocol] = useState<VpnProtocol>("gp");
  const [environment, setEnvironment] = useState<ProfileEnvironment>("");
  const [cliInput, setCliInput] = useState("");
  const [importNotice, setImportNotice] = useState<string | null>(null);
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
  const [postConnectHook, setPostConnectHook] = useState("");
  const [postDisconnectHook, setPostDisconnectHook] = useState("");
  const [clientCertPath, setClientCertPath] = useState("");
  const [clientCertPassword, setClientCertPassword] = useState("");
  const [fetchingPin, setFetchingPin] = useState(false);
  const [certInspection, setCertInspection] = useState<ServerCertInspection | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const pinFetchSessionRef = useRef<number>(0);
  const totpImgSessionRef = useRef<number>(0);
  const gwProbeSessionRef = useRef<number>(0);
  const opGenRef = useRef<number>(0);
  const totpCopyTimerRef = useRef<number | null>(null);

  const stopTotpCamera = () => {
    cameraSessionRef.current += 1;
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
    return () => {
      stopTotpCamera();
      if (totpCopyTimerRef.current !== null) window.clearTimeout(totpCopyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    setLiveTotp(null);
    if (!open || !editing?.hasTotpSecret) {
      return;
    }
    let active = true;
    let fetching = false;
    let expiresAtMs = 0;
    const fetchOnce = async () => {
      if (!active || fetching || document.visibilityState === "hidden") return;
      fetching = true;
      try {
        const snap = await vpnApi.getProfileTotpCode(editing.id);
        if (active) {
          expiresAtMs = Date.now() + snap.secondsRemaining * 1000;
          setLiveTotp(snap);
        }
      } catch {
        if (active) {
          expiresAtMs = 0;
          setLiveTotp(null);
        }
      } finally {
        fetching = false;
      }
    };
    void fetchOnce();
    const id = window.setInterval(() => {
      if (document.visibilityState === "hidden") return;
      const rem = Math.ceil((expiresAtMs - Date.now()) / 1000);
      if (rem <= 0) {
        void fetchOnce();
        return;
      }
      setLiveTotp((prev) =>
        prev && prev.secondsRemaining !== rem ? { ...prev, secondsRemaining: rem } : prev
      );
    }, 1000);
    const onResume = () => {
      if (document.visibilityState === "visible") void fetchOnce();
    };
    document.addEventListener("visibilitychange", onResume);
    window.addEventListener("focus", onResume);
    return () => {
      active = false;
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onResume);
      window.removeEventListener("focus", onResume);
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

  const envSelectOptions = useMemo(
    () => [
      { value: "" as ProfileEnvironment, label: dict.profileDialog.environmentNone },
      { value: "production" as ProfileEnvironment, label: dict.connect.envProduction },
      { value: "staging" as ProfileEnvironment, label: dict.connect.envStaging },
      { value: "client" as ProfileEnvironment, label: dict.connect.envClient },
      { value: "personal" as ProfileEnvironment, label: dict.connect.envPersonal },
    ],
    [dict]
  );

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;

    if (open) {
      const targetKey = editing ? `edit:${editing.id}` : "create";
      if (initializedKeyRef.current !== targetKey) {
        initializedKeyRef.current = targetKey;
        setError(null);
        setTotpNotice(null);
        setImportNotice(null);
        setCliInput("");
        setGwLatencies({});
        setProbingGw(false);
        stopTotpCamera();
        setPassword("");
        setTotpSecret("");
        setClientCertPassword("");
        setCertInspection(null);
        setFetchingPin(false);
        setShowPassword(false);
        if (editing) {
          setName(editing.name);
          setProtocol(editing.protocol);
          setEnvironment(((editing.environment ?? "") as ProfileEnvironment) || "");
          setServer(editing.server);
          setUseDirectGateway(editing.useDirectGateway);
          setAuthGroup(editing.authGroup);
          setUsername(editing.username);
          setServerCertPin(editing.serverCertPin);
          setNotes(editing.notes);
          setCustomIncludeRoutes((editing.customIncludeRoutes ?? []).join(", "));
          setCustomExcludeRoutes((editing.customExcludeRoutes ?? []).join(", "));
          setCustomDns((editing.customDns ?? []).join(", "));
          setPostConnectHook(editing.postConnectHook ?? "");
          setPostDisconnectHook(editing.postDisconnectHook ?? "");
          setClientCertPath(editing.clientCertPath ?? "");
          setAdvancedOpen(false);
        } else {
          setName("");
          setProtocol("gp");
          setEnvironment("");
          setServer("");
          setUseDirectGateway(false);
          setAuthGroup("");
          setUsername("");
          setServerCertPin("");
          setNotes("");
          setCustomIncludeRoutes("");
          setCustomExcludeRoutes("");
          setCustomDns("");
          setPostConnectHook("");
          setPostDisconnectHook("");
          setClientCertPath("");
          setAdvancedOpen(false);
        }
      }
      if (!dlg.open) dlg.showModal();
    } else {
      initializedKeyRef.current = null;
      opGenRef.current += 1;
      pinFetchSessionRef.current += 1;
      totpImgSessionRef.current += 1;
      gwProbeSessionRef.current += 1;
      setSaving(false);
      setPassword("");
      setTotpSecret("");
      setClientCertPassword("");
      setCliInput("");
      setImportNotice(null);
      setLiveTotp(null);
      setCertInspection(null);
      setFetchingPin(false);
      if (dlg.open) {
        stopTotpCamera();
        dlg.close();
      }
    }
  }, [open, editing]);

  const applyScannedTotpQr = (rawText: string): boolean => {
    const trimmed = rawText.trim();
    if (!trimmed.toLowerCase().startsWith("otpauth://totp/")) {
      return false;
    }
    setTotpSecret(trimmed);
    setTotpNotice(dict.profileDialog.totpQrImported);
    setError(null);
    return true;
  };

  useEffect(() => {
    if (!totpCameraActive || !streamRef.current) return;
    const sessionId = cameraSessionRef.current;
    const video = videoRef.current;
    if (!video) return;
    let active = true;
    video.srcObject = streamRef.current;
    void video.play().catch(() => {});

    void import("jsqr")
      .then(({ default: jsQR }) => {
        if (!active || cameraSessionRef.current !== sessionId || !streamRef.current) return;
        const canvas = document.createElement("canvas");
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        if (!ctx) return;
        const tick = () => {
          if (!active || cameraSessionRef.current !== sessionId || !streamRef.current || !videoRef.current) return;
          const v = videoRef.current;
          if (v.readyState >= v.HAVE_ENOUGH_DATA && v.videoWidth > 0) {
            canvas.width = v.videoWidth;
            canvas.height = v.videoHeight;
            ctx.drawImage(v, 0, 0, canvas.width, canvas.height);
            const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = jsQR(imgData.data, imgData.width, imgData.height);
            if (code?.data && applyScannedTotpQr(code.data)) {
              stopTotpCamera();
              return;
            }
          }
          scanRafRef.current = requestAnimationFrame(tick);
        };
        scanRafRef.current = requestAnimationFrame(tick);
      })
      .catch(() => {
        if (active && cameraSessionRef.current === sessionId) {
          stopTotpCamera();
          setError(dict.qrTransfer.errCameraUnavailable);
        }
      });

    return () => {
      active = false;
      if (scanRafRef.current !== null) {
        cancelAnimationFrame(scanRafRef.current);
        scanRafRef.current = null;
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [totpCameraActive]);

  const handleStartTotpCamera = async () => {
    setError(null);
    setTotpNotice(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setError(dict.qrTransfer.errCameraUnavailable);
      return;
    }
    const sessionId = ++cameraSessionRef.current;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
        audio: false,
      });
      if (cameraSessionRef.current !== sessionId) {
        stream.getTracks().forEach((tr) => tr.stop());
        return;
      }
      streamRef.current = stream;
      setTotpCameraActive(true);
    } catch {
      stopTotpCamera();
      setError(dict.qrTransfer.errCameraUnavailable);
    }
  };

  const handlePickTotpQrImage = async (file: File | undefined) => {
    if (!file) return;
    const reqId = ++totpImgSessionRef.current;
    if (file.size > 10 * 1024 * 1024) {
      setError(dict.profileDialog.totpQrInvalid);
      return;
    }
    setError(null);
    setTotpNotice(null);
    try {
      const [{ default: jsQR }, bitmap] = await Promise.all([
        import("jsqr"),
        createImageBitmap(file),
      ]);
      try {
        if (totpImgSessionRef.current !== reqId) return;
        const maxDim = 1600;
        const scale = Math.min(1, maxDim / Math.max(bitmap.width || 1, bitmap.height || 1));
        const w = Math.max(1, Math.round((bitmap.width || 1) * scale));
        const h = Math.max(1, Math.round((bitmap.height || 1) * scale));
        const canvas = document.createElement("canvas");
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext("2d");
        if (!ctx) return;
        ctx.drawImage(bitmap, 0, 0, w, h);
        const imgData = ctx.getImageData(0, 0, w, h);
        const decoded = jsQR(imgData.data, imgData.width, imgData.height);
        if (totpImgSessionRef.current !== reqId) return;
        if (!decoded?.data || !applyScannedTotpQr(decoded.data)) {
          setError(dict.profileDialog.totpQrInvalid);
        }
      } finally {
        bitmap.close();
      }
    } catch {
      if (totpImgSessionRef.current === reqId) {
        setError(dict.profileDialog.totpQrInvalid);
      }
    }
  };

  const handleProbeCachedGateways = async () => {
    if (!editing || editing.cachedGateways.length === 0) return;
    const reqId = ++gwProbeSessionRef.current;
    setProbingGw(true);
    try {
      const res = await vpnApi.probeGatewaysLatency(editing.cachedGateways);
      if (gwProbeSessionRef.current !== reqId) return;
      const map: Record<string, number | null> = {};
      for (const item of res) {
        map[item.host] = item.latencyMs;
      }
      setGwLatencies(map);
    } catch {
      // Ignore transient network errors during manual probe
    } finally {
      if (gwProbeSessionRef.current === reqId) setProbingGw(false);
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

    if (saving) return;
    const opGen = ++opGenRef.current;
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
        environment,
        serverCertPin: serverCertPin.trim(),
        notes: notes.trim(),
        customIncludeRoutes: parseList(customIncludeRoutes),
        customExcludeRoutes: parseList(customExcludeRoutes),
        customDns: parseList(customDns),
        postConnectHook: postConnectHook.trim(),
        postDisconnectHook: postDisconnectHook.trim(),
        clientCertPath: clientCertPath.trim(),
        clientCertPassword: editing
          ? clientCertPassword.length > 0
            ? clientCertPassword
            : null
          : clientCertPassword || null,
      });
      if (opGenRef.current !== opGen) return;
      setPassword("");
      setTotpSecret("");
      setClientCertPassword("");
      onClose();
    } catch (err) {
      if (opGenRef.current === opGen) setError(String(err));
    } finally {
      if (opGenRef.current === opGen) setSaving(false);
    }
  };

  const t = dict.profileDialog;
  const isManaged = Boolean(editing?.managed);

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog"
      aria-labelledby="profile-dialog-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <form onSubmit={handleSubmit} noValidate>
        <div className="dialog-header">
          <h2 id="profile-dialog-title" className="dialog-title">
            {editing ? t.editTitle : t.createTitle}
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
          {error && (
            <div className="notice-banner error" role="alert">
              {error}
            </div>
          )}

          {editing?.managed && (
            <div className="notice-banner" role="status">
              {t.managedProfileNotice}
            </div>
          )}

          {!editing && (
            <details className="disclosure-group">
              <summary className="disclosure-summary">{t.importCliSummary}</summary>
              <div className="disclosure-body">
                <div className="cli-import-row">
                  <input
                    id="prof-cli-import"
                    type="text"
                    aria-label={t.importCliSummary}
                    className="text-input mono"
                    value={cliInput}
                    onChange={(e) => setCliInput(e.target.value)}
                    placeholder={t.importCliPlaceholder}
                    spellCheck={false}
                  />
                </div>
                <div className="totp-qr-row">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      const draft = parseOpenConnectCliCommand(cliInput);
                      if (!draft) {
                        setError(t.importInvalid);
                        setImportNotice(null);
                        return;
                      }
                      setError(null);
                      setName(draft.name);
                      setProtocol(draft.protocol);
                      setServer(draft.server);
                      setUseDirectGateway(draft.useDirectGateway);
                      setAuthGroup(draft.authGroup);
                      setUsername(draft.username);
                      setServerCertPin(draft.serverCertPin);
                      setNotes(draft.notes);
                      setImportNotice(t.importCliSuccess);
                    }}
                  >
                    {t.importCliApplyBtn}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={saving}
                    onClick={() => xmlFileRef.current?.click()}
                  >
                    {t.importXmlFileBtn}
                  </button>
                  <input
                    ref={xmlFileRef}
                    type="file"
                    accept=".xml,application/xml,text/xml"
                    style={{ display: "none" }}
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      e.target.value = "";
                      if (!f || saving) return;
                      if (f.size > 5 * 1024 * 1024) {
                        setError(t.importInvalid);
                        return;
                      }
                      const opGen = ++opGenRef.current;
                      let drafts;
                      try {
                        const text = await f.text();
                        if (opGenRef.current !== opGen) return;
                        drafts = parseCiscoAnyConnectXml(text).slice(0, 256);
                      } catch {
                        if (opGenRef.current === opGen) setError(t.importInvalid);
                        return;
                      }
                      if (drafts.length === 0) {
                        setError(t.importInvalid);
                        return;
                      }
                      setError(null);
                      if (drafts.length === 1 || !onImportBatch) {
                        const d = drafts[0];
                        setName(d.name);
                        setProtocol(d.protocol);
                        setServer(d.server);
                        setUseDirectGateway(d.useDirectGateway);
                        setAuthGroup(d.authGroup);
                        setNotes(d.notes);
                        setImportNotice(t.importXmlSuccess.replace("{count}", "1"));
                      } else {
                        setSaving(true);
                        try {
                          const count = await onImportBatch(drafts.map(draftToSaveProfileInput));
                          if (opGenRef.current !== opGen) return;
                          setImportNotice(t.importXmlSuccess.replace("{count}", String(count)));
                          onClose();
                        } catch (saveErr) {
                          if (opGenRef.current === opGen) setError(String(saveErr));
                        } finally {
                          if (opGenRef.current === opGen) setSaving(false);
                        }
                      }
                    }}
                  />
                </div>
                {importNotice && <span className="field-help">{importNotice}</span>}
              </div>
            </details>
          )}

          <div className="field">
            <label htmlFor="prof-name">{t.nameLabel}</label>
            <input
              id="prof-name"
              type="text"
              className="text-input"
              value={name}
              disabled={isManaged}
              onChange={(e) => setName(e.target.value)}
              placeholder={t.namePlaceholder}
              required
            />
          </div>

          <div className="field-grid-2">
            <div className="field">
              <label htmlFor="prof-protocol">{t.protocolLabel}</label>
              <AppSelect<VpnProtocol>
                id="prof-protocol"
                ariaLabel={t.protocolLabel}
                fullWidth
                disabled={isManaged}
                value={protocol}
                options={protocolSelectOptions}
                onChange={(v) => setProtocol(v)}
              />
            </div>

            <div className="field">
              <label htmlFor="prof-env">{t.environmentLabel}</label>
              <AppSelect<ProfileEnvironment>
                id="prof-env"
                ariaLabel={t.environmentLabel}
                fullWidth
                disabled={isManaged}
                value={environment}
                options={envSelectOptions}
                onChange={(v) => setEnvironment(v)}
              />
            </div>
          </div>

          <div className="field">
            <label htmlFor="prof-server">{t.serverLabel}</label>
            <input
              id="prof-server"
              type="text"
              className="text-input mono"
              value={server}
              disabled={isManaged}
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
                disabled={isManaged}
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
                          if (Object.hasOwn(gwLatencies, g.host)) {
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
                    onClick={async () => {
                      setError(null);
                      try {
                        await onClearGatewayCache(editing.id);
                      } catch (err) {
                        setError(String(err));
                      }
                    }}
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
                    onClick={async () => {
                      setError(null);
                      try {
                        await onClearPassword(editing.id);
                      } catch (err) {
                        setError(String(err));
                      }
                    }}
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
                  autoComplete="off"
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
            onToggle={(e) => {
              const isOpen = (e.currentTarget as HTMLDetailsElement).open;
              setAdvancedOpen(isOpen);
              if (!isOpen) stopTotpCamera();
            }}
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
                      onClick={async () => {
                        setError(null);
                        try {
                          await onClearTotp(editing.id);
                        } catch (err) {
                          setError(String(err));
                        }
                      }}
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
                        const codeVal = liveTotp.code;
                        try {
                          await vpnApi.copySecretToClipboard(codeVal, 45);
                          setTotpCopied(true);
                          if (totpCopyTimerRef.current !== null) {
                            window.clearTimeout(totpCopyTimerRef.current);
                          }
                          totpCopyTimerRef.current = window.setTimeout(() => {
                            totpCopyTimerRef.current = null;
                            setTotpCopied(false);
                          }, 1600);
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
                  <div className="qr-video-frame" style={{ maxHeight: 190 }}>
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
                  disabled={isManaged}
                  onChange={(e) => setAuthGroup(e.target.value)}
                  placeholder={t.authGroupPlaceholder}
                />
              </div>

              <div className="field">
                <div className="field-label-row">
                  <label htmlFor="prof-pin">{t.certPinLabel}</label>
                  {!isManaged && (
                    <button
                      type="button"
                      className="inline-link-btn"
                      disabled={fetchingPin || !server.trim()}
                      onClick={async () => {
                        const reqId = ++pinFetchSessionRef.current;
                        setFetchingPin(true);
                        setError(null);
                        try {
                          const info = await vpnApi.inspectServerCertificate(server.trim());
                          if (pinFetchSessionRef.current !== reqId) return;
                          setServerCertPin(info.pinSha256);
                          setCertInspection(info);
                        } catch (err) {
                          if (pinFetchSessionRef.current !== reqId) return;
                          setError(String(err));
                        } finally {
                          if (pinFetchSessionRef.current === reqId) setFetchingPin(false);
                        }
                      }}
                    >
                      {fetchingPin ? t.fetchingPinLabel : t.fetchPinBtn}
                    </button>
                  )}
                </div>
                <input
                  id="prof-pin"
                  type="text"
                  className="text-input mono"
                  value={serverCertPin}
                  disabled={isManaged}
                  onChange={(e) => setServerCertPin(e.target.value)}
                  placeholder={t.certPinPlaceholder}
                  spellCheck={false}
                />
                {certInspection && (
                  <span className="field-help">
                    {t.certInspectSummary
                      .replace("{cn}", certInspection.subjectCn || certInspection.host)
                      .replace("{issuer}", certInspection.issuerCn || "—")
                      .replace("{expires}", certInspection.notAfter || "—")}
                  </span>
                )}
              </div>

              <div className="field">
                <div className="field-label-row">
                  <label htmlFor="prof-client-cert">{t.clientCertLabel}</label>
                  {!isAndroid && !isManaged && (
                    <button
                      type="button"
                      className="inline-link-btn"
                      onClick={async () => {
                        try {
                          const chosen = await vpnApi.pickFile([
                            { name: "Certificates", extensions: ["p12", "pfx", "pem", "crt"] },
                          ]);
                          if (chosen) setClientCertPath(chosen);
                        } catch {
                          // Ignore canceled/failed file picker
                        }
                      }}
                    >
                      {dict.common.browse}
                    </button>
                  )}
                </div>
                <input
                  id="prof-client-cert"
                  type="text"
                  className="text-input mono"
                  value={clientCertPath}
                  disabled={isManaged}
                  onChange={(e) => setClientCertPath(e.target.value)}
                  placeholder={t.clientCertPlaceholder}
                  spellCheck={false}
                />
              </div>

              {clientCertPath.trim().length > 0 && (
                <div className="field">
                  <div className="field-label-row">
                    <label htmlFor="prof-client-cert-pass">{t.clientCertPassLabel}</label>
                    {editing?.hasClientCertPassword && onClearCertPassword && (
                      <button
                        type="button"
                        className="inline-link-btn"
                        onClick={async () => {
                          setError(null);
                          try {
                            await onClearCertPassword(editing.id);
                          } catch (err) {
                            setError(String(err));
                          }
                        }}
                      >
                        {t.clearSavedPassword}
                      </button>
                    )}
                  </div>
                  <input
                    id="prof-client-cert-pass"
                    type="password"
                    className="text-input"
                    value={clientCertPassword}
                    onChange={(e) => setClientCertPassword(e.target.value)}
                    placeholder={
                      editing?.hasClientCertPassword
                        ? t.passwordPlaceholderSaved
                        : t.clientCertPassPlaceholder
                    }
                    autoComplete="off"
                  />
                </div>
              )}

              <div className="field">
                <label htmlFor="prof-inc-routes">{t.customIncludeRoutesLabel}</label>
                <input
                  id="prof-inc-routes"
                  type="text"
                  className="text-input mono"
                  value={customIncludeRoutes}
                  disabled={isManaged}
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
                  disabled={isManaged}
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
                  disabled={isManaged}
                  onChange={(e) => setCustomDns(e.target.value)}
                  placeholder={t.customDnsPlaceholder}
                  spellCheck={false}
                />
              </div>

              {!isAndroid && !isManaged && (
                <>
                  <div className="field">
                    <label htmlFor="prof-post-connect">{t.postConnectHookLabel}</label>
                    <input
                      id="prof-post-connect"
                      type="text"
                      className="text-input mono"
                      value={postConnectHook}
                      onChange={(e) => setPostConnectHook(e.target.value)}
                      placeholder={t.postConnectHookPlaceholder}
                      spellCheck={false}
                    />
                  </div>

                  <div className="field">
                    <label htmlFor="prof-post-disconnect">{t.postDisconnectHookLabel}</label>
                    <input
                      id="prof-post-disconnect"
                      type="text"
                      className="text-input mono"
                      value={postDisconnectHook}
                      onChange={(e) => setPostDisconnectHook(e.target.value)}
                      placeholder={t.postDisconnectHookPlaceholder}
                      spellCheck={false}
                    />
                    {!desktopHooksEnabled && (postConnectHook.trim() || postDisconnectHook.trim()) && (
                      <span className="field-help">{t.hooksDisabledHint}</span>
                    )}
                  </div>
                </>
              )}

              <div className="field">
                <label htmlFor="prof-notes">{t.notesLabel}</label>
                <input
                  id="prof-notes"
                  type="text"
                  className="text-input"
                  value={notes}
                  disabled={isManaged}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder={t.notesPlaceholder}
                />
              </div>
            </div>
          </details>
        </div>

        <div className={`dialog-footer ${editing && !isManaged && onDuplicate ? "dialog-footer-split" : ""}`}>
          {editing && !isManaged && onDuplicate && (
            <button
              type="button"
              className="btn"
              disabled={saving}
              onClick={async () => {
                if (saving) return;
                const opGen = ++opGenRef.current;
                setSaving(true);
                try {
                  await onDuplicate(editing.id);
                  if (opGenRef.current === opGen) onClose();
                } catch (err) {
                  if (opGenRef.current === opGen) setError(String(err));
                } finally {
                  if (opGenRef.current === opGen) setSaving(false);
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
