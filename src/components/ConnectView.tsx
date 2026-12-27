import { useEffect, useMemo, useRef, useState } from "react";
import type { Dictionary } from "../i18n";
import { vpnApi } from "../services/tauriApi";
import {
  PROTOCOL_OPTIONS,
  type EnvironmentInfo,
  type LogEntry,
  type TotpCodeSnapshot,
  type VpnProfile,
  type VpnStatusSnapshot,
} from "../types/vpn";
import { AppSelect } from "./AppSelect";
import {
  IconCheck,
  IconCopy,
  IconDownload,
  IconEdit,
  IconEye,
  IconEyeOff,
  IconInfo,
  IconLock,
  IconPlus,
  IconQr,
  IconRefresh,
  IconStar,
  IconStatusGlyph,
  IconTrash,
} from "./Icons";

interface ConnectViewProps {
  profiles: VpnProfile[];
  activeProfileId: string | null;
  status: VpnStatusSnapshot;
  envInfo: EnvironmentInfo | null;
  logs: LogEntry[];
  autoReadSmsOtp?: boolean;
  receivedSmsOtp?: { code: string; seq: number } | null;
  setupHint?: string | null;
  dict: Dictionary;
  onSelectProfile: (id: string) => void;
  onTogglePin: (id: string) => void;
  onAddProfile: () => void;
  onImportQr: () => void;
  onShareProfileQr: (profile: VpnProfile) => void;
  onEditProfile: (profile: VpnProfile) => void;
  onDeleteProfile: (profile: VpnProfile) => void;
  onConnect: (profileId: string, oneTimePassword?: string) => Promise<void>;
  onDisconnect: () => Promise<void>;
  onSubmitSms: (code: string) => Promise<void>;
  onSubmitSaml: (cookie: string) => Promise<void>;
  onOpenExternalUrl: (url: string) => Promise<void>;
  onSelectGateway: (gatewayName: string) => Promise<void>;
  onRespondCert: (accept: boolean, savePin: boolean, pin?: string | null) => Promise<void>;
  onOpenLogs: () => void;
  onRefreshEnv: () => Promise<void>;
  onLaunchSetup: () => Promise<void>;
}

function formatDuration(epochMs: number | null, nowMs: number): string {
  if (!epochMs) return "00:00:00";
  const totalSec = Math.max(0, Math.floor((nowMs - epochMs) / 1000));
  const h = String(Math.floor(totalSec / 3600)).padStart(2, "0");
  const m = String(Math.floor((totalSec % 3600) / 60)).padStart(2, "0");
  const s = String(totalSec % 60).padStart(2, "0");
  return `${h}:${m}:${s}`;
}

function formatBytes(bytes: number | undefined): string {
  const b = bytes ?? 0;
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatRate(bps: number | undefined): string {
  const b = bps ?? 0;
  if (b < 1024) return `${b} B/s`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB/s`;
  return `${(b / (1024 * 1024)).toFixed(1)} MB/s`;
}

export function ConnectView({
  profiles,
  activeProfileId,
  status,
  envInfo,
  logs,
  autoReadSmsOtp = true,
  receivedSmsOtp = null,
  setupHint = null,
  dict,
  onSelectProfile,
  onTogglePin,
  onAddProfile,
  onImportQr,
  onShareProfileQr,
  onEditProfile,
  onDeleteProfile,
  onConnect,
  onDisconnect,
  onSubmitSms,
  onSubmitSaml,
  onOpenExternalUrl,
  onSelectGateway,
  onRespondCert,
  onOpenLogs,
  onRefreshEnv,
  onLaunchSetup,
}: ConnectViewProps) {
  const [search, setSearch] = useState("");
  const [oneTimePassword, setOneTimePassword] = useState("");
  const [showQuickPassword, setShowQuickPassword] = useState(false);
  const [smsCode, setSmsCode] = useState("");
  const [smsAutoFilled, setSmsAutoFilled] = useState(false);
  const [samlCookie, setSamlCookie] = useState("");
  const [selectedGateway, setSelectedGateway] = useState("");
  const [saveCertPin, setSaveCertPin] = useState(true);
  const [actionError, setActionError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(Date.now());
  const [ipCopied, setIpCopied] = useState(false);
  const [liveTotp, setLiveTotp] = useState<TotpCodeSnapshot | null>(null);
  const [totpCopied, setTotpCopied] = useState(false);
  const [gatewayLatencies, setGatewayLatencies] = useState<Record<string, number | null>>({});
  const [probingGateways, setProbingGateways] = useState(false);
  const smsInputRef = useRef<HTMLInputElement>(null);
  const smsSubmitBtnRef = useRef<HTMLButtonElement>(null);

  const selectedProfile = useMemo(
    () => profiles.find((p) => p.id === activeProfileId) ?? profiles[0] ?? null,
    [profiles, activeProfileId]
  );

  const filteredProfiles = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = !q
      ? profiles
      : profiles.filter(
          (p) =>
            p.name.toLowerCase().includes(q) ||
            p.server.toLowerCase().includes(q) ||
            p.username.toLowerCase().includes(q)
        );
    return [...list].sort((a, b) => Number(Boolean(b.pinned)) - Number(Boolean(a.pinned)));
  }, [profiles, search]);

  useEffect(() => {
    if (status.state !== "connected") return;
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [status.state]);

  useEffect(() => {
    if (!selectedProfile?.hasTotpSecret) {
      setLiveTotp(null);
      return;
    }
    let active = true;
    const poll = async () => {
      try {
        const snap = await vpnApi.getProfileTotpCode(selectedProfile.id);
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
  }, [selectedProfile?.id, selectedProfile?.hasTotpSecret]);

  const probePendingGateways = async (gws: typeof status.pendingGateways) => {
    if (gws.length === 0) return;
    setProbingGateways(true);
    try {
      const results = await vpnApi.probeGatewaysLatency(gws);
      const next: Record<string, number | null> = {};
      for (const r of results) {
        next[r.host] = r.latencyMs;
      }
      setGatewayLatencies(next);
    } finally {
      setProbingGateways(false);
    }
  };

  useEffect(() => {
    if (status.state === "waiting_for_sms") {
      setSmsCode("");
      setSmsAutoFilled(false);
      window.setTimeout(() => smsInputRef.current?.focus(), 60);
    }
    if (status.state === "waiting_for_gateway_selection" && status.pendingGateways.length > 0) {
      setSelectedGateway(status.pendingGateways[0].name);
      setGatewayLatencies({});
      void probePendingGateways(status.pendingGateways);
    }
  }, [status.state, status.pendingGateways]);

  useEffect(() => {
    if (status.state !== "waiting_for_sms" || !receivedSmsOtp?.code) return;
    setSmsCode(receivedSmsOtp.code);
    setSmsAutoFilled(true);
    window.setTimeout(() => smsSubmitBtnRef.current?.focus(), 60);
  }, [status.state, receivedSmsOtp]);

  const isBusyOrConnected =
    status.state === "connected" ||
    status.state === "connecting" ||
    status.state === "waiting_for_sms" ||
    status.state === "verifying_sms" ||
    status.state === "waiting_for_gateway_selection" ||
    status.state === "waiting_for_saml" ||
    status.state === "waiting_for_cert_approval";

  const statusGlyphKind: "connected" | "warning" | "error" | "idle" =
    status.state === "connected"
      ? "connected"
      : status.state === "error"
      ? "error"
      : status.state === "disconnected"
      ? "idle"
      : "warning";

  const statusBarClass =
    status.state === "connected"
      ? "status-bar connected"
      : status.state === "error"
      ? "status-bar error"
      : "status-bar";

  const handlePrimaryAction = async () => {
    setActionError(null);
    if (isBusyOrConnected) {
      await onDisconnect();
      return;
    }
    if (!selectedProfile) {
      onAddProfile();
      return;
    }
    try {
      await onConnect(selectedProfile.id, oneTimePassword || undefined);
      setOneTimePassword("");
    } catch (err) {
      setActionError(String(err));
    }
  };

  const handleSmsSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!smsCode.trim()) return;
    setActionError(null);
    try {
      await onSubmitSms(smsCode.trim());
      setSmsCode("");
    } catch (err) {
      setActionError(String(err));
    }
  };

  const primaryButtonLabel =
    status.state === "connected"
      ? dict.connect.disconnectBtn
      : isBusyOrConnected
      ? dict.connect.cancelBtn
      : status.state === "error"
      ? dict.connect.retryBtn
      : dict.connect.connectBtn;

  const primaryButtonClass =
    status.state === "connected"
      ? "btn btn-danger btn-lg"
      : isBusyOrConnected
      ? "btn btn-lg"
      : "btn btn-primary btn-lg";

  const protocolShort = (code: VpnProfile["protocol"]) =>
    PROTOCOL_OPTIONS.find((p) => p.value === code)?.short ?? code.toUpperCase();

  return (
    <div className="content-container">
      {envInfo && !envInfo.openconnectAvailable && (
        <div className="notice-banner error notice-banner-stack" role="alert">
          <div className="notice-banner-line">
            <IconInfo size={16} />
            <span>{dict.connect.openconnectMissing}</span>
          </div>
          {setupHint && <span className="field-help">{setupHint}</span>}
          <div className="banner-actions">
            <button type="button" className="btn btn-primary" onClick={() => void onLaunchSetup()}>
              <IconDownload size={14} />
              <span>{dict.connect.setupOpenConnectBtn}</span>
            </button>
            <button type="button" className="btn" onClick={() => void onRefreshEnv()}>
              <IconRefresh size={14} />
              <span>{dict.connect.rescanEngineBtn}</span>
            </button>
          </div>
        </div>
      )}

      {/* Unified Live Status & Telemetry Card (hidden when no profiles exist to avoid duplicate empty CTAs) */}
      {profiles.length > 0 && (
        <section className={statusBarClass} aria-live="polite">
          <div className="status-top-row">
            <div className="status-lead">
              <span className={`status-glyph ${statusGlyphKind}`} aria-hidden="true">
                <IconStatusGlyph state={statusGlyphKind} size={20} />
              </span>
              <div>
                <h1 className="status-title">{dict.status[status.state]}</h1>
                <p className="status-subtitle">
                  {status.message ||
                    (selectedProfile
                      ? `${selectedProfile.name} (${selectedProfile.server})`
                      : dict.connect.emptyTitle)}
                </p>
                {liveTotp && selectedProfile?.hasTotpSecret && (
                  <button
                    type="button"
                    className="totp-live-pill totp-live-pill-inline"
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
                    <span className="totp-live-tag">{dict.connect.totpBadge}</span>
                    <span className="totp-live-digits">
                      {liveTotp.code.slice(0, 3)} {liveTotp.code.slice(3)}
                    </span>
                    <span className="totp-live-ttl">{liveTotp.secondsRemaining}s</span>
                    {totpCopied ? <IconCheck size={12} /> : <IconCopy size={12} />}
                  </button>
                )}
              </div>
            </div>

            <button
              type="button"
              className={`${primaryButtonClass} status-primary-cta`}
              disabled={status.state === "disconnecting" || (!selectedProfile && !isBusyOrConnected)}
              onClick={handlePrimaryAction}
            >
              {primaryButtonLabel}
            </button>
          </div>

          {status.state === "connected" && (
            <div className="telemetry-inline" aria-label="Tunnel telemetry">
              <div className="telemetry-item">
                <span className="telemetry-label">{dict.connect.assignedIp}</span>
                <span className="telemetry-value telemetry-value-row">
                  <span>{status.assignedIp || "—"}</span>
                  {status.assignedIp && (
                    <button
                      type="button"
                      className="telemetry-copy-btn"
                      aria-label={dict.connect.copyIpLabel}
                      title={ipCopied ? dict.common.copied : dict.connect.copyIpLabel}
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(status.assignedIp);
                          setIpCopied(true);
                          window.setTimeout(() => setIpCopied(false), 1600);
                        } catch {
                          // ignore clipboard failure
                        }
                      }}
                    >
                      {ipCopied ? <IconCheck size={13} /> : <IconCopy size={13} />}
                    </button>
                  )}
                </span>
              </div>
              <div className="telemetry-item">
                <span className="telemetry-label">{dict.connect.tunnelMode}</span>
                <span className="telemetry-value">{status.tunnelProtocol || "TLS / ESP"}</span>
              </div>
              <div className="telemetry-item">
                <span className="telemetry-label">{dict.connect.duration}</span>
                <span className="telemetry-value">
                  {formatDuration(status.connectedAtEpochMs, nowMs)}
                </span>
              </div>
              {status.latencyMs != null && (
                <div className="telemetry-item">
                  <span className="telemetry-label">{dict.connect.latency}</span>
                  <span className="telemetry-value">{status.latencyMs} ms</span>
                </div>
              )}
              <div className="telemetry-item">
                <span className="telemetry-label">↓ {dict.connect.downloaded}</span>
                <span className="telemetry-value">
                  {formatBytes(status.rxBytes)}
                  {(status.rxBps ?? 0) > 0 ? ` (${formatRate(status.rxBps)})` : ""}
                </span>
              </div>
              <div className="telemetry-item">
                <span className="telemetry-label">↑ {dict.connect.uploaded}</span>
                <span className="telemetry-value">
                  {formatBytes(status.txBytes)}
                  {(status.txBps ?? 0) > 0 ? ` (${formatRate(status.txBps)})` : ""}
                </span>
              </div>
            </div>
          )}
        </section>
      )}

      {status.state === "waiting_for_saml" && (
        <section className="sms-panel" aria-label={dict.connect.samlTitle}>
          <h2 className="sms-title">{dict.connect.samlTitle}</h2>
          <p className="setting-desc">{dict.connect.samlDesc}</p>
          {status.pendingSamlUrl && (
            <div className="banner-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void onOpenExternalUrl(status.pendingSamlUrl!)}
              >
                {dict.connect.samlOpenBrowserBtn}
              </button>
            </div>
          )}
          <form
            className="sms-form"
            onSubmit={async (e) => {
              e.preventDefault();
              if (!samlCookie.trim()) return;
              setActionError(null);
              try {
                await onSubmitSaml(samlCookie.trim());
                setSamlCookie("");
              } catch (err) {
                setActionError(String(err));
              }
            }}
          >
            <input
              id="saml-cookie-input"
              type="text"
              aria-label={dict.connect.samlTitle}
              className="text-input mono"
              style={{ flex: "1 1 220px" }}
              value={samlCookie}
              onChange={(e) => setSamlCookie(e.target.value)}
              placeholder={dict.connect.samlCookiePlaceholder}
              spellCheck={false}
            />
            <button type="submit" className="btn btn-primary btn-lg" disabled={!samlCookie.trim()}>
              {dict.connect.samlSubmitBtn}
            </button>
          </form>
        </section>
      )}

      {actionError && (
        <div className="notice-banner error" role="alert">
          <IconInfo size={16} />
          <span>{actionError}</span>
        </div>
      )}

      {/* Inline SMS / OTP Challenge Card */}
      {status.state === "waiting_for_sms" && (
        <section className="sms-panel" aria-label={dict.connect.smsTitle}>
          <h2 className="sms-title">{dict.connect.smsTitle}</h2>
          <p className="setting-desc">
            {status.pendingSmsPrompt || dict.connect.smsCodePlaceholder}
          </p>
          {smsAutoFilled ? (
            <span className="tag saved" role="status">
              {dict.connect.smsAutoFilledBadge}
            </span>
          ) : envInfo?.os === "android" && autoReadSmsOtp ? (
            <p className="field-help" style={{ margin: 0 }}>
              {dict.connect.smsListeningHint}
            </p>
          ) : null}
          <form className="sms-form" onSubmit={handleSmsSubmit}>
            <label htmlFor="sms-otp-input" className="setting-title" style={{ position: "absolute", width: 1, height: 1, overflow: "hidden" }}>
              {dict.connect.smsCodeLabel}
            </label>
            <input
              ref={smsInputRef}
              id="sms-otp-input"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              className="text-input sms-input"
              value={smsCode}
              onChange={(e) => {
                setSmsCode(e.target.value);
                if (smsAutoFilled) setSmsAutoFilled(false);
              }}
              placeholder={dict.connect.smsCodePlaceholder}
            />
            <button ref={smsSubmitBtnRef} type="submit" className="btn btn-primary btn-lg">
              {dict.connect.smsSubmit}
            </button>
          </form>
        </section>
      )}

      {/* Inline Gateway Selection Card (Manual mode) */}
      {status.state === "waiting_for_gateway_selection" && status.pendingGateways.length > 0 && (
        <section className="sms-panel" aria-label={dict.connect.gatewayTitle}>
          <h2 className="sms-title">{dict.connect.gatewayTitle}</h2>
          <p className="setting-desc">{dict.connect.gatewayDesc}</p>
          <form
            className="sms-form"
            onSubmit={async (e) => {
              e.preventDefault();
              const chosen = selectedGateway || status.pendingGateways[0]?.name;
              if (!chosen) return;
              setActionError(null);
              try {
                await onSelectGateway(chosen);
              } catch (err) {
                setActionError(String(err));
              }
            }}
          >
            <div style={{ flex: "1 1 240px", minWidth: 0 }}>
              <AppSelect<string>
                id="gateway-picker-select"
                fullWidth
                ariaLabel={dict.connect.gatewaySelectLabel}
                value={selectedGateway || status.pendingGateways[0].name}
                onChange={(v) => setSelectedGateway(v)}
                options={status.pendingGateways.map((gw) => {
                  const hasProbe = gw.host in gatewayLatencies;
                  const ms = gatewayLatencies[gw.host];
                  const rttLabel = hasProbe
                    ? ms != null
                      ? `${ms} ms`
                      : dict.connect.gatewayUnreachable
                    : null;
                  const baseMeta = gw.host || (gw.priority !== null ? `p${gw.priority}` : "");
                  return {
                    value: gw.name,
                    label: gw.name,
                    meta: rttLabel ? (baseMeta ? `${rttLabel} • ${baseMeta}` : rttLabel) : baseMeta || undefined,
                  };
                })}
              />
            </div>
            <button
              type="button"
              className="btn btn-lg"
              disabled={probingGateways}
              onClick={() => void probePendingGateways(status.pendingGateways)}
            >
              <IconRefresh size={14} />
              <span>
                {probingGateways ? dict.connect.gatewayProbing : dict.connect.gatewayProbeBtn}
              </span>
            </button>
            <button type="submit" className="btn btn-primary btn-lg">
              {dict.connect.gatewaySubmit}
            </button>
          </form>
        </section>
      )}

      {/* Inline Certificate Approval Card */}
      {status.state === "waiting_for_cert_approval" && (
        <section className="sms-panel" aria-label={dict.connect.certTitle}>
          <h2 className="sms-title">{dict.connect.certTitle}</h2>
          <p className="setting-desc">
            <strong>{status.pendingCertServer}</strong> — {dict.connect.certDesc}
          </p>
          {status.pendingCertPin && (
            <div className="setting-mono">
              {dict.connect.certFingerprint}: {status.pendingCertPin}
            </div>
          )}
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={saveCertPin}
              onChange={(e) => setSaveCertPin(e.target.checked)}
            />
            <span className="setting-desc">{dict.connect.certSavePin}</span>
          </label>
          <div className="setting-control">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => onRespondCert(true, saveCertPin, status.pendingCertPin)}
            >
              {dict.common.confirm}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => onRespondCert(false, false, null)}
            >
              {dict.common.reject}
            </button>
          </div>
        </section>
      )}

      {/* Quick Password Input when selected profile doesn't have a saved password yet */}
      {selectedProfile && !selectedProfile.hasSavedPassword && !isBusyOrConnected && (
        <section className="section-block">
          <div className="setting-group">
            <div className="setting-row setting-row-stack">
              <div className="field">
                <label htmlFor="quick-connect-password">
                  {dict.connect.oneTimePasswordLabel} — {selectedProfile.name}
                </label>
                <div className="password-input-wrap">
                  <input
                    id="quick-connect-password"
                    type={showQuickPassword ? "text" : "password"}
                    className="text-input has-trailing-btn"
                    value={oneTimePassword}
                    placeholder={dict.connect.oneTimePasswordPlaceholder}
                    onChange={(e) => setOneTimePassword(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && oneTimePassword.length > 0) {
                        void handlePrimaryAction();
                      }
                    }}
                    autoComplete="current-password"
                  />
                  <button
                    type="button"
                    className="input-trailing-btn"
                    aria-label={showQuickPassword ? dict.common.hidePassword : dict.common.showPassword}
                    aria-pressed={showQuickPassword}
                    onClick={() => setShowQuickPassword((prev) => !prev)}
                  >
                    {showQuickPassword ? <IconEyeOff /> : <IconEye />}
                  </button>
                </div>
                <span className="field-help">{dict.connect.oneTimePasswordHelp}</span>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Multi-Server Profile List */}
      <section className="section-block">
        {profiles.length > 0 && (
          <div className="profiles-header">
            <h2 className="section-heading">
              {dict.connect.title} ({profiles.length})
            </h2>
            <div className="setting-control setting-control-inline">
              <button type="button" className="btn desktop-only" onClick={onOpenLogs}>
                {dict.connect.quickLogs} ({logs.length})
              </button>
              <button type="button" className="btn" onClick={onImportQr}>
                <IconQr size={14} />
                <span>{dict.connect.importQrBtn}</span>
              </button>
              <button type="button" className="btn" onClick={onAddProfile}>
                <IconPlus size={14} />
                <span>{dict.connect.addProfile}</span>
              </button>
            </div>
          </div>
        )}

        {profiles.length > 3 && (
          <div className="field">
            <label htmlFor="profile-search" style={{ position: "absolute", width: 1, height: 1, overflow: "hidden" }}>
              {dict.common.searchPlaceholder}
            </label>
            <input
              id="profile-search"
              type="search"
              className="text-input"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={dict.common.searchPlaceholder}
            />
          </div>
        )}

        {profiles.length === 0 ? (
          <div className="setting-group empty-hero-card">
            <div className="setting-row setting-row-stack">
              <h1 className="status-title">{dict.connect.emptyTitle}</h1>
              <p className="setting-desc" style={{ margin: 0 }}>{dict.connect.emptyDesc}</p>
              <div className="empty-hero-actions">
                <button type="button" className="btn btn-primary btn-lg" onClick={onAddProfile}>
                  <IconPlus size={16} />
                  <span>{dict.connect.addProfile}</span>
                </button>
                <button type="button" className="btn btn-lg" onClick={onImportQr}>
                  <IconQr size={16} />
                  <span>{dict.connect.importQrBtn}</span>
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div className="profile-list" role="list">
            {filteredProfiles.map((prof) => {
              const isSelected = selectedProfile?.id === prof.id;
              return (
                <div
                  key={prof.id}
                  role="listitem"
                  className={`profile-row ${isSelected ? "selected" : ""}`}
                >
                  <button
                    type="button"
                    className="profile-select-btn"
                    aria-pressed={isSelected}
                    disabled={isBusyOrConnected}
                    onClick={() => onSelectProfile(prof.id)}
                  >
                    <span className="profile-name-line">
                      <span className="profile-name">{prof.name}</span>
                      <span className="tag">{protocolShort(prof.protocol)}</span>
                      {prof.protocol === "gp" && (
                        <span className="tag">
                          {prof.useDirectGateway
                            ? dict.connect.directGatewayTag
                            : prof.cachedGateways.length > 0
                            ? `${dict.connect.portalTag} • ${prof.cachedGateways.length} GW`
                            : dict.connect.portalTag}
                        </span>
                      )}
                      {prof.hasSavedPassword ? (
                        <span className="tag saved">
                          <IconLock size={11} />
                          <span>{dict.connect.savedKeychainBadge}</span>
                        </span>
                      ) : (
                        <span className="tag">{dict.connect.noPasswordBadge}</span>
                      )}
                      {prof.hasTotpSecret && (
                        <span className="tag saved">{dict.connect.totpBadge}</span>
                      )}
                    </span>
                    <span className="profile-meta-row">
                      <span className="profile-meta">{prof.server}</span>
                      {prof.username && <span className="profile-user">{prof.username}</span>}
                    </span>
                  </button>

                  <div className="profile-actions">
                    <button
                      type="button"
                      className={`btn btn-ghost btn-icon ${prof.pinned ? "pin-active" : ""}`}
                      aria-label={`${prof.pinned ? dict.connect.unpinProfileLabel : dict.connect.pinProfileLabel} ${prof.name}`}
                      aria-pressed={Boolean(prof.pinned)}
                      title={prof.pinned ? dict.connect.unpinProfileLabel : dict.connect.pinProfileLabel}
                      onClick={() => onTogglePin(prof.id)}
                    >
                      <IconStar filled={Boolean(prof.pinned)} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-icon"
                      aria-label={`${dict.connect.shareQrLabel} ${prof.name}`}
                      title={dict.connect.shareQrLabel}
                      onClick={() => onShareProfileQr(prof)}
                    >
                      <IconQr />
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-icon"
                      aria-label={`${dict.common.edit} ${prof.name}`}
                      title={dict.common.edit}
                      disabled={isBusyOrConnected}
                      onClick={() => onEditProfile(prof)}
                    >
                      <IconEdit />
                    </button>
                    <button
                      type="button"
                      className="btn btn-ghost btn-icon"
                      aria-label={`${dict.common.delete} ${prof.name}`}
                      title={dict.common.delete}
                      disabled={isBusyOrConnected}
                      onClick={() => onDeleteProfile(prof)}
                    >
                      <IconTrash />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
