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
  sessionExpiryWarnMinutes?: number;
  setupHint?: string | null;
  pauseTotpPolling?: boolean;
  dict: Dictionary;
  onSelectProfile: (id: string) => void | Promise<void>;
  onTogglePin: (id: string) => void | Promise<void>;
  onAddProfile: () => void;
  onImportQr: () => void;
  onShareProfileQr: (profile: VpnProfile) => void;
  onEditProfile: (profile: VpnProfile) => void;
  onDeleteProfile: (profile: VpnProfile) => void | Promise<void>;
  onConnect: (profileId: string, oneTimePassword?: string) => Promise<void>;
  onDisconnect: () => Promise<void>;
  onRefreshSession?: () => Promise<void>;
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
  sessionExpiryWarnMinutes = 10,
  setupHint = null,
  pauseTotpPolling = false,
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
  onRefreshSession,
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
  const [envFilter, setEnvFilter] = useState<string>("all");
  const [bwHistory, setBwHistory] = useState<{ rx: number; tx: number }[]>([]);
  const [oneTimePassword, setOneTimePassword] = useState("");
  const [showQuickPassword, setShowQuickPassword] = useState(false);
  const [smsCode, setSmsCode] = useState("");
  const [smsAutoFilled, setSmsAutoFilled] = useState(false);
  const [samlCookie, setSamlCookie] = useState("");
  const [selectedGateway, setSelectedGateway] = useState("");
  const [saveCertPin, setSaveCertPin] = useState(true);
  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(Date.now());
  const [ipCopied, setIpCopied] = useState(false);
  const [liveTotp, setLiveTotp] = useState<TotpCodeSnapshot | null>(null);
  const [totpCopied, setTotpCopied] = useState(false);
  const [gatewayLatencies, setGatewayLatencies] = useState<Record<string, number | null>>({});
  const [probingGateways, setProbingGateways] = useState(false);
  const smsInputRef = useRef<HTMLInputElement>(null);
  const smsSubmitBtnRef = useRef<HTMLButtonElement>(null);
  const gwProbeGenRef = useRef<number>(0);
  const actionBusyRef = useRef<boolean>(false);
  const ipCopyTimerRef = useRef<number | null>(null);
  const totpCopyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (ipCopyTimerRef.current !== null) window.clearTimeout(ipCopyTimerRef.current);
      if (totpCopyTimerRef.current !== null) window.clearTimeout(totpCopyTimerRef.current);
    };
  }, []);

  const runAction = async (fn: () => Promise<void>) => {
    if (actionBusyRef.current) return;
    actionBusyRef.current = true;
    setActionBusy(true);
    setActionError(null);
    try {
      await fn();
    } catch (err) {
      setActionError(String(err));
    } finally {
      actionBusyRef.current = false;
      setActionBusy(false);
    }
  };

  const selectedProfile = useMemo(
    () => profiles.find((p) => p.id === activeProfileId) ?? profiles[0] ?? null,
    [profiles, activeProfileId]
  );

  const isBusyOrConnected =
    status.state === "connected" ||
    status.state === "connecting" ||
    status.state === "disconnecting" ||
    status.state === "waiting_for_sms" ||
    status.state === "verifying_sms" ||
    status.state === "waiting_for_gateway_selection" ||
    status.state === "waiting_for_saml" ||
    status.state === "waiting_for_cert_approval";

  const activeStatusProfile = useMemo(() => {
    if (isBusyOrConnected && status.activeProfileId) {
      return profiles.find((p) => p.id === status.activeProfileId) ?? selectedProfile;
    }
    return selectedProfile;
  }, [isBusyOrConnected, status.activeProfileId, profiles, selectedProfile]);

  const availableEnvs = useMemo(() => {
    const present = new Set<string>();
    for (const p of profiles) {
      if (p.environment) present.add(p.environment);
    }
    return ["production", "staging", "client", "personal"].filter((e) => present.has(e));
  }, [profiles]);

  const envLabel = (env?: string): string | null => {
    if (env === "production") return dict.connect.envProduction;
    if (env === "staging") return dict.connect.envStaging;
    if (env === "client") return dict.connect.envClient;
    if (env === "personal") return dict.connect.envPersonal;
    return null;
  };

  const filteredProfiles = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = profiles.filter((p) => {
      if (envFilter !== "all" && (p.environment || "") !== envFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.server.toLowerCase().includes(q) ||
        p.username.toLowerCase().includes(q)
      );
    });
    return [...list].sort((a, b) => Number(Boolean(b.pinned)) - Number(Boolean(a.pinned)));
  }, [profiles, search, envFilter]);

  useEffect(() => {
    if (status.state !== "connected") {
      setBwHistory([]);
      return;
    }
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [status.state]);

  useEffect(() => {
    if (status.state !== "connected") return;
    setBwHistory((prev) => {
      const next = [...prev, { rx: status.rxBps ?? 0, tx: status.txBps ?? 0 }];
      return next.length > 30 ? next.slice(next.length - 30) : next;
    });
  }, [status.state, status.rxBps, status.txBps, status.rxBytes, status.txBytes]);

  const sparklineGeometry = useMemo(() => {
    const samples =
      bwHistory.length >= 2
        ? bwHistory
        : [
            { rx: (status.rxBps ?? 0) * 0.65, tx: (status.txBps ?? 0) * 0.6 },
            { rx: status.rxBps ?? 0, tx: status.txBps ?? 0 },
          ];
    const w = 280;
    const h = 38;
    const maxVal = Math.max(
      1024,
      ...samples.map((s) => Math.max(s.rx, s.tx))
    );
    const step = w / Math.max(1, samples.length - 1);
    const toPoints = (key: "rx" | "tx") =>
      samples
        .map((s, idx) => {
          const x = (idx * step).toFixed(1);
          const y = (h - 3 - (s[key] / maxVal) * (h - 8)).toFixed(1);
          return `${x},${y}`;
        })
        .join(" ");
    const rxPoints = toPoints("rx");
    const txPoints = toPoints("tx");
    const rxArea = `0,${h} ${rxPoints} ${w},${h}`;
    return { w, h, rxPoints, txPoints, rxArea };
  }, [bwHistory, status.rxBps, status.txBps]);

  useEffect(() => {
    setLiveTotp(null);
    if (pauseTotpPolling || !activeStatusProfile?.hasTotpSecret) {
      return;
    }
    let active = true;
    let fetching = false;
    let expiresAtMs = 0;
    const fetchOnce = async () => {
      if (!active || fetching || document.visibilityState === "hidden") return;
      fetching = true;
      try {
        const snap = await vpnApi.getProfileTotpCode(activeStatusProfile.id);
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
  }, [pauseTotpPolling, activeStatusProfile?.id, activeStatusProfile?.hasTotpSecret]);

  const probePendingGateways = async (gws: typeof status.pendingGateways) => {
    if (gws.length === 0) return;
    const gen = ++gwProbeGenRef.current;
    setProbingGateways(true);
    try {
      const results = await vpnApi.probeGatewaysLatency(gws);
      if (gwProbeGenRef.current !== gen) return;
      const next: Record<string, number | null> = {};
      for (const r of results) {
        next[r.host] = r.latencyMs;
      }
      setGatewayLatencies(next);
    } catch {
      // Ignore transient network failures during latency probing
    } finally {
      if (gwProbeGenRef.current === gen) setProbingGateways(false);
    }
  };

  useEffect(() => {
    // Prevent cross-profile one-time password leakage when switching selected profiles
    setOneTimePassword("");
    setShowQuickPassword(false);
  }, [selectedProfile?.id]);

  useEffect(() => {
    if (envFilter !== "all" && !availableEnvs.includes(envFilter)) {
      setEnvFilter("all");
    }
  }, [envFilter, availableEnvs]);

  useEffect(() => {
    if (status.state !== "disconnected") {
      setOneTimePassword("");
      setShowQuickPassword(false);
    }
    if (status.state !== "waiting_for_saml") {
      setSamlCookie("");
    }
    if (status.state === "waiting_for_sms") {
      setSmsCode("");
      setSmsAutoFilled(false);
      const timer = window.setTimeout(() => smsInputRef.current?.focus(), 60);
      return () => window.clearTimeout(timer);
    } else {
      setSmsCode("");
      setSmsAutoFilled(false);
    }
  }, [status.state]);

  const pendingGatewaysKey = status.pendingGateways
    .map((g) => `${g.name}|${g.host}`)
    .join(",");

  useEffect(() => {
    if (status.state === "waiting_for_gateway_selection" && status.pendingGateways.length > 0) {
      setSelectedGateway(status.pendingGateways[0].name);
      setGatewayLatencies({});
      void probePendingGateways(status.pendingGateways);
    } else {
      gwProbeGenRef.current += 1;
      setProbingGateways(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status.state, pendingGatewaysKey]);

  useEffect(() => {
    if (status.state !== "waiting_for_sms" || !receivedSmsOtp?.code) return;
    setSmsCode(receivedSmsOtp.code);
    setSmsAutoFilled(true);
    const timer = window.setTimeout(() => smsSubmitBtnRef.current?.focus(), 60);
    return () => window.clearTimeout(timer);
  }, [status.state, receivedSmsOtp]);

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
    setShowQuickPassword(false);
    if (isBusyOrConnected) {
      await runAction(() => onDisconnect());
      return;
    }
    if (!selectedProfile) {
      onAddProfile();
      return;
    }
    const targetId = selectedProfile.id;
    const otpPw = oneTimePassword || undefined;
    await runAction(async () => {
      await onConnect(targetId, otpPw);
      setOneTimePassword("");
    });
  };

  const handleSmsSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = smsCode.trim();
    if (!trimmed) return;
    await runAction(async () => {
      await onSubmitSms(trimmed);
      setSmsCode("");
    });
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

  const expiryRemainingSecs =
    status.state === "connected" && status.sessionExpiresAtEpochMs
      ? Math.floor((status.sessionExpiresAtEpochMs - nowMs) / 1000)
      : null;

  const showExpiryWarning =
    status.state === "connected" &&
    sessionExpiryWarnMinutes > 0 &&
    expiryRemainingSecs != null &&
    expiryRemainingSecs > 0 &&
    expiryRemainingSecs <= sessionExpiryWarnMinutes * 60;

  const formatRemaining = (secs: number) => {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}m ${String(s).padStart(2, "0")}s`;
  };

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
            {!envInfo.lockedSettings?.includes("openconnectPath") && (
              <button type="button" className="btn btn-primary" onClick={() => void onLaunchSetup()}>
                <IconDownload size={14} />
                <span>{dict.connect.setupOpenConnectBtn}</span>
              </button>
            )}
            <button type="button" className="btn" onClick={() => void onRefreshEnv()}>
              <IconRefresh size={14} />
              <span>{dict.connect.rescanEngineBtn}</span>
            </button>
          </div>
        </div>
      )}

      {/* Unified Live Status & Telemetry Card (hidden when no profiles exist to avoid duplicate empty CTAs) */}
      {profiles.length > 0 && (
        <section className={statusBarClass}>
          <div className="status-top-row">
            <div className="status-lead">
              <span className={`status-glyph ${statusGlyphKind}`} aria-hidden="true">
                <IconStatusGlyph state={statusGlyphKind} size={20} />
              </span>
              <div>
                <div aria-live="polite" aria-atomic="true">
                  <h1 className="status-title">{dict.status[status.state]}</h1>
                  <p className="status-subtitle">
                    {status.message ||
                      (selectedProfile
                        ? `${selectedProfile.name} (${selectedProfile.server})`
                        : dict.connect.emptyTitle)}
                  </p>
                </div>
                {liveTotp && activeStatusProfile?.hasTotpSecret && (
                  <button
                    type="button"
                    className="totp-live-pill totp-live-pill-inline"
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
              disabled={actionBusy || status.state === "disconnecting" || (!selectedProfile && !isBusyOrConnected)}
              onClick={() => void handlePrimaryAction()}
            >
              {primaryButtonLabel}
            </button>
          </div>

          {status.state === "connected" && (
            <div className="telemetry-inline" aria-label={dict.connect.tunnelTelemetryLabel}>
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
                          if (ipCopyTimerRef.current !== null) {
                            window.clearTimeout(ipCopyTimerRef.current);
                          }
                          ipCopyTimerRef.current = window.setTimeout(() => {
                            ipCopyTimerRef.current = null;
                            setIpCopied(false);
                          }, 1600);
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

          {showExpiryWarning && expiryRemainingSecs != null && (
            <div className="expiry-warn-bar" role="status">
              <span>
                {dict.connect.sessionExpiringWarn.replace(
                  "{time}",
                  formatRemaining(expiryRemainingSecs)
                )}
              </span>
              {onRefreshSession && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={actionBusy}
                  onClick={() => void runAction(() => onRefreshSession())}
                >
                  <IconRefresh size={12} />
                  <span>{dict.connect.refreshSessionBtn}</span>
                </button>
              )}
            </div>
          )}

          {status.state === "connected" && (
            <div className="bandwidth-sparkline-wrap" aria-hidden="true">
              <svg
                className="bandwidth-sparkline"
                viewBox={`0 0 ${sparklineGeometry.w} ${sparklineGeometry.h}`}
                preserveAspectRatio="none"
              >
                <polygon points={sparklineGeometry.rxArea} className="spark-area-rx" />
                <polyline points={sparklineGeometry.rxPoints} className="spark-line-rx" />
                <polyline points={sparklineGeometry.txPoints} className="spark-line-tx" />
              </svg>
            </div>
          )}

          {status.state === "connected" &&
            Boolean(
              status.gatewayIp ||
                status.mtu ||
                (status.dnsServers && status.dnsServers.length > 0) ||
                (status.includeRoutes && status.includeRoutes.length > 0) ||
                (status.excludeRoutes && status.excludeRoutes.length > 0) ||
                status.sessionExpiresAt
            ) && (
              <details className="tunnel-inspector">
                <summary className="tunnel-inspector-summary">
                  {dict.connect.tunnelDetailsSummary}
                </summary>
                <div className="tunnel-inspector-grid">
                  {status.gatewayIp && (
                    <div className="telemetry-item">
                      <span className="telemetry-label">{dict.connect.gatewayIpLabel}</span>
                      <span className="telemetry-value">{status.gatewayIp}</span>
                    </div>
                  )}
                  {status.mtu != null && (
                    <div className="telemetry-item">
                      <span className="telemetry-label">{dict.connect.mtuLabel}</span>
                      <span className="telemetry-value">{status.mtu}</span>
                    </div>
                  )}
                  {status.dnsServers && status.dnsServers.length > 0 && (
                    <div className="telemetry-item">
                      <span className="telemetry-label">{dict.connect.activeDnsLabel}</span>
                      <span className="telemetry-value">{status.dnsServers.join(", ")}</span>
                    </div>
                  )}
                  {(status.sessionExpiresAtEpochMs || status.sessionExpiresAt) && (
                    <div className="telemetry-item">
                      <span className="telemetry-label">{dict.connect.sessionExpiryLabel}</span>
                      <span className="telemetry-value">
                        {status.sessionExpiresAtEpochMs
                          ? new Intl.DateTimeFormat(document.documentElement.lang || undefined, {
                              dateStyle: "medium",
                              timeStyle: "short",
                            }).format(new Date(status.sessionExpiresAtEpochMs))
                          : status.sessionExpiresAt}
                      </span>
                    </div>
                  )}
                  {status.includeRoutes && status.includeRoutes.length > 0 && (
                    <div className="telemetry-item tunnel-inspector-span">
                      <span className="telemetry-label">
                        {dict.connect.includeRoutesLabel} ({status.includeRoutes.length})
                      </span>
                      <span className="telemetry-value">
                        {status.includeRoutes.slice(0, 8).join(", ")}
                        {status.includeRoutes.length > 8 ? ` +${status.includeRoutes.length - 8}` : ""}
                      </span>
                    </div>
                  )}
                  {status.excludeRoutes && status.excludeRoutes.length > 0 && (
                    <div className="telemetry-item tunnel-inspector-span">
                      <span className="telemetry-label">
                        {dict.connect.excludeRoutesLabel} ({status.excludeRoutes.length})
                      </span>
                      <span className="telemetry-value">
                        {status.excludeRoutes.slice(0, 8).join(", ")}
                        {status.excludeRoutes.length > 8 ? ` +${status.excludeRoutes.length - 8}` : ""}
                      </span>
                    </div>
                  )}
                </div>
              </details>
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
                onClick={() => {
                  setActionError(null);
                  void onOpenExternalUrl(status.pendingSamlUrl!).catch((err) => {
                    setActionError(String(err));
                  });
                }}
              >
                {dict.connect.samlOpenBrowserBtn}
              </button>
              {(() => {
                try {
                  const u = new URL(status.pendingSamlUrl);
                  return u.protocol === "https:" && u.host ? (
                    <span className="setting-mono">{u.host}</span>
                  ) : null;
                } catch {
                  return null;
                }
              })()}
            </div>
          )}
          <form
            className="sms-form"
            onSubmit={async (e) => {
              e.preventDefault();
              const trimmed = samlCookie.trim();
              if (!trimmed) return;
              await runAction(async () => {
                await onSubmitSaml(trimmed);
                setSamlCookie("");
              });
            }}
          >
            <input
              id="saml-cookie-input"
              type="password"
              autoComplete="off"
              aria-label={dict.connect.samlTitle}
              className="text-input mono"
              style={{ flex: "1 1 220px" }}
              value={samlCookie}
              onChange={(e) => setSamlCookie(e.target.value)}
              placeholder={dict.connect.samlCookiePlaceholder}
              spellCheck={false}
            />
            <button type="submit" className="btn btn-primary btn-lg" disabled={actionBusy || !samlCookie.trim()}>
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
            <label htmlFor="sms-otp-input" className="sr-only">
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
            <button
              ref={smsSubmitBtnRef}
              type="submit"
              className="btn btn-primary btn-lg"
              disabled={actionBusy || !smsCode.trim()}
            >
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
              await runAction(() => onSelectGateway(chosen));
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
                  const hasProbe = Object.hasOwn(gatewayLatencies, gw.host);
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
            <button type="submit" className="btn btn-primary btn-lg" disabled={actionBusy}>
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
          {!activeStatusProfile?.managed && (
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={saveCertPin}
                onChange={(e) => setSaveCertPin(e.target.checked)}
              />
              <span className="setting-desc">{dict.connect.certSavePin}</span>
            </label>
          )}
          <div className="setting-control">
            <button
              type="button"
              className="btn btn-primary"
              disabled={actionBusy}
              onClick={() =>
                void runAction(() =>
                  onRespondCert(
                    true,
                    !activeStatusProfile?.managed && saveCertPin,
                    status.pendingCertPin
                  )
                )
              }
            >
              {dict.common.confirm}
            </button>
            <button
              type="button"
              className="btn"
              disabled={actionBusy}
              onClick={() => void runAction(() => onRespondCert(false, false, null))}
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
                    autoComplete="off"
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

        {availableEnvs.length > 0 && (
          <div className="env-filter-bar" role="group" aria-label={dict.profileDialog.environmentLabel}>
            <button
              type="button"
              aria-pressed={envFilter === "all"}
              className={`env-filter-chip ${envFilter === "all" ? "active" : ""}`}
              onClick={() => setEnvFilter("all")}
            >
              {dict.connect.envAll}
            </button>
            {availableEnvs.map((env) => (
              <button
                key={env}
                type="button"
                aria-pressed={envFilter === env}
                className={`env-filter-chip ${envFilter === env ? "active" : ""}`}
                onClick={() => setEnvFilter(env)}
              >
                {envLabel(env)}
              </button>
            ))}
          </div>
        )}

        {profiles.length > 3 && (
          <div className="field">
            <label htmlFor="profile-search" className="sr-only">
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
        ) : filteredProfiles.length === 0 ? (
          <div className="setting-group">
            <div className="setting-row">
              <span className="setting-desc">{dict.connect.noSearchResults}</span>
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
                    onClick={() => {
                      setActionError(null);
                      void Promise.resolve(onSelectProfile(prof.id)).catch((err) =>
                        setActionError(String(err))
                      );
                    }}
                  >
                    <span className="profile-name-line">
                      <span className="profile-name">{prof.name}</span>
                      {prof.managed && (
                        <span className="tag env-client">{dict.connect.managedBadge}</span>
                      )}
                      {prof.environment && envLabel(prof.environment) && (
                        <span className={`tag env-${prof.environment}`}>
                          {envLabel(prof.environment)}
                        </span>
                      )}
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
                      onClick={() => {
                        setActionError(null);
                        void Promise.resolve(onTogglePin(prof.id)).catch((err) =>
                          setActionError(String(err))
                        );
                      }}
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
                    {!prof.managed && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        aria-label={`${dict.common.delete} ${prof.name}`}
                        title={dict.common.delete}
                        disabled={isBusyOrConnected}
                        onClick={() => {
                          setActionError(null);
                          void Promise.resolve(onDeleteProfile(prof)).catch((err) =>
                            setActionError(String(err))
                          );
                        }}
                      >
                        <IconTrash />
                      </button>
                    )}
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
