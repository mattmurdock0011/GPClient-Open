import { useEffect, useRef, useState } from "react";
import type { Dictionary } from "../i18n";
import type {
  AppSettings,
  EnvironmentInfo,
  HipPreviewReport,
  InstalledAppInfo,
  LanguageCode,
  NetworkDiagnosticsResult,
  RouteId,
  SessionHistoryEntry,
  ThemeMode,
  UpdateCheckResult,
  UpdateProgressEvent,
  VpnProfile,
} from "../types/vpn";
import { AppSelect } from "./AppSelect";
import { SegmentedControl, SwitchRow } from "./Controls";
import {
  BrandMark,
  IconCheck,
  IconClose,
  IconDownload,
  IconInfo,
  IconMonitor,
  IconMoon,
  IconRefresh,
  IconSun,
} from "./Icons";
import { vpnApi } from "../services/tauriApi";

interface SettingsViewProps {
  section: Exclude<RouteId, "connect" | "logs" | "settings">;
  settings: AppSettings;
  profiles: VpnProfile[];
  sessionHistory: SessionHistoryEntry[];
  envInfo: EnvironmentInfo | null;
  updateInfo: UpdateCheckResult | null;
  checkingUpdate: boolean;
  updateError: string | null;
  updateProgress: UpdateProgressEvent | null;
  biometricAvailable: boolean;
  setupHint: string | null;
  dict: Dictionary;
  withBiometricGuard: <T>(fn: () => Promise<T>) => Promise<T>;
  onUpdateError: (err: string | null) => void;
  onUpdateSettings: (partial: Partial<AppSettings>) => Promise<void>;
  onResetSettings: () => Promise<void>;
  onClearSessionHistory: () => Promise<void>;
  onRevokePin: (profile: VpnProfile) => Promise<void>;
  onOpenLogs: () => void;
  onOpenBackup: () => void;
  onCheckUpdates: () => Promise<void>;
  onDownloadUpdate: () => Promise<void>;
  onRefreshEnv: () => Promise<void>;
  onLaunchSetup: () => Promise<void>;
}

function formatSessionDuration(secs: number): string {
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function formatCompactBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function SettingsView({
  section,
  settings,
  profiles,
  sessionHistory,
  envInfo,
  updateInfo,
  checkingUpdate,
  updateError,
  updateProgress,
  biometricAvailable,
  setupHint,
  dict,
  withBiometricGuard,
  onUpdateError,
  onUpdateSettings,
  onResetSettings,
  onClearSessionHistory,
  onRevokePin,
  onOpenLogs,
  onOpenBackup,
  onCheckUpdates,
  onDownloadUpdate,
  onRefreshEnv,
  onLaunchSetup,
}: SettingsViewProps) {
  const [clientVersionOpen, setClientVersionOpen] = useState(false);
  const [tunablesOpen, setTunablesOpen] = useState(false);
  const [hipPreview, setHipPreview] = useState<HipPreviewReport | null>(null);
  const [resetMessage, setResetMessage] = useState<string | null>(null);
  const [diagResult, setDiagResult] = useState<NetworkDiagnosticsResult | null>(null);
  const [diagRunning, setDiagRunning] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [installedApps, setInstalledApps] = useState<InstalledAppInfo[]>([]);
  const [appsLoading, setAppsLoading] = useState(false);
  const [appFilter, setAppFilter] = useState("");
  const [currentWifiSsid, setCurrentWifiSsid] = useState<string | null>(null);
  const [newWifiInput, setNewWifiInput] = useState("");

  const clientVerDialogRef = useRef<HTMLDialogElement>(null);
  const tunablesDialogRef = useRef<HTMLDialogElement>(null);
  const hipDialogRef = useRef<HTMLDialogElement>(null);

  const [draftVersion, setDraftVersion] = useState(settings.clientVersion);
  const [draftHostname, setDraftHostname] = useState(settings.customHostname);
  const [draftReconnect, setDraftReconnect] = useState(String(settings.reconnectTimeout));
  const [draftMtu, setDraftMtu] = useState(settings.mtu ? String(settings.mtu) : "");
  const [draftDpd, setDraftDpd] = useState(settings.dpdInterval ? String(settings.dpdInterval) : "");

  useEffect(() => {
    const dlg = clientVerDialogRef.current;
    if (!dlg) return;
    if (clientVersionOpen) {
      setDraftVersion(settings.clientVersion);
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
    }
  }, [clientVersionOpen, settings.clientVersion]);

  useEffect(() => {
    const dlg = tunablesDialogRef.current;
    if (!dlg) return;
    if (tunablesOpen) {
      setDraftHostname(settings.customHostname);
      setDraftReconnect(String(settings.reconnectTimeout));
      setDraftMtu(settings.mtu ? String(settings.mtu) : "");
      setDraftDpd(settings.dpdInterval ? String(settings.dpdInterval) : "");
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
    }
  }, [tunablesOpen, settings.customHostname, settings.reconnectTimeout, settings.mtu, settings.dpdInterval]);

  useEffect(() => {
    const dlg = hipDialogRef.current;
    if (!dlg) return;
    if (hipPreview && !dlg.open) dlg.showModal();
    if (!hipPreview && dlg.open) dlg.close();
  }, [hipPreview]);

  const lockedSet = new Set(envInfo?.lockedSettings ?? []);
  const [proxyDraft, setProxyDraft] = useState(settings.proxyUrl ?? "");
  const [hipScriptDraft, setHipScriptDraft] = useState(settings.hipScriptPath ?? "");
  const [ocPathDraft, setOcPathDraft] = useState(settings.openconnectPath ?? "");
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const loadedAppsRef = useRef<boolean>(false);
  const resetTimerRef = useRef<number | null>(null);

  const dirtyDraftsRef = useRef({
    proxyUrl: false,
    hipScriptPath: false,
    openconnectPath: false,
  });
  const latestDraftsRef = useRef({
    proxyUrl: proxyDraft,
    hipScriptPath: hipScriptDraft,
    openconnectPath: ocPathDraft,
  });
  latestDraftsRef.current = {
    proxyUrl: proxyDraft,
    hipScriptPath: hipScriptDraft,
    openconnectPath: ocPathDraft,
  };

  useEffect(() => {
    setProxyDraft(settings.proxyUrl ?? "");
    dirtyDraftsRef.current.proxyUrl = false;
  }, [settings.proxyUrl]);
  useEffect(() => {
    setHipScriptDraft(settings.hipScriptPath ?? "");
    dirtyDraftsRef.current.hipScriptPath = false;
  }, [settings.hipScriptPath]);
  useEffect(() => {
    setOcPathDraft(settings.openconnectPath ?? "");
    dirtyDraftsRef.current.openconnectPath = false;
  }, [settings.openconnectPath]);

  useEffect(() => {
    setSettingsError(null);
  }, [section]);

  useEffect(() => {
    return () => {
      if (resetTimerRef.current !== null) window.clearTimeout(resetTimerRef.current);
    };
  }, []);

  const showTransientMessage = (msg: string) => {
    setResetMessage(msg);
    if (resetTimerRef.current !== null) window.clearTimeout(resetTimerRef.current);
    resetTimerRef.current = window.setTimeout(() => {
      resetTimerRef.current = null;
      setResetMessage(null);
    }, 3000);
  };

  const patch = (partial: Partial<AppSettings>) => {
    setSettingsError(null);
    void onUpdateSettings(partial).catch((err) => {
      setSettingsError(String(err));
    });
  };
  const patchRef = useRef(patch);
  patchRef.current = patch;

  useEffect(() => {
    return () => {
      const flags = dirtyDraftsRef.current;
      const d = latestDraftsRef.current;
      const dirty: Partial<AppSettings> = {};
      if (flags.proxyUrl) {
        dirty.proxyUrl = d.proxyUrl;
        flags.proxyUrl = false;
      }
      if (flags.hipScriptPath) {
        dirty.hipScriptPath = d.hipScriptPath;
        flags.hipScriptPath = false;
      }
      if (flags.openconnectPath) {
        dirty.openconnectPath = d.openconnectPath;
        flags.openconnectPath = false;
      }
      if (Object.keys(dirty).length > 0) {
        patchRef.current(dirty);
      }
    };
  }, [section]);

  const handlePickCertificate = async () => {
    try {
      const picked = await vpnApi.pickFile([
        { name: "Client Certificate", extensions: ["p12", "pfx", "pem", "crt"] },
      ]);
      if (picked) {
        patch({ clientCertPath: picked, clientCertEnabled: true });
      }
    } catch {
      // Ignore canceled/failed file picker
    }
  };

  const handlePickHipScript = async () => {
    try {
      const picked = await vpnApi.pickFile([
        { name: "HIP Script", extensions: ["sh", "bat", "cmd", "ps1", "exe"] },
      ]);
      if (picked) {
        dirtyDraftsRef.current.hipScriptPath = false;
        setHipScriptDraft(picked);
        patch({ hipScriptPath: picked, hipGenerationMode: "custom_script" });
      }
    } catch {
      // Ignore canceled/failed file picker
    }
  };

  const handleReset = async () => {
    if (!window.confirm(dict.settings.diagnostics.resetConfirm)) return;
    setSettingsError(null);
    try {
      dirtyDraftsRef.current.proxyUrl = false;
      dirtyDraftsRef.current.hipScriptPath = false;
      dirtyDraftsRef.current.openconnectPath = false;
      await onResetSettings();
      showTransientMessage(dict.settings.diagnostics.resetDone);
    } catch (err) {
      setSettingsError(String(err));
    }
  };

  const handlePreviewHip = async () => {
    setSettingsError(null);
    try {
      const report = await vpnApi.previewHipReport();
      setHipPreview(report);
    } catch (err) {
      setSettingsError(String(err));
    }
  };

  const handleRunDiagnostics = async () => {
    setDiagRunning(true);
    setDiagError(null);
    try {
      const res = await vpnApi.runNetworkDiagnostics();
      setDiagResult(res);
    } catch (err) {
      setDiagError(String(err));
    } finally {
      setDiagRunning(false);
    }
  };

  const handleExportDiagnostics = async () => {
    setSettingsError(null);
    try {
      const text = await vpnApi.exportSanitizedDiagnostics();
      const stamp = new Date().toISOString().slice(0, 10);
      const outcome = await vpnApi.saveExportedFile(
        `gpclient-diagnostics-${stamp}.txt`,
        text,
        "text/plain;charset=utf-8",
        envInfo?.os
      );
      if (outcome !== "cancelled") {
        showTransientMessage(dict.settings.diagnostics.exportDiagDone);
      }
    } catch (err) {
      setSettingsError(String(err));
    }
  };

  const isAndroid = envInfo?.os === "android";
  const isIos = envInfo?.os === "ios";
  const isMobile = isAndroid || isIos;
  const mobileEngineTitle = isIos
    ? dict.settings.diagnostics.mobileEngineTitle
    : dict.settings.diagnostics.androidEngineTitle;
  const isUpdateActive = Boolean(
    updateProgress &&
      (updateProgress.stage === "downloading" ||
        updateProgress.stage === "verifying" ||
        updateProgress.stage === "launching")
  );
  const canSelfUpdate = Boolean(
    (envInfo?.selfUpdateSupported ?? !isMobile) &&
      updateInfo?.assetDownloadUrl &&
      updateInfo?.assetName
  );

  useEffect(() => {
    if (section !== "settings/connection" || isIos) return;
    let cancelled = false;
    void vpnApi
      .getCurrentWifiSsid()
      .then((ssid) => {
        if (!cancelled) setCurrentWifiSsid(ssid);
      })
      .catch(() => {
        if (!cancelled) setCurrentWifiSsid(null);
      });
    return () => {
      cancelled = true;
    };
  }, [section, isIos]);

  useEffect(() => {
    if (section !== "settings/connection" || !isAndroid || loadedAppsRef.current) return;
    let cancelled = false;
    setAppsLoading(true);
    void vpnApi
      .listInstalledApps()
      .then((apps) => {
        if (!cancelled) {
          loadedAppsRef.current = true;
          setInstalledApps(apps);
        }
      })
      .catch(() => {
        if (!cancelled) setInstalledApps([]);
      })
      .finally(() => {
        if (!cancelled) setAppsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [section, isAndroid]);

  const addTrustedWifi = (ssid: string) => {
    const clean = ssid.trim();
    if (!clean) return;
    const existing = settings.trustedWifiSsids ?? [];
    if (existing.some((x) => x.toLowerCase() === clean.toLowerCase())) return;
    patch({ trustedWifiSsids: [...existing, clean] });
  };

  const removeTrustedWifi = (ssid: string) => {
    const existing = settings.trustedWifiSsids ?? [];
    patch({ trustedWifiSsids: existing.filter((x) => x !== ssid) });
  };

  const toggleSplitApp = (pkg: string) => {
    const existing = settings.splitTunnelApps ?? [];
    if (existing.includes(pkg)) {
      patch({ splitTunnelApps: existing.filter((p) => p !== pkg) });
    } else {
      patch({ splitTunnelApps: [...existing, pkg] });
    }
  };

  const hasCustomTunables =
    Boolean(settings.customHostname) ||
    settings.reconnectTimeout !== 300 ||
    settings.mtu !== null ||
    settings.dpdInterval !== null;

  return (
    <div className="content-container">
      {settingsError && (
        <div className="notice-banner error" role="alert">
          <IconInfo size={16} />
          <span>{settingsError}</span>
        </div>
      )}
      {/* 1. GENERAL */}
      {section === "settings/general" && (
        <>
          <section className="section-block">
            <h1 className="section-heading">{dict.settings.general.appearanceGroup}</h1>
            <div className="setting-group">
              <div className="setting-row">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.general.themeTitle}</span>
                  <span className="setting-desc">{dict.settings.general.themeDesc}</span>
                </div>
                <div className="setting-control">
                  <SegmentedControl<ThemeMode>
                    ariaLabel={dict.settings.general.themeTitle}
                    value={settings.theme}
                    onChange={(v) => patch({ theme: v })}
                    options={[
                      { value: "light", label: dict.settings.general.themeLight, icon: <IconSun /> },
                      { value: "system", label: dict.settings.general.themeSystem, icon: <IconMonitor /> },
                      { value: "dark", label: dict.settings.general.themeDark, icon: <IconMoon /> },
                    ]}
                  />
                </div>
              </div>

              <div className="setting-row">
                <div className="setting-copy">
                  <label htmlFor="sel-app-language" className="setting-title">
                    {dict.settings.general.languageTitle}
                  </label>
                  <span className="setting-desc">{dict.settings.general.languageDesc}</span>
                </div>
                <div className="setting-control">
                  <AppSelect<LanguageCode>
                    id="sel-app-language"
                    ariaLabel={dict.settings.general.languageTitle}
                    value={settings.language}
                    onChange={(v) => patch({ language: v })}
                    options={[
                      { value: "en", label: "English" },
                      { value: "de", label: "Deutsch" },
                      { value: "es", label: "Español" },
                      { value: "fr", label: "Français" },
                      { value: "tr", label: "Türkçe" },
                    ]}
                  />
                </div>
              </div>
            </div>
          </section>

          {!isMobile && (
            <>
              <section className="section-block">
                <h2 className="section-heading">{dict.settings.general.trayGroup}</h2>
                <div className="setting-group">
                  <SwitchRow
                    id="sw-tray-flyout"
                    title={dict.settings.general.trayFlyoutTitle}
                    description={dict.settings.general.trayFlyoutDesc}
                    checked={settings.systemTrayFlyout}
                    onLabel={dict.common.on}
                    offLabel={dict.common.off}
                    onChange={(v) => patch({ systemTrayFlyout: v })}
                  />

                  <SwitchRow
                    id="sw-desktop-notifs"
                    title={dict.settings.general.notificationsTitle}
                    description={dict.settings.general.notificationsDesc}
                    checked={settings.desktopNotifications ?? true}
                    onLabel={dict.common.on}
                    offLabel={dict.common.off}
                    onChange={(v) => patch({ desktopNotifications: v })}
                  />

                  <SwitchRow
                    id="sw-global-hotkey"
                    title={dict.settings.general.hotkeyTitle}
                    description={dict.settings.general.hotkeyDesc}
                    checked={settings.globalShortcutEnabled ?? true}
                    onLabel={dict.common.on}
                    offLabel={dict.common.off}
                    onChange={(v) => patch({ globalShortcutEnabled: v })}
                  />

                  <div className="setting-row">
                    <div className="setting-copy">
                      <label htmlFor="sel-hotkey-combo" className="setting-title">
                        {dict.settings.general.hotkeyKeyTitle}
                      </label>
                      <span className="setting-desc">{dict.settings.general.hotkeyKeyDesc}</span>
                    </div>
                    <div className="setting-control">
                      <AppSelect<string>
                        id="sel-hotkey-combo"
                        ariaLabel={dict.settings.general.hotkeyKeyTitle}
                        disabled={!(settings.globalShortcutEnabled ?? true)}
                        value={settings.globalShortcut || "CommandOrControl+Alt+V"}
                        onChange={(v) => patch({ globalShortcut: v })}
                        options={[
                          { value: "CommandOrControl+Alt+V", label: "Ctrl / Cmd + Alt + V" },
                          { value: "CommandOrControl+Shift+V", label: "Ctrl / Cmd + Shift + V" },
                          { value: "Alt+Shift+V", label: "Alt + Shift + V" },
                        ]}
                      />
                    </div>
                  </div>
                </div>
              </section>

              <section className="section-block">
                <h2 className="section-heading">{dict.settings.general.startupGroup}</h2>
                <div className="setting-group">
                  <div className="setting-row">
                    <div className="setting-copy">
                      <label htmlFor="sel-at-login" className="setting-title">
                        {dict.settings.general.atLoginTitle}
                      </label>
                      <span className="setting-desc">{dict.settings.general.atLoginDesc}</span>
                    </div>
                    <div className="setting-control">
                      <AppSelect<AppSettings["atLogin"]>
                        id="sel-at-login"
                        ariaLabel={dict.settings.general.atLoginTitle}
                        value={settings.atLogin}
                        onChange={(v) => patch({ atLogin: v })}
                        options={[
                          { value: "dont_start", label: dict.settings.general.atLoginDontStart },
                          { value: "start_minimized", label: dict.settings.general.atLoginMinimized },
                          { value: "start_and_show", label: dict.settings.general.atLoginShow },
                        ]}
                      />
                    </div>
                  </div>

                  <div className="setting-row">
                    <div className="setting-copy">
                      <label htmlFor="sel-manual-launch" className="setting-title">
                        {dict.settings.general.manualLaunchTitle}
                      </label>
                      <span className="setting-desc">{dict.settings.general.manualLaunchDesc}</span>
                    </div>
                    <div className="setting-control">
                      <AppSelect<AppSettings["onManualLaunch"]>
                        id="sel-manual-launch"
                        ariaLabel={dict.settings.general.manualLaunchTitle}
                        value={settings.onManualLaunch}
                        onChange={(v) => patch({ onManualLaunch: v })}
                        options={[
                          { value: "show_main", label: dict.settings.general.manualShowMain },
                          { value: "minimized", label: dict.settings.general.manualMinimized },
                        ]}
                      />
                    </div>
                  </div>

                  <SwitchRow
                    id="sw-auto-connect-launch"
                    title={dict.settings.general.autoConnectTitle}
                    description={dict.settings.general.autoConnectDesc}
                    checked={Boolean(settings.autoConnectOnLaunch)}
                    onLabel={dict.common.on}
                    offLabel={dict.common.off}
                    onChange={(v) => patch({ autoConnectOnLaunch: v })}
                  />
                </div>
              </section>
            </>
          )}
        </>
      )}

      {/* 2. CONNECTION */}
      {section === "settings/connection" && (
        <>
          <section className="section-block">
            <h1 className="section-heading">{dict.settings.connection.identityGroup}</h1>
            <div className="setting-group">
              <div className="setting-row">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.connection.reportedOsTitle}</span>
                  <span className="setting-desc">{dict.settings.connection.reportedOsDesc}</span>
                </div>
                <div className="setting-control">
                  <SegmentedControl<"linux" | "win" | "mac" | "android">
                    ariaLabel={dict.settings.connection.reportedOsTitle}
                    value={settings.reportedOs}
                    onChange={(v) => patch({ reportedOs: v })}
                    options={[
                      { value: "linux", label: "Linux" },
                      { value: "win", label: "Windows" },
                      { value: "mac", label: "macOS" },
                      { value: "android", label: "Android" },
                    ]}
                  />
                </div>
              </div>

              <div className="setting-row setting-row-inline">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.connection.clientVersionTitle}</span>
                  <span className="setting-desc">{dict.settings.connection.clientVersionDesc}</span>
                </div>
                <div className="setting-control setting-control-inline">
                  <span className="setting-desc desktop-only">
                    {settings.clientVersion || dict.common.defaultLabel}
                  </span>
                  <button
                    type="button"
                    className="btn"
                    aria-label={`${dict.settings.connection.clientVersionTitle}: ${dict.common.details}`}
                    onClick={() => setClientVersionOpen(true)}
                  >
                    {dict.common.details}
                  </button>
                </div>
              </div>
            </div>
          </section>

          <section className="section-block">
            <h2 className="section-heading">{dict.settings.connection.gatewayGroup}</h2>
            <div className="setting-group">
              <div className="setting-row">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.connection.gatewaySelectionTitle}</span>
                  <span className="setting-desc">{dict.settings.connection.gatewaySelectionDesc}</span>
                </div>
                <div className="setting-control">
                  <SegmentedControl<"auto" | "manual">
                    ariaLabel={dict.settings.connection.gatewaySelectionTitle}
                    value={settings.gatewaySelection}
                    onChange={(v) => patch({ gatewaySelection: v })}
                    options={[
                      { value: "auto", label: dict.common.automatic },
                      { value: "manual", label: dict.common.manual },
                    ]}
                  />
                </div>
              </div>
            </div>
          </section>

          <section className="section-block">
            <h2 className="section-heading">{dict.settings.connection.transportGroup}</h2>
            <div className="setting-group">
              {!isMobile && (
                <>
                  <div className="setting-row">
                    <div className="setting-copy">
                      <label htmlFor="sel-gw-ip" className="setting-title">
                        {dict.settings.connection.gatewayIpPrefTitle}
                      </label>
                      <span className="setting-desc">{dict.settings.connection.gatewayIpPrefDesc}</span>
                    </div>
                    <div className="setting-control">
                      <AppSelect<AppSettings["gatewayIpPreference"]>
                        id="sel-gw-ip"
                        ariaLabel={dict.settings.connection.gatewayIpPrefTitle}
                        value={settings.gatewayIpPreference}
                        onChange={(v) => patch({ gatewayIpPreference: v })}
                        options={[
                          { value: "auto", label: dict.common.automatic },
                          { value: "ipv4", label: "IPv4" },
                          { value: "ipv6", label: "IPv6" },
                        ]}
                      />
                    </div>
                  </div>

                  <SwitchRow
                    id="sw-ipv4-only"
                    title={dict.settings.connection.ipv4OnlyTitle}
                    description={dict.settings.connection.ipv4OnlyDesc}
                    checked={settings.ipv4OnlyTunnel}
                    onLabel={dict.common.on}
                    offLabel={dict.common.off}
                    onChange={(v) => patch({ ipv4OnlyTunnel: v })}
                  />
                </>
              )}

              <SwitchRow
                id="sw-force-tcp"
                title={dict.settings.connection.forceTcpTitle}
                description={dict.settings.connection.forceTcpDesc}
                checked={settings.forceTcpTransport}
                disabled={lockedSet.has("forceTcpTransport")}
                onLabel={dict.common.on}
                offLabel={dict.common.off}
                onChange={(v) => patch({ forceTcpTransport: v })}
              />

              <SwitchRow
                id="sw-allow-lan"
                title={dict.settings.connection.allowLanTitle}
                description={dict.settings.connection.allowLanDesc}
                checked={Boolean(settings.allowLan)}
                onLabel={dict.common.on}
                offLabel={dict.common.off}
                onChange={(v) => patch({ allowLan: v })}
              />

              <div className="setting-row">
                <div className="setting-copy">
                  <label htmlFor="inp-proxy-url" className="setting-title">
                    {dict.settings.connection.proxyUrlTitle}
                  </label>
                  <span className="setting-desc">{dict.settings.connection.proxyUrlDesc}</span>
                </div>
                <div className="setting-control">
                  <input
                    id="inp-proxy-url"
                    type="text"
                    className="text-input mono settings-inline-input"
                    value={proxyDraft}
                    disabled={lockedSet.has("proxyUrl")}
                    onChange={(e) => {
                      dirtyDraftsRef.current.proxyUrl = true;
                      setProxyDraft(e.target.value);
                    }}
                    onBlur={() => {
                      if (dirtyDraftsRef.current.proxyUrl) {
                        dirtyDraftsRef.current.proxyUrl = false;
                        patch({ proxyUrl: proxyDraft });
                      }
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && dirtyDraftsRef.current.proxyUrl) {
                        dirtyDraftsRef.current.proxyUrl = false;
                        patch({ proxyUrl: proxyDraft });
                      }
                    }}
                    placeholder={dict.settings.connection.proxyUrlPlaceholder}
                    spellCheck={false}
                  />
                </div>
              </div>

              {!isMobile && (
                <>
                  <SwitchRow
                    id="sw-disable-xmlpost"
                    title={dict.settings.connection.disableXmlPostTitle}
                    description={dict.settings.connection.disableXmlPostDesc}
                    checked={settings.disableXmlPost}
                    onLabel={dict.common.on}
                    offLabel={dict.common.off}
                    onChange={(v) => patch({ disableXmlPost: v })}
                  />

                  <SwitchRow
                    id="sw-wake-recovery"
                    title={dict.settings.connection.wakeRecoveryTitle}
                    description={dict.settings.connection.wakeRecoveryDesc}
                    checked={settings.autoReconnectOnWake ?? true}
                    onLabel={dict.common.on}
                    offLabel={dict.common.off}
                    onChange={(v) => patch({ autoReconnectOnWake: v })}
                  />

                  <div className="setting-row">
                    <div className="setting-copy">
                      <label htmlFor="sel-expiry-warn" className="setting-title">
                        {dict.settings.connection.expiryWarnTitle}
                      </label>
                      <span className="setting-desc">{dict.settings.connection.expiryWarnDesc}</span>
                    </div>
                    <div className="setting-control">
                      <AppSelect<string>
                        id="sel-expiry-warn"
                        ariaLabel={dict.settings.connection.expiryWarnTitle}
                        disabled={lockedSet.has("sessionExpiryWarnMinutes")}
                        value={String(settings.sessionExpiryWarnMinutes ?? 10)}
                        onChange={(v) => patch({ sessionExpiryWarnMinutes: Number(v) })}
                        options={[
                          { value: "0", label: dict.common.off },
                          { value: "5", label: `5 ${dict.settings.connection.minutesShort}` },
                          { value: "10", label: `10 ${dict.settings.connection.minutesShort}` },
                          { value: "15", label: `15 ${dict.settings.connection.minutesShort}` },
                          { value: "30", label: `30 ${dict.settings.connection.minutesShort}` },
                        ]}
                      />
                    </div>
                  </div>

                  <SwitchRow
                    id="sw-desktop-hooks"
                    title={dict.settings.connection.desktopHooksTitle}
                    description={dict.settings.connection.desktopHooksDesc}
                    checked={Boolean(settings.allowDesktopHooks)}
                    disabled={lockedSet.has("allowDesktopHooks")}
                    onLabel={dict.common.on}
                    offLabel={dict.common.off}
                    onChange={(v) => patch({ allowDesktopHooks: v })}
                  />
                </>
              )}
            </div>
          </section>

          {isAndroid && (
            <section className="section-block">
              <h2 className="section-heading">{dict.settings.connection.killSwitchGroup}</h2>
              <div className="setting-group">
                <SwitchRow
                  id="sw-android-killswitch"
                  title={dict.settings.connection.killSwitchTitle}
                  description={dict.settings.connection.killSwitchDesc}
                  checked={Boolean(settings.androidKillSwitch)}
                  onLabel={dict.common.on}
                  offLabel={dict.common.off}
                  onChange={(v) => patch({ androidKillSwitch: v })}
                />

                <div className="setting-row">
                  <div className="setting-copy">
                    <span className="setting-title">{dict.settings.connection.alwaysOnTitle}</span>
                    <span className="setting-desc">{dict.settings.connection.alwaysOnDesc}</span>
                  </div>
                  <div className="setting-control">
                    <button
                      type="button"
                      className="btn"
                      onClick={() =>
                        void vpnApi.openSystemVpnSettings().catch((err) => setSettingsError(String(err)))
                      }
                    >
                      {dict.settings.connection.openAndroidVpnSettingsBtn}
                    </button>
                  </div>
                </div>
              </div>
            </section>
          )}

          {isAndroid && (
            <section className="section-block">
              <h2 className="section-heading">{dict.settings.connection.splitTunnelGroup}</h2>
              <div className="setting-group">
                <div className="setting-row">
                  <div className="setting-copy">
                    <span className="setting-title">{dict.settings.connection.splitTunnelModeTitle}</span>
                    <span className="setting-desc">{dict.settings.connection.splitTunnelModeDesc}</span>
                  </div>
                  <div className="setting-control">
                    <SegmentedControl<AppSettings["splitTunnelMode"]>
                      ariaLabel={dict.settings.connection.splitTunnelModeTitle}
                      value={settings.splitTunnelMode ?? "all"}
                      onChange={(v) => patch({ splitTunnelMode: v })}
                      options={[
                        { value: "all", label: dict.settings.connection.splitModeAll },
                        { value: "exclude", label: dict.settings.connection.splitModeExclude },
                        { value: "include", label: dict.settings.connection.splitModeInclude },
                      ]}
                    />
                  </div>
                </div>

                {(settings.splitTunnelMode === "exclude" || settings.splitTunnelMode === "include") && (
                  <div className="setting-row setting-row-stack">
                    <div className="field-label-row" style={{ width: "100%" }}>
                      <input
                        type="search"
                        aria-label={dict.settings.connection.splitAppsSearchPlaceholder}
                        className="text-input"
                        style={{ flex: "1 1 auto" }}
                        value={appFilter}
                        onChange={(e) => setAppFilter(e.target.value)}
                        placeholder={dict.settings.connection.splitAppsSearchPlaceholder}
                      />
                      <span className="tag saved">
                        {dict.settings.connection.splitAppsSelectedCount.replace(
                          "{count}",
                          String((settings.splitTunnelApps ?? []).length)
                        )}
                      </span>
                    </div>
                    {appsLoading ? (
                      <span className="setting-desc">{dict.settings.connection.splitAppsLoading}</span>
                    ) : (
                      <div
                        className="app-picker-list"
                        role="group"
                        aria-label={dict.settings.connection.splitTunnelGroup}
                      >
                        {installedApps
                          .filter((a) => {
                            const q = appFilter.trim().toLowerCase();
                            return (
                              !q ||
                              a.label.toLowerCase().includes(q) ||
                              a.packageName.toLowerCase().includes(q)
                            );
                          })
                          .map((app) => {
                            const checked = (settings.splitTunnelApps ?? []).includes(app.packageName);
                            return (
                              <label key={app.packageName} className="app-picker-item">
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={() => toggleSplitApp(app.packageName)}
                                />
                                <span className="setting-copy">
                                  <span className="setting-title">{app.label}</span>
                                  <span className="setting-mono">{app.packageName}</span>
                                </span>
                              </label>
                            );
                          })}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </section>
          )}

          {!isIos && (
          <section className="section-block">
            <h2 className="section-heading">{dict.settings.connection.trustedWifiGroup}</h2>
            <div className="setting-group">
              <div className="setting-row">
                <div className="setting-copy">
                  <label htmlFor="sel-wifi-action" className="setting-title">
                    {dict.settings.connection.trustedWifiActionTitle}
                  </label>
                  <span className="setting-desc">{dict.settings.connection.trustedWifiActionDesc}</span>
                </div>
                <div className="setting-control">
                  <AppSelect<AppSettings["trustedWifiAction"]>
                    id="sel-wifi-action"
                    ariaLabel={dict.settings.connection.trustedWifiActionTitle}
                    value={settings.trustedWifiAction ?? "none"}
                    onChange={(v) => patch({ trustedWifiAction: v })}
                    options={[
                      { value: "none", label: dict.settings.connection.wifiActionNone },
                      { value: "disconnect", label: dict.settings.connection.wifiActionDisconnect },
                      { value: "auto_connect_untrusted", label: dict.settings.connection.wifiActionAutoConnect },
                    ]}
                  />
                </div>
              </div>

              <div className="setting-row setting-row-stack">
                <div className="banner-actions" style={{ width: "100%", justifyContent: "space-between" }}>
                  <span className="setting-desc">
                    {dict.settings.connection.trustedWifiCurrentLabel}:{" "}
                    <strong className="mono">
                      {currentWifiSsid || dict.settings.connection.trustedWifiUnknown}
                    </strong>
                  </span>
                  {currentWifiSsid && (
                    <button
                      type="button"
                      className="btn"
                      onClick={() => addTrustedWifi(currentWifiSsid)}
                    >
                      + {dict.settings.connection.trustedWifiAddCurrentBtn}
                    </button>
                  )}
                </div>

                <div className="banner-actions" style={{ width: "100%" }}>
                  <input
                    type="text"
                    aria-label={dict.settings.connection.trustedWifiInputPlaceholder}
                    className="text-input"
                    style={{ flex: "1 1 200px" }}
                    value={newWifiInput}
                    onChange={(e) => setNewWifiInput(e.target.value)}
                    placeholder={dict.settings.connection.trustedWifiInputPlaceholder}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addTrustedWifi(newWifiInput);
                        setNewWifiInput("");
                      }
                    }}
                  />
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      addTrustedWifi(newWifiInput);
                      setNewWifiInput("");
                    }}
                  >
                    {dict.common.add}
                  </button>
                </div>

                {(settings.trustedWifiSsids ?? []).length === 0 ? (
                  <span className="setting-desc">{dict.settings.connection.trustedWifiEmpty}</span>
                ) : (
                  <div className="wifi-chips">
                    {(settings.trustedWifiSsids ?? []).map((ssid) => (
                      <span key={ssid} className="wifi-chip">
                        <span className="mono">{ssid}</span>
                        <button
                          type="button"
                          className="wifi-chip-remove"
                          aria-label={`${dict.common.delete} ${ssid}`}
                          onClick={() => removeTrustedWifi(ssid)}
                        >
                          <IconClose size={12} />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </section>
          )}

          <section className="section-block">
            <h2 className="section-heading">{dict.settings.connection.openconnectGroup}</h2>
            <div className="setting-group">
              <div className="setting-row setting-row-inline">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.connection.tunablesTitle}</span>
                  <span className="setting-desc">{dict.settings.connection.tunablesDesc}</span>
                </div>
                <div className="setting-control setting-control-inline">
                  <span className="setting-desc desktop-only">
                    {hasCustomTunables ? dict.common.customLabel : dict.common.standardLabel}
                  </span>
                  <button
                    type="button"
                    className="btn"
                    aria-label={`${dict.settings.connection.tunablesTitle}: ${dict.common.details}`}
                    onClick={() => setTunablesOpen(true)}
                  >
                    {dict.common.details}
                  </button>
                </div>
              </div>
            </div>
          </section>
        </>
      )}

      {/* 3. HOST PROFILE (HIP) */}
      {section === "settings/hip" && (
        <>
          <div className="notice-banner">
            <IconInfo size={16} />
            <span>{dict.settings.hip.notice}</span>
          </div>

          <section className="section-block">
            <h1 className="section-heading">{dict.settings.hip.mainGroup}</h1>
            <div className="setting-group">
              <SwitchRow
                id="sw-hip-submit"
                title={dict.settings.hip.submitTitle}
                description={dict.settings.hip.submitDesc}
                checked={settings.hipEnabled}
                disabled={lockedSet.has("hipEnabled")}
                onLabel={dict.common.on}
                offLabel={dict.common.off}
                onChange={(v) => patch({ hipEnabled: v })}
              />

              {!isMobile && (
                <>
                  <div className="setting-row">
                    <div className="setting-copy">
                      <label htmlFor="sel-hip-mode" className="setting-title">
                        {dict.settings.hip.modeTitle}
                      </label>
                      <span className="setting-desc">{dict.settings.hip.modeDesc}</span>
                    </div>
                    <div className="setting-control">
                      <AppSelect<AppSettings["hipGenerationMode"]>
                        id="sel-hip-mode"
                        ariaLabel={dict.settings.hip.modeTitle}
                        value={settings.hipGenerationMode}
                        disabled={lockedSet.has("hipGenerationMode")}
                        onChange={(v) => patch({ hipGenerationMode: v })}
                        options={[
                          { value: "auto", label: dict.settings.hip.modeAuto },
                          { value: "custom_script", label: dict.settings.hip.modeScript },
                        ]}
                      />
                    </div>
                  </div>

                  <div className="setting-row">
                    <div className="setting-copy">
                      <label htmlFor="inp-hip-script" className="setting-title">
                        {dict.settings.hip.detectorTitle}
                      </label>
                      <span className="setting-desc">{dict.settings.hip.detectorDesc}</span>
                      {settings.hipGenerationMode === "custom_script" &&
                        !settings.allowDesktopHooks && (
                          <span className="field-help">{dict.profileDialog.hooksDisabledHint}</span>
                        )}
                    </div>
                    <div className="setting-control">
                      {settings.hipGenerationMode === "auto" ? (
                        <span className="setting-desc">{dict.common.automatic}</span>
                      ) : (
                        <>
                          <input
                            id="inp-hip-script"
                            type="text"
                            className="text-input mono settings-inline-input"
                            value={hipScriptDraft}
                            disabled={!settings.allowDesktopHooks}
                            onChange={(e) => {
                              dirtyDraftsRef.current.hipScriptPath = true;
                              setHipScriptDraft(e.target.value);
                            }}
                            onBlur={() => {
                              if (dirtyDraftsRef.current.hipScriptPath) {
                                dirtyDraftsRef.current.hipScriptPath = false;
                                patch({ hipScriptPath: hipScriptDraft });
                              }
                            }}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" && dirtyDraftsRef.current.hipScriptPath) {
                                dirtyDraftsRef.current.hipScriptPath = false;
                                patch({ hipScriptPath: hipScriptDraft });
                              }
                            }}
                            placeholder={dict.settings.hip.scriptPlaceholder}
                          />
                          <button
                            type="button"
                            className="btn"
                            aria-label={dict.common.browse}
                            disabled={!settings.allowDesktopHooks}
                            onClick={handlePickHipScript}
                          >
                            ...
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                </>
              )}
            </div>
          </section>

          <section className="section-block">
            <h2 className="section-heading">{dict.settings.hip.diagnosticsGroup}</h2>
            <div className="setting-group">
              <div className="setting-row setting-row-inline">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.hip.previewTitle}</span>
                  <span className="setting-desc">{dict.settings.hip.previewDesc}</span>
                </div>
                <div className="setting-control setting-control-inline">
                  <button type="button" className="btn" onClick={handlePreviewHip}>
                    {dict.common.preview}
                  </button>
                </div>
              </div>

              <div className="setting-row">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.hip.lastSubmittedTitle}</span>
                  <span className="setting-desc">
                    {settings.lastHipReportAt || dict.settings.hip.lastSubmittedEmpty}
                  </span>
                </div>
              </div>
            </div>
          </section>
        </>
      )}

      {/* 4. AUTHENTICATION */}
      {section === "settings/auth" && (
        <>
          <section className="section-block">
            <h1 className="section-heading">{dict.settings.auth.signInGroup}</h1>
            <div className="setting-group">
              <SwitchRow
                id="sw-remember-user"
                title={dict.settings.auth.rememberUsernamesTitle}
                description={dict.settings.auth.rememberUsernamesDesc}
                checked={settings.rememberUsernames}
                onLabel={dict.common.on}
                offLabel={dict.common.off}
                onChange={(v) => patch({ rememberUsernames: v })}
              />

              <SwitchRow
                id="sw-remember-pass"
                title={dict.settings.auth.rememberPasswordsTitle}
                description={dict.settings.auth.rememberPasswordsDesc}
                checked={settings.rememberPasswords}
                onLabel={dict.common.on}
                offLabel={dict.common.off}
                onChange={(v) => patch({ rememberPasswords: v })}
              />

              <SwitchRow
                id="sw-remember-cookies"
                title={dict.settings.auth.rememberCookiesTitle}
                description={dict.settings.auth.rememberCookiesDesc}
                checked={settings.rememberSessionCookies}
                onLabel={dict.common.on}
                offLabel={dict.common.off}
                onChange={(v) => patch({ rememberSessionCookies: v })}
              />

              {isAndroid && (
                <SwitchRow
                  id="sw-auto-sms-otp"
                  title={dict.settings.auth.autoReadSmsOtpTitle}
                  description={dict.settings.auth.autoReadSmsOtpDesc}
                  checked={settings.autoReadSmsOtp}
                  onLabel={dict.common.on}
                  offLabel={dict.common.off}
                  onChange={(v) => patch({ autoReadSmsOtp: v })}
                />
              )}

              {biometricAvailable && (
                <SwitchRow
                  id="sw-biometric-lock"
                  title={dict.settings.auth.biometricLockTitle}
                  description={dict.settings.auth.biometricLockDesc}
                  checked={Boolean(settings.biometricLock)}
                  onLabel={dict.common.on}
                  offLabel={dict.common.off}
                  onChange={async (v) => {
                    setSettingsError(null);
                    try {
                      const ok = await withBiometricGuard(() =>
                        vpnApi.authenticateBiometric(
                          dict.settings.auth.biometricLockTitle,
                          dict.settings.auth.biometricLockDesc
                        )
                      );
                      if (ok) patch({ biometricLock: v });
                    } catch (err) {
                      const msg = String(err);
                      if (!msg.includes("already active")) {
                        setSettingsError(msg);
                      }
                    }
                  }}
                />
              )}

              {!isMobile && (
                <>
                  <SwitchRow
                    id="sw-sys-browser"
                    title={dict.settings.auth.useSystemBrowserTitle}
                    description={dict.settings.auth.useSystemBrowserDesc}
                    checked={settings.useSystemBrowser}
                    onLabel={dict.common.on}
                    offLabel={dict.common.off}
                    onChange={(v) => patch({ useSystemBrowser: v })}
                  />

                  <div className="setting-row">
                    <div className="setting-copy">
                      <label htmlFor="sel-browser" className="setting-title">
                        {dict.settings.auth.browserTitle}
                      </label>
                      <span className="setting-desc">{dict.settings.auth.browserDesc}</span>
                    </div>
                    <div className="setting-control">
                      <AppSelect<AppSettings["browser"]>
                        id="sel-browser"
                        ariaLabel={dict.settings.auth.browserTitle}
                        disabled={!settings.useSystemBrowser}
                        value={settings.browser}
                        onChange={(v) => patch({ browser: v })}
                        options={[
                          { value: "auto", label: dict.settings.auth.browserAuto },
                          { value: "edge", label: "Microsoft Edge" },
                          { value: "chrome", label: "Google Chrome" },
                          { value: "firefox", label: "Mozilla Firefox" },
                          { value: "safari", label: "Safari" },
                        ]}
                      />
                    </div>
                  </div>
                </>
              )}
            </div>
          </section>

          {!isMobile && (
            <section className="section-block">
              <h2 className="section-heading">{dict.settings.auth.clientCertGroup}</h2>
              <div className="setting-group">
                <SwitchRow
                  id="sw-client-cert"
                  title={dict.settings.auth.clientCertTitle}
                  description={dict.settings.auth.clientCertDesc}
                  checked={settings.clientCertEnabled}
                  onLabel={dict.common.on}
                  offLabel={dict.common.off}
                  onChange={(v) => patch({ clientCertEnabled: v })}
                />

                <div className="setting-row">
                  <div className="setting-copy">
                    <span className="setting-title">{dict.settings.auth.certIdentityTitle}</span>
                    <span className={settings.clientCertPath ? "setting-mono" : "setting-desc"}>
                      {settings.clientCertPath || dict.settings.auth.certIdentityEmpty}
                    </span>
                  </div>
                  <div className="setting-control">
                    {settings.clientCertPath && (
                      <button
                        type="button"
                        className="btn"
                        onClick={() => patch({ clientCertPath: "", clientCertEnabled: false })}
                      >
                        {dict.settings.auth.removeCertBtn}
                      </button>
                    )}
                    <button type="button" className="btn" onClick={handlePickCertificate}>
                      {dict.settings.auth.addCertBtn}
                    </button>
                  </div>
                </div>
              </div>
            </section>
          )}
        </>
      )}

      {/* 5. SSL/TLS */}
      {section === "settings/tls" && (
        <>
          <section className="section-block">
            <h1 className="section-heading">{dict.settings.tls.validationGroup}</h1>
            <div className="setting-group">
              <SwitchRow
                id="sw-ignore-cert"
                title={dict.settings.tls.ignoreCertTitle}
                description={dict.settings.tls.ignoreCertDesc}
                checked={settings.ignoreCertErrors}
                disabled={lockedSet.has("ignoreCertErrors")}
                onLabel={dict.common.on}
                offLabel={dict.common.off}
                onChange={(v) => patch({ ignoreCertErrors: v })}
              />
            </div>
          </section>

          <section className="section-block">
            <h2 className="section-heading">{dict.settings.tls.pinnedGroup}</h2>
            <div className="setting-group">
              {profiles.filter((p) => p.serverCertPin.trim().length > 0).length === 0 ? (
                <div className="setting-row">
                  <span className="setting-desc">{dict.settings.tls.pinnedEmpty}</span>
                </div>
              ) : (
                profiles
                  .filter((p) => p.serverCertPin.trim().length > 0)
                  .map((p) => (
                    <div key={p.id} className="setting-row">
                      <div className="setting-copy">
                        <span className="setting-title">
                          {p.name} ({p.server})
                        </span>
                        <span className="setting-mono">{p.serverCertPin}</span>
                      </div>
                      <div className="setting-control">
                        {p.managed ? (
                          <span className="tag env-client">{dict.connect.managedBadge}</span>
                        ) : (
                          <button
                            type="button"
                            className="btn"
                            onClick={() =>
                              void onRevokePin(p).catch((err) => setSettingsError(String(err)))
                            }
                          >
                            {dict.settings.tls.revokePin}
                          </button>
                        )}
                      </div>
                    </div>
                  ))
              )}
            </div>
          </section>
        </>
      )}

      {/* 6. DIAGNOSTICS */}
      {section === "settings/diagnostics" && (
        <>
          {resetMessage && (
            <div className="notice-banner" role="status">
              <IconInfo size={16} />
              <span>{resetMessage}</span>
            </div>
          )}

          <section className="section-block">
            <h1 className="section-heading">{dict.settings.diagnostics.loggingGroup}</h1>
            <div className="setting-group">
              <div className="setting-row">
                <div className="setting-copy">
                  <label htmlFor="sel-log-level" className="setting-title">
                    {dict.settings.diagnostics.logLevelTitle}
                  </label>
                  <span className="setting-desc">{dict.settings.diagnostics.logLevelDesc}</span>
                </div>
                <div className="setting-control">
                  <AppSelect<AppSettings["logLevel"]>
                    id="sel-log-level"
                    ariaLabel={dict.settings.diagnostics.logLevelTitle}
                    value={settings.logLevel}
                    onChange={(v) => patch({ logLevel: v })}
                    options={[
                      { value: "error", label: "Error" },
                      { value: "warn", label: "Warn" },
                      { value: "info", label: "Info" },
                      { value: "debug", label: "Debug" },
                      { value: "trace", label: "Trace" },
                    ]}
                  />
                </div>
              </div>

              <div className="setting-row setting-row-inline">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.diagnostics.appLogsTitle}</span>
                  <span className="setting-desc">{dict.settings.diagnostics.appLogsDesc}</span>
                </div>
                <div className="setting-control setting-control-inline">
                  <button type="button" className="btn" onClick={onOpenLogs}>
                    {dict.settings.diagnostics.viewLogsBtn}
                  </button>
                </div>
              </div>

              {!isMobile && (
                <div className="setting-row">
                  <div className="setting-copy">
                    <span className="setting-title">{dict.settings.diagnostics.logFileTitle}</span>
                    <span className="setting-mono">{envInfo?.logFilePath || "gpclient.log"}</span>
                  </div>
                  <div className="setting-control">
                    <button
                      type="button"
                      className="btn"
                      onClick={() =>
                        void vpnApi.revealLogFile().catch((err) => setSettingsError(String(err)))
                      }
                    >
                      {dict.common.reveal}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </section>

          <section className="section-block">
            <h2 className="section-heading">{dict.settings.diagnostics.selfTestGroup}</h2>
            <div className="setting-group">
              <div className="setting-row setting-row-inline">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.diagnostics.selfTestTitle}</span>
                  <span className="setting-desc">{dict.settings.diagnostics.selfTestDesc}</span>
                </div>
                <div className="setting-control setting-control-inline">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={diagRunning}
                    onClick={() => void handleRunDiagnostics()}
                  >
                    <IconRefresh size={14} />
                    <span>
                      {diagRunning
                        ? dict.settings.diagnostics.runningTestBtn
                        : dict.settings.diagnostics.runTestBtn}
                    </span>
                  </button>
                </div>
              </div>

              {diagError && (
                <div className="setting-row" role="alert">
                  <span className="field-error">{diagError}</span>
                </div>
              )}

              {diagResult && (
                <div className="setting-row setting-row-stack">
                  <div className="diag-grid">
                    <div className="telemetry-item">
                      <span className="telemetry-label">{dict.settings.diagnostics.publicIpv4Label}</span>
                      <span className="telemetry-value">
                        {diagResult.publicIpv4 || dict.settings.diagnostics.notDetected}
                      </span>
                    </div>
                    <div className="telemetry-item">
                      <span className="telemetry-label">{dict.settings.diagnostics.ipv6StatusLabel}</span>
                      <span className="telemetry-value">
                        {diagResult.ipv6Exposed
                          ? `${dict.settings.diagnostics.ipv6Exposed} (${diagResult.publicIpv6})`
                          : dict.settings.diagnostics.ipv6Safe}
                      </span>
                    </div>
                    <div className="telemetry-item">
                      <span className="telemetry-label">{dict.settings.diagnostics.gatewayReachLabel}</span>
                      <span className="telemetry-value">
                        {diagResult.gatewayTcpMs != null
                          ? `${diagResult.gatewayTcpMs} ms`
                          : dict.settings.diagnostics.notDetected}
                      </span>
                    </div>
                    <div className="telemetry-item">
                      <span className="telemetry-label">{dict.settings.diagnostics.activeDnsLabel}</span>
                      <span className="telemetry-value">
                        {diagResult.dnsServers.length > 0
                          ? diagResult.dnsServers.slice(0, 3).join(", ")
                          : dict.settings.diagnostics.notDetected}
                      </span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </section>

          <section className="section-block">
            <div className="profiles-header">
              <h2 className="section-heading">
                {dict.settings.diagnostics.historyGroup} ({sessionHistory.length})
              </h2>
              {sessionHistory.length > 0 && (
                <button
                  type="button"
                  className="btn"
                  onClick={() =>
                    void onClearSessionHistory().catch((err) => setSettingsError(String(err)))
                  }
                >
                  {dict.settings.diagnostics.clearHistoryBtn}
                </button>
              )}
            </div>
            <div className="setting-group">
              {sessionHistory.length === 0 ? (
                <div className="setting-row">
                  <span className="setting-desc">{dict.settings.diagnostics.historyEmpty}</span>
                </div>
              ) : (
                <>
                  {(() => {
                    const totalSecs = sessionHistory.reduce((acc, s) => acc + (s.durationSecs || 0), 0);
                    const totalRx = sessionHistory.reduce((acc, s) => acc + (s.rxBytes || 0), 0);
                    const totalTx = sessionHistory.reduce((acc, s) => acc + (s.txBytes || 0), 0);
                    const latItems = sessionHistory.filter((s) => s.latencyMs != null);
                    const avgLat =
                      latItems.length > 0
                        ? Math.round(
                            latItems.reduce((acc, s) => acc + (s.latencyMs ?? 0), 0) /
                              latItems.length
                          )
                        : null;
                    return (
                      <div className="setting-row history-summary-strip">
                        <div className="telemetry-item">
                          <span className="telemetry-label">
                            {dict.settings.diagnostics.historyTotalTime}
                          </span>
                          <span className="telemetry-value">{formatSessionDuration(totalSecs)}</span>
                        </div>
                        <div className="telemetry-item">
                          <span className="telemetry-label">
                            {dict.settings.diagnostics.historyTotalTraffic}
                          </span>
                          <span className="telemetry-value">
                            ↓ {formatCompactBytes(totalRx)} / ↑ {formatCompactBytes(totalTx)}
                          </span>
                        </div>
                        <div className="telemetry-item">
                          <span className="telemetry-label">
                            {dict.settings.diagnostics.historyAvgLatency}
                          </span>
                          <span className="telemetry-value">
                            {avgLat != null ? `${avgLat} ms` : "—"}
                          </span>
                        </div>
                      </div>
                    );
                  })()}
                  {sessionHistory.slice(0, 12).map((item) => (
                    <div key={item.id} className="setting-row">
                      <div className="setting-copy">
                        <span className="profile-name-line">
                          <span className="setting-title">{item.profileName}</span>
                          <span className="tag">{item.protocol}</span>
                          {item.latencyMs != null && <span className="tag">{item.latencyMs} ms</span>}
                        </span>
                        <span className="setting-mono">
                          {item.startedAt} • {formatSessionDuration(item.durationSecs)} • ↓{" "}
                          {formatCompactBytes(item.rxBytes)} / ↑ {formatCompactBytes(item.txBytes)}
                        </span>
                      </div>
                      <span className={`tag ${item.outcome === "disconnected" ? "saved" : ""}`}>
                        {item.outcome === "disconnected"
                          ? dict.settings.diagnostics.outcomeNormal
                          : dict.settings.diagnostics.outcomeError}
                      </span>
                    </div>
                  ))}
                </>
              )}
            </div>
          </section>

          <section className="section-block">
            <h2 className="section-heading">{dict.settings.diagnostics.engineGroup}</h2>
            <div className="setting-group">
              {isMobile ? (
                <div className="setting-row setting-row-inline">
                  <div className="setting-copy">
                    <span className="setting-title">{mobileEngineTitle}</span>
                    <span className="setting-desc">
                      {envInfo?.openconnectVersion || "Rust Native VPN Engine"}
                    </span>
                  </div>
                  <span className="tag saved">{dict.settings.diagnostics.engineStatusReady}</span>
                </div>
              ) : (
                <div className="setting-row setting-row-stack">
                  <div className="field">
                    <div className="field-label-row">
                      <label htmlFor="inp-oc-path">
                        {dict.settings.diagnostics.enginePathTitle} —{" "}
                        {envInfo?.openconnectAvailable
                          ? dict.settings.diagnostics.engineStatusReady
                          : dict.settings.diagnostics.engineStatusMissing}
                      </label>
                      <button
                        type="button"
                        className="inline-link-btn"
                        disabled={lockedSet.has("openconnectPath")}
                        onClick={async () => {
                          try {
                            const filters =
                              envInfo?.os === "windows"
                                ? [{ name: "OpenConnect", extensions: ["exe"] }]
                                : [{ name: "OpenConnect", extensions: ["*"] }];
                            const picked = await vpnApi.pickFile(filters);
                            if (picked) {
                              dirtyDraftsRef.current.openconnectPath = false;
                              setOcPathDraft(picked);
                              await onUpdateSettings({ openconnectPath: picked });
                              await onRefreshEnv();
                            }
                          } catch (err) {
                            setSettingsError(String(err));
                          }
                        }}
                      >
                        {dict.common.browse}
                      </button>
                    </div>
                    <input
                      id="inp-oc-path"
                      type="text"
                      className="text-input mono"
                      value={ocPathDraft}
                      disabled={lockedSet.has("openconnectPath")}
                      onChange={(e) => {
                        dirtyDraftsRef.current.openconnectPath = true;
                        setOcPathDraft(e.target.value);
                      }}
                      onBlur={() => {
                        if (dirtyDraftsRef.current.openconnectPath) {
                          dirtyDraftsRef.current.openconnectPath = false;
                          setSettingsError(null);
                          void onUpdateSettings({ openconnectPath: ocPathDraft })
                            .then(() => onRefreshEnv())
                            .catch((err) => setSettingsError(String(err)));
                        }
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && dirtyDraftsRef.current.openconnectPath) {
                          dirtyDraftsRef.current.openconnectPath = false;
                          setSettingsError(null);
                          void onUpdateSettings({ openconnectPath: ocPathDraft })
                            .then(() => onRefreshEnv())
                            .catch((err) => setSettingsError(String(err)));
                        }
                      }}
                      spellCheck={false}
                    />
                    {envInfo?.openconnectVersion && (
                      <span className="field-help">{envInfo.openconnectVersion}</span>
                    )}
                    {setupHint && <span className="field-help">{setupHint}</span>}
                    <div className="banner-actions" style={{ marginTop: 6 }}>
                      {!envInfo?.openconnectAvailable && !lockedSet.has("openconnectPath") && (
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={() =>
                            void onLaunchSetup().catch((err) => setSettingsError(String(err)))
                          }
                        >
                          <IconDownload size={14} />
                          <span>{dict.connect.setupOpenConnectBtn}</span>
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn"
                        onClick={() =>
                          void onRefreshEnv().catch((err) => setSettingsError(String(err)))
                        }
                      >
                        <IconRefresh size={14} />
                        <span>{dict.connect.rescanEngineBtn}</span>
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </section>

          <section className="section-block">
            <h2 className="section-heading">{dict.settings.diagnostics.maintenanceGroup}</h2>
            <div className="setting-group">
              <div className="setting-row setting-row-inline">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.diagnostics.exportDiagTitle}</span>
                  <span className="setting-desc">{dict.settings.diagnostics.exportDiagDesc}</span>
                </div>
                <div className="setting-control setting-control-inline">
                  <button type="button" className="btn" onClick={() => void handleExportDiagnostics()}>
                    {dict.settings.diagnostics.exportDiagBtn}
                  </button>
                </div>
              </div>

              <div className="setting-row setting-row-inline">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.diagnostics.backupTitle}</span>
                  <span className="setting-desc">{dict.settings.diagnostics.backupDesc}</span>
                </div>
                <div className="setting-control setting-control-inline">
                  <button type="button" className="btn" onClick={onOpenBackup}>
                    {dict.settings.diagnostics.backupBtn}
                  </button>
                </div>
              </div>

              <div className="setting-row setting-row-inline">
                <div className="setting-copy">
                  <span className="setting-title">{dict.settings.diagnostics.resetTitle}</span>
                  <span className="setting-desc">{dict.settings.diagnostics.resetDesc}</span>
                </div>
                <div className="setting-control setting-control-inline">
                  <button type="button" className="btn" onClick={handleReset}>
                    {dict.settings.diagnostics.resetBtn}
                  </button>
                </div>
              </div>
            </div>
          </section>
        </>
      )}

      {/* 7. ABOUT */}
      {section === "settings/about" && (
        <>
          <div className="about-hero">
            <BrandMark size={52} />
            <div className="setting-copy about-hero-copy">
              <div className="about-title-row">
                <h1 className="about-title">{dict.appName}</h1>
                <span className="about-version">
                  v{envInfo?.appVersion || "1.9.14"}
                </span>
                <span className="tag saved">{dict.settings.about.openSourceBadge}</span>
              </div>
              <p className="setting-desc" style={{ margin: 0 }}>
                {dict.settings.about.description}
              </p>
              <div className="about-update-row" aria-live="polite">
                <button
                  type="button"
                  className="btn"
                  disabled={checkingUpdate || isUpdateActive}
                  onClick={() => void onCheckUpdates()}
                >
                  <IconRefresh size={14} />
                  <span>
                    {checkingUpdate
                      ? dict.settings.about.checkingUpdates
                      : dict.settings.about.checkUpdatesNowBtn}
                  </span>
                </button>
                {updateInfo && !checkingUpdate && (
                  updateInfo.updateAvailable ? (
                    <>
                      <span className="about-status-pill update-available" role="status">
                        <IconInfo size={14} />
                        <span>
                          {dict.settings.about.updateAvailableBadge.replace(
                            "{ver}",
                            updateInfo.latestVersion
                          )}
                        </span>
                      </span>
                      {canSelfUpdate ? (
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={isUpdateActive}
                          onClick={() => void onDownloadUpdate()}
                        >
                          <IconDownload size={14} />
                          <span>
                            {updateProgress && updateProgress.stage === "downloading"
                              ? dict.settings.about.downloadingUpdate.replace(
                                  "{pct}",
                                  String(updateProgress.percent)
                                )
                              : updateProgress && updateProgress.stage === "verifying"
                              ? dict.settings.about.verifyingUpdate
                              : updateProgress && updateProgress.stage === "launching"
                              ? dict.settings.about.launchingUpdate
                              : updateProgress && updateProgress.stage === "done"
                              ? dict.settings.about.updateDoneBadge
                              : dict.settings.about.installUpdateBtn}
                          </span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={() => {
                            onUpdateError(null);
                            void vpnApi
                              .openExternalUrl(updateInfo.releaseUrl)
                              .catch((err) => onUpdateError(String(err)));
                          }}
                        >
                          <IconDownload size={14} />
                          <span>{dict.settings.about.downloadUpdateBtn}</span>
                        </button>
                      )}
                    </>
                  ) : (
                    <span className="about-status-pill saved" role="status">
                      <IconCheck size={14} />
                      <span>
                        {dict.settings.about.upToDateBadge.replace(
                          "{ver}",
                          updateInfo.currentVersion
                        )}
                      </span>
                    </span>
                  )
                )}
              </div>
              {updateProgress?.stage === "permission_required" && (
                <div className="notice-banner" role="status" style={{ marginTop: 8 }}>
                  <IconInfo size={16} />
                  <span>{dict.settings.about.permissionRequiredUpdate}</span>
                </div>
              )}
              {updateError && <span className="field-error">{updateError}</span>}
            </div>
          </div>

          {settings.featureHighlights && (
            <section className="section-block">
              <h2 className="section-heading">{dict.settings.about.whatsNewHeading}</h2>
              <div className="setting-group">
                <div className="setting-row setting-row-stack">
                  <div className="setting-copy">
                    <span className="setting-title">{dict.settings.about.releaseTitle}</span>
                    <span className="setting-desc">{dict.settings.about.releaseDate}</span>
                  </div>
                  <ul className="about-bullets">
                    <li>{dict.settings.about.releaseBullet1}</li>
                    <li>{dict.settings.about.releaseBullet2}</li>
                    <li>{dict.settings.about.releaseBullet3}</li>
                    <li>{dict.settings.about.releaseBullet4}</li>
                  </ul>
                </div>
              </div>
            </section>
          )}

          <section className="section-block">
            <h2 className="section-heading">{dict.settings.about.prefsHeading}</h2>
            <div className="setting-group">
              <SwitchRow
                id="sw-auto-updates"
                title={dict.settings.about.checkUpdatesTitle}
                description={dict.settings.about.checkUpdatesDesc}
                checked={settings.checkUpdatesAuto}
                onLabel={dict.common.on}
                offLabel={dict.common.off}
                onChange={(v) => patch({ checkUpdatesAuto: v })}
              />

              <SwitchRow
                id="sw-feature-hl"
                title={dict.settings.about.featureHighlightsTitle}
                description={dict.settings.about.featureHighlightsDesc}
                checked={settings.featureHighlights}
                onLabel={dict.common.on}
                offLabel={dict.common.off}
                onChange={(v) => patch({ featureHighlights: v })}
              />
            </div>
          </section>

          {envInfo && (
            <section className="section-block">
              <h2 className="section-heading">{dict.settings.about.platformHeading}</h2>
              <div className="setting-group">
                <div className="setting-row">
                  <span className="setting-title">{dict.settings.about.platformBackendLabel}</span>
                  <span className="setting-mono">
                    {envInfo.backendKind} ({envInfo.os}/{envInfo.arch})
                  </span>
                </div>
                <div className="setting-row">
                  <span className="setting-title">
                    {isMobile ? mobileEngineTitle : "OpenConnect"}
                  </span>
                  <span className="setting-mono">{envInfo.openconnectVersion}</span>
                </div>
              </div>
            </section>
          )}

          <p className="about-disclaimer">{dict.settings.about.disclaimer}</p>
        </>
      )}

      {/* Client Version Details Dialog */}
      <dialog
        ref={clientVerDialogRef}
        className="app-dialog"
        aria-labelledby="client-ver-dialog-title"
        onCancel={(e) => {
          e.preventDefault();
          setClientVersionOpen(false);
        }}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            patch({ clientVersion: draftVersion.trim() });
            setClientVersionOpen(false);
          }}
        >
          <div className="dialog-header">
            <h2 id="client-ver-dialog-title" className="dialog-title">
              {dict.settings.connection.clientVersionModalTitle}
            </h2>
            <button
              type="button"
              className="btn btn-ghost btn-icon"
              aria-label={dict.common.close}
              onClick={() => setClientVersionOpen(false)}
            >
              <IconClose />
            </button>
          </div>
          <div className="dialog-body">
            <div className="field">
              <label htmlFor="inp-client-ver">{dict.settings.connection.clientVersionInputLabel}</label>
              <input
                id="inp-client-ver"
                type="text"
                className="text-input mono"
                value={draftVersion}
                onChange={(e) => setDraftVersion(e.target.value)}
                placeholder={dict.settings.connection.clientVersionInputPlaceholder}
              />
            </div>
          </div>
          <div className="dialog-footer">
            <button type="button" className="btn" onClick={() => setClientVersionOpen(false)}>
              {dict.common.cancel}
            </button>
            <button type="submit" className="btn btn-primary">
              {dict.common.save}
            </button>
          </div>
        </form>
      </dialog>

      {/* Advanced Tunables Dialog */}
      <dialog
        ref={tunablesDialogRef}
        className="app-dialog"
        aria-labelledby="tunables-dialog-title"
        onCancel={(e) => {
          e.preventDefault();
          setTunablesOpen(false);
        }}
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const parsedReconnect = Number(draftReconnect);
            const reconnectTimeout =
              Number.isFinite(parsedReconnect) && parsedReconnect > 0
                ? Math.min(3600, Math.max(10, Math.round(parsedReconnect)))
                : 300;
            const mtuRaw = draftMtu.trim() ? Number(draftMtu.trim()) : null;
            const dpdRaw = draftDpd.trim() ? Number(draftDpd.trim()) : null;
            patch({
              customHostname: draftHostname.trim(),
              reconnectTimeout,
              mtu:
                mtuRaw !== null && Number.isFinite(mtuRaw)
                  ? Math.min(1500, Math.max(576, Math.round(mtuRaw)))
                  : null,
              dpdInterval:
                dpdRaw !== null && Number.isFinite(dpdRaw)
                  ? Math.min(600, Math.max(10, Math.round(dpdRaw)))
                  : null,
            });
            setTunablesOpen(false);
          }}
        >
          <div className="dialog-header">
            <h2 id="tunables-dialog-title" className="dialog-title">
              {dict.settings.connection.tunablesTitle}
            </h2>
            <button
              type="button"
              className="btn btn-ghost btn-icon"
              aria-label={dict.common.close}
              onClick={() => setTunablesOpen(false)}
            >
              <IconClose />
            </button>
          </div>
          <div className="dialog-body">
            <div className="field">
              <label htmlFor="inp-tune-host">{dict.settings.connection.customHostnameLabel}</label>
              <input
                id="inp-tune-host"
                type="text"
                className="text-input mono"
                value={draftHostname}
                onChange={(e) => setDraftHostname(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="inp-tune-reconnect">{dict.settings.connection.reconnectTimeoutLabel}</label>
              <input
                id="inp-tune-reconnect"
                type="number"
                min={10}
                max={3600}
                className="text-input mono"
                value={draftReconnect}
                onChange={(e) => setDraftReconnect(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="inp-tune-mtu">{dict.settings.connection.mtuLabel}</label>
              <input
                id="inp-tune-mtu"
                type="number"
                min={576}
                max={1500}
                className="text-input mono"
                value={draftMtu}
                onChange={(e) => setDraftMtu(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="inp-tune-dpd">{dict.settings.connection.dpdLabel}</label>
              <input
                id="inp-tune-dpd"
                type="number"
                min={10}
                max={600}
                className="text-input mono"
                value={draftDpd}
                onChange={(e) => setDraftDpd(e.target.value)}
              />
            </div>
          </div>
          <div className="dialog-footer">
            <button type="button" className="btn" onClick={() => setTunablesOpen(false)}>
              {dict.common.cancel}
            </button>
            <button type="submit" className="btn btn-primary">
              {dict.common.save}
            </button>
          </div>
        </form>
      </dialog>

      {/* HIP XML Preview Dialog */}
      <dialog
        ref={hipDialogRef}
        className="app-dialog app-dialog-wide"
        aria-labelledby="hip-preview-dialog-title"
        onCancel={(e) => {
          e.preventDefault();
          setHipPreview(null);
        }}
      >
        <div className="dialog-header">
          <h2 id="hip-preview-dialog-title" className="dialog-title">
            {dict.settings.hip.previewModalTitle}
          </h2>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            aria-label={dict.common.close}
            onClick={() => setHipPreview(null)}
          >
            <IconClose />
          </button>
        </div>
        <div className="dialog-body">
          <pre className="log-viewer" tabIndex={0}>{hipPreview?.xmlPreview ?? ""}</pre>
        </div>
        <div className="dialog-footer">
          <button type="button" className="btn btn-primary" onClick={() => setHipPreview(null)}>
            {dict.common.close}
          </button>
        </div>
      </dialog>
    </div>
  );
}
