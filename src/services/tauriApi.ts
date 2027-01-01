import type {
  AppSettings,
  EnvironmentInfo,
  GatewayLatencyResult,
  GatewayOption,
  HipPreviewReport,
  InstalledAppInfo,
  LanguageCode,
  LogEntry,
  NetworkDiagnosticsResult,
  PersistedStore,
  SaveProfileInput,
  ServerCertInspection,
  TotpCodeSnapshot,
  UpdateCheckResult,
  UpdateProgressEvent,
  VpnStatusSnapshot,
} from "../types/vpn";

export function detectDefaultUiLanguage(): LanguageCode {
  if (typeof window !== "undefined") {
    const q = new URLSearchParams(window.location.search).get("lang")?.toLowerCase();
    if (q === "en" || q === "de" || q === "es" || q === "fr" || q === "tr") return q;
    const navLang = (navigator.language || "en").toLowerCase();
    if (navLang.startsWith("tr")) return "tr";
    if (navLang.startsWith("de")) return "de";
    if (navLang.startsWith("es")) return "es";
    if (navLang.startsWith("fr")) return "fr";
  }
  return "en";
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export const isTauriRuntime = (): boolean =>
  typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);

async function invokeTauri<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

// Browser-only in-memory fallback (used strictly when running Vite standalone for UI/Unslop preview)
const previewSettings: AppSettings = {
  theme: "dark",
  language: detectDefaultUiLanguage(),
  systemTrayFlyout: false,
  atLogin: "dont_start",
  onManualLaunch: "show_main",
  autoConnectOnLaunch: false,
  desktopNotifications: true,
  globalShortcutEnabled: true,
  globalShortcut: "CommandOrControl+Alt+V",
  trafficRouting: "system_vpn",
  localProxyPort: 1080,
  reportedOs: "win",
  clientVersion: "",
  gatewaySelection: "auto",
  gatewayIpPreference: "auto",
  ipv4OnlyTunnel: false,
  forceTcpTransport: false,
  disableXmlPost: false,
  customHostname: "",
  reconnectTimeout: 300,
  mtu: null,
  dpdInterval: null,
  splitTunnelMode: "all",
  splitTunnelApps: [],
  trustedWifiSsids: [],
  trustedWifiAction: "none",
  autoReconnectOnWake: true,
  androidKillSwitch: false,
  allowLan: false,
  hipEnabled: false,
  hipGenerationMode: "auto",
  hipScriptPath: "",
  hipDetector: "auto",
  lastHipReportAt: null,
  rememberUsernames: true,
  rememberPasswords: true,
  rememberSessionCookies: true,
  autoReadSmsOtp: true,
  biometricLock: false,
  useSystemBrowser: false,
  browser: "auto",
  clientCertEnabled: false,
  clientCertPath: "",
  ignoreCertErrors: false,
  logLevel: "info",
  openconnectPath: "C:\\Program Files\\OpenConnect\\openconnect.exe",
  checkUpdatesAuto: true,
  featureHighlights: true,
};

let previewStore: PersistedStore = {
  activeProfileId: "demo-gp",
  profiles: [
    {
      id: "demo-gp",
      name: "Corporate GlobalProtect",
      server: "vpn.example.com",
      protocol: "gp",
      useDirectGateway: true,
      authGroup: "",
      username: "user@example.com",
      hasSavedPassword: true,
      hasTotpSecret: true,
      pinned: true,
      managed: true,
      environment: "production",
      serverCertPin: "",
      notes: "GlobalProtect Gateway • SMS 2FA",
      lastConnectedAt: null,
      cachedGateways: [],
      preferredGateway: null,
      customIncludeRoutes: [],
      customExcludeRoutes: [],
      customDns: [],
    },
    {
      id: "demo-office",
      name: "Branch Office (AnyConnect)",
      server: "anyconnect.example.com",
      protocol: "anyconnect",
      useDirectGateway: false,
      authGroup: "Employees",
      username: "jdoe",
      hasSavedPassword: false,
      environment: "client",
      serverCertPin: "",
      notes: "Sample secondary profile",
      lastConnectedAt: null,
      cachedGateways: [],
      preferredGateway: null,
      customIncludeRoutes: [],
      customExcludeRoutes: [],
      customDns: [],
    },
  ],
  settings: { ...previewSettings },
  sessionHistory: [
    {
      id: "hist-1",
      profileName: "Corporate GlobalProtect",
      server: "vpn.example.com",
      protocol: "ESP (UDP)",
      startedAt: "2026-12-27 09:15",
      endedAt: "2026-12-27 11:42",
      durationSecs: 8820,
      rxBytes: 148_920_320,
      txBytes: 24_510_400,
      latencyMs: 22,
      outcome: "disconnected",
    },
    {
      id: "hist-2",
      profileName: "Branch Office (AnyConnect)",
      server: "anyconnect.example.com",
      protocol: "CSTP (TLS)",
      startedAt: "2026-12-26 14:10",
      endedAt: "2026-12-26 15:05",
      durationSecs: 3300,
      rxBytes: 42_180_000,
      txBytes: 8_940_120,
      latencyMs: 31,
      outcome: "disconnected",
    },
  ],
};

let previewStatus: VpnStatusSnapshot = {
  state: "disconnected",
  message: "",
  activeProfileId: "demo-gp",
  activeServer: "vpn.example.com",
  assignedIp: "",
  tunnelProtocol: "",
  connectedAtEpochMs: null,
  pendingSmsPrompt: null,
  pendingCertServer: null,
  pendingCertPin: null,
  pendingGateways: [],
};

let previewLogs: LogEntry[] = [
  {
    timestamp: "00:55:10",
    level: "INFO",
    message: "[Preview] Standalone browser preview mode (Tauri native engine active in desktop app).",
  },
];

const previewStateListeners = new Set<(s: VpnStatusSnapshot) => void>();
const previewLogListeners = new Set<(l: LogEntry) => void>();
let fallbackClipboardTimer: number | null = null;

function emitPreviewState(next: VpnStatusSnapshot) {
  previewStatus = next;
  previewStateListeners.forEach((fn) => fn(next));
}

function emitPreviewLog(level: string, message: string) {
  const entry: LogEntry = {
    timestamp: new Date().toTimeString().slice(0, 8),
    level,
    message,
  };
  previewLogs = [...previewLogs, entry];
  previewLogListeners.forEach((fn) => fn(entry));
}

export const vpnApi = {
  async getInitialState(): Promise<[PersistedStore, VpnStatusSnapshot, EnvironmentInfo]> {
    if (isTauriRuntime()) {
      return invokeTauri("get_initial_state");
    }
    return [
      structuredClone(previewStore),
      structuredClone(previewStatus),
      {
        os: "windows",
        arch: "x86_64",
        appVersion: "1.9.14",
        openconnectPath: "C:\\Program Files\\GPClient Open\\runtime\\openconnect-v9.12-222-win64\\openconnect.exe",
        openconnectAvailable: true,
        openconnectVersion: "OpenConnect version v9.12-222 (Built-in)",
        logFilePath: "%LOCALAPPDATA%\\GPClientOpen\\logs\\gpclient.log",
        configFilePath: "%LOCALAPPDATA%\\GPClientOpen\\config.json",
        backendKind: "windows-openconnect-conpty",
        selfUpdateSupported: true,
      },
    ];
  },

  async saveProfile(input: SaveProfileInput): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("save_profile", { input });
    }
    const id = input.id || `prof-${Date.now()}`;
    const existing = previewStore.profiles.find((p) => p.id === id);
    const hasSavedPassword =
      input.password === null
        ? Boolean(existing?.hasSavedPassword)
        : input.password.length > 0 && previewStore.settings.rememberPasswords;
    const sameEndpoint =
      existing &&
      existing.server.toLowerCase() === input.server.trim().toLowerCase() &&
      existing.protocol === input.protocol;
    const next = {
      id,
      name: input.name.trim(),
      server: input.server.trim(),
      protocol: input.protocol,
      useDirectGateway: input.useDirectGateway,
      authGroup: input.authGroup.trim(),
      username: input.username.trim(),
      hasSavedPassword,
      hasTotpSecret:
        input.totpSecret === undefined || input.totpSecret === null
          ? Boolean(existing?.hasTotpSecret)
          : input.totpSecret.trim().length > 0,
      pinned: input.pinned ?? Boolean(existing?.pinned),
      environment: (input.environment ?? existing?.environment ?? "").trim().toLowerCase(),
      serverCertPin: input.serverCertPin.trim(),
      notes: input.notes.trim(),
      lastConnectedAt: existing?.lastConnectedAt ?? null,
      cachedGateways: sameEndpoint ? existing.cachedGateways : [],
      preferredGateway: sameEndpoint ? existing.preferredGateway : null,
      customIncludeRoutes: input.customIncludeRoutes ?? [],
      customExcludeRoutes: input.customExcludeRoutes ?? [],
      customDns: input.customDns ?? [],
    };
    const idx = previewStore.profiles.findIndex((p) => p.id === id);
    if (idx >= 0) previewStore.profiles[idx] = next;
    else previewStore.profiles.push(next);
    previewStore.activeProfileId = id;
    return structuredClone(previewStore);
  },

  async deleteProfile(profileId: string): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("delete_profile", { profileId });
    }
    previewStore.profiles = previewStore.profiles.filter((p) => p.id !== profileId);
    if (previewStore.activeProfileId === profileId) {
      previewStore.activeProfileId = previewStore.profiles[0]?.id ?? null;
    }
    return structuredClone(previewStore);
  },

  async setActiveProfile(profileId: string): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("set_active_profile", { profileId });
    }
    previewStore.activeProfileId = profileId;
    return structuredClone(previewStore);
  },

  async toggleProfilePin(profileId: string): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("toggle_profile_pin", { profileId });
    }
    const p = previewStore.profiles.find((x) => x.id === profileId);
    if (p) p.pinned = !p.pinned;
    return structuredClone(previewStore);
  },

  async duplicateProfile(profileId: string, suffix?: string): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("duplicate_profile", { profileId, suffix: suffix ?? "Copy" });
    }
    const src = previewStore.profiles.find((x) => x.id === profileId);
    if (src) {
      const copy = {
        ...structuredClone(src),
        id: `prof-${Date.now()}`,
        name: `${src.name} (${suffix || "Copy"})`,
        pinned: false,
        lastConnectedAt: null,
      };
      previewStore.profiles.push(copy);
      previewStore.activeProfileId = copy.id;
    }
    return structuredClone(previewStore);
  },

  async getProfileTotpCode(profileId: string): Promise<TotpCodeSnapshot> {
    if (isTauriRuntime()) {
      return invokeTauri("get_profile_totp_code", { profileId });
    }
    const sec = Math.floor(Date.now() / 1000);
    const step = Math.floor(sec / 30);
    const code = String(((step * 7919 + profileId.length * 104729) % 900000) + 100000);
    return { code, secondsRemaining: 30 - (sec % 30) };
  },

  async inspectServerCertificate(server: string): Promise<ServerCertInspection> {
    if (isTauriRuntime()) {
      return invokeTauri("inspect_server_certificate", { server });
    }
    const clean = server.trim().replace(/^https?:\/\//i, "").split("/")[0] || "vpn.example.com";
    return {
      host: clean,
      port: 443,
      pinSha256: "pin-sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0=",
      certSha256Hex: "9F:86:D0:81:88:4C:7D:65",
      subjectCn: clean,
      issuerCn: "Corporate Internal Root CA",
      notBefore: "2026-01-01",
      notAfter: "2028-12-31",
    };
  },

  async clearProfileCertPassword(profileId: string): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("clear_profile_cert_password", { profileId });
    }
    const p = previewStore.profiles.find((x) => x.id === profileId);
    if (p) p.hasClientCertPassword = false;
    return structuredClone(previewStore);
  },

  async probeGatewaysLatency(gateways: GatewayOption[]): Promise<GatewayLatencyResult[]> {
    if (isTauriRuntime()) {
      return invokeTauri("probe_gateways_latency", { gateways });
    }
    return gateways.map((g, idx) => ({
      name: g.name,
      host: g.host,
      latencyMs: 18 + idx * 14,
    }));
  },

  async clearProfilePassword(profileId: string): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("clear_profile_password", { profileId });
    }
    const p = previewStore.profiles.find((x) => x.id === profileId);
    if (p) p.hasSavedPassword = false;
    return structuredClone(previewStore);
  },

  async clearProfileTotp(profileId: string): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("clear_profile_totp", { profileId });
    }
    const p = previewStore.profiles.find((x) => x.id === profileId);
    if (p) p.hasTotpSecret = false;
    return structuredClone(previewStore);
  },

  async clearProfileGatewayCache(profileId: string): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("clear_profile_gateway_cache", { profileId });
    }
    const p = previewStore.profiles.find((x) => x.id === profileId);
    if (p) {
      p.cachedGateways = [];
      p.preferredGateway = null;
    }
    return structuredClone(previewStore);
  },

  async updateSettings(settings: AppSettings): Promise<AppSettings> {
    if (isTauriRuntime()) {
      return invokeTauri("update_settings", { settings });
    }
    previewStore.settings = structuredClone(settings);
    return structuredClone(settings);
  },

  async resetSettings(): Promise<AppSettings> {
    if (isTauriRuntime()) {
      return invokeTauri("reset_settings");
    }
    const lang = previewStore.settings.language;
    previewStore.settings = { ...previewSettings, language: lang };
    return structuredClone(previewStore.settings);
  },

  async connectVpn(profileId: string, oneTimePassword?: string): Promise<void> {
    if (isTauriRuntime()) {
      return invokeTauri("connect_vpn", {
        profileId,
        oneTimePassword: oneTimePassword || null,
      });
    }
    const p = previewStore.profiles.find((x) => x.id === profileId);
    if (!p) throw new Error("Profile not found.");
    emitPreviewLog("INFO", `[Preview] Connecting to ${p.server} (${p.protocol})...`);
    emitPreviewState({
      ...previewStatus,
      state: "connecting",
      activeProfileId: p.id,
      activeServer: p.server,
      message: `${p.server}...`,
    });
    window.setTimeout(() => {
      emitPreviewLog("INFO", "Please enter your token code");
      emitPreviewState({
        ...previewStatus,
        state: "waiting_for_sms",
        activeProfileId: p.id,
        activeServer: p.server,
        pendingSmsPrompt: "Please enter your token code",
        message: `${p.server} — SMS / OTP`,
      });
    }, 350);
  },

  async disconnectVpn(): Promise<void> {
    if (isTauriRuntime()) {
      return invokeTauri("disconnect_vpn");
    }
    emitPreviewLog("INFO", "[Preview] Disconnected cleanly.");
    emitPreviewState({
      state: "disconnected",
      message: "",
      activeProfileId: previewStatus.activeProfileId,
      activeServer: previewStatus.activeServer,
      assignedIp: "",
      tunnelProtocol: "",
      connectedAtEpochMs: null,
      pendingSmsPrompt: null,
      pendingCertServer: null,
      pendingCertPin: null,
      pendingGateways: [],
    });
  },

  async submitSmsCode(code: string): Promise<void> {
    if (isTauriRuntime()) {
      return invokeTauri("submit_sms_code", { code });
    }
    emitPreviewLog("INFO", "[Preview] SMS code submitted.");
    emitPreviewState({
      ...previewStatus,
      state: "connected",
      assignedIp: "10.10.42.18",
      tunnelProtocol: "ESP (UDP)",
      connectedAtEpochMs: Date.now(),
      pendingSmsPrompt: null,
      pendingGateways: [],
      rxBytes: 1_840_220,
      txBytes: 412_910,
      rxBps: 48_120,
      txBps: 12_400,
      latencyMs: 24,
      gatewayIp: "203.0.113.10",
      mtu: 1326,
      dnsServers: ["10.0.0.53", "10.0.0.54"],
      includeRoutes: ["0.0.0.0/0", "10.0.0.53/32"],
      excludeRoutes: ["192.168.0.0/16", "172.16.0.0/12"],
      sessionExpiresAt: "2026-12-29 23:55 UTC",
      sessionExpiresAtEpochMs: Date.now() + 3 * 3600 * 1000,
      message: "10.10.42.18",
    });
  },

  async selectGateway(gatewayName: string): Promise<void> {
    if (isTauriRuntime()) {
      return invokeTauri("select_gateway", { gatewayName });
    }
    emitPreviewLog("INFO", `[Preview] Gateway selected: ${gatewayName}`);
    emitPreviewState({
      ...previewStatus,
      state: "connected",
      assignedIp: "10.10.42.18",
      tunnelProtocol: "ESP (UDP)",
      connectedAtEpochMs: Date.now(),
      pendingGateways: [],
      message: `${gatewayName} (10.10.42.18)`,
    });
  },

  async respondCertApproval(accept: boolean, savePin: boolean, pin?: string | null): Promise<void> {
    if (isTauriRuntime()) {
      return invokeTauri("respond_cert_approval", {
        accept,
        savePin,
        pin: pin ?? null,
      });
    }
    emitPreviewState({
      ...previewStatus,
      state: accept ? "connecting" : "disconnected",
      pendingCertServer: null,
      pendingCertPin: null,
    });
  },

  async getLogs(): Promise<LogEntry[]> {
    if (isTauriRuntime()) {
      return invokeTauri("get_logs");
    }
    return [...previewLogs];
  },

  async clearLogs(): Promise<void> {
    if (isTauriRuntime()) {
      return invokeTauri("clear_logs");
    }
    previewLogs = [];
  },

  async previewHipReport(): Promise<HipPreviewReport> {
    if (isTauriRuntime()) {
      return invokeTauri("preview_hip_report");
    }
    return {
      generatedAt: new Date().toISOString().slice(0, 19).replace("T", " "),
      osName: "windows",
      hostName: "DESKTOP-LOCAL",
      architecture: "x86_64",
      xmlPreview: `<?xml version="1.0" encoding="UTF-8"?>\n<hip-report name="hip-report">\n  <host-info>\n    <os>windows</os>\n    <arch>x86_64</arch>\n    <client-version>GPClient Open 1.9.14</client-version>\n  </host-info>\n</hip-report>`,
    };
  },

  async revealLogFile(): Promise<void> {
    if (isTauriRuntime()) {
      return invokeTauri("reveal_log_file");
    }
  },

  async refreshEnvironment(): Promise<EnvironmentInfo> {
    if (isTauriRuntime()) {
      return invokeTauri("refresh_environment");
    }
    return {
      os: "windows",
      arch: "x86_64",
      appVersion: "1.9.14",
      openconnectPath: "C:\\Program Files\\GPClient Open\\runtime\\openconnect-v9.12-222-win64\\openconnect.exe",
      openconnectAvailable: true,
      openconnectVersion: "OpenConnect version v9.12-222 (Built-in)",
      logFilePath: "%LOCALAPPDATA%\\GPClientOpen\\logs\\gpclient.log",
      configFilePath: "%LOCALAPPDATA%\\GPClientOpen\\config.json",
      backendKind: "windows-openconnect-conpty",
      selfUpdateSupported: true,
    };
  },

  async checkForUpdates(): Promise<UpdateCheckResult> {
    if (isTauriRuntime()) {
      return invokeTauri("check_for_updates");
    }
    return {
      updateAvailable: false,
      currentVersion: "1.9.14",
      latestVersion: "1.9.14",
      releaseUrl: "https://github.com/mattmurdock0011/GPClient-Open/releases/latest",
      publishedAt: null,
      releaseNotes: "",
      assetName: null,
      assetDownloadUrl: null,
      assetSizeBytes: null,
      assetSha256: null,
    };
  },

  async downloadAndLaunchUpdate(
    url: string,
    filename: string,
    expectedSha256?: string | null
  ): Promise<string> {
    if (isTauriRuntime()) {
      return invokeTauri("download_and_launch_update", {
        url,
        filename,
        expectedSha256: expectedSha256 ?? null,
      });
    }
    return filename;
  },

  async submitSamlCookie(preloginCookie: string, username?: string | null): Promise<void> {
    if (isTauriRuntime()) {
      return invokeTauri("submit_saml_cookie", {
        preloginCookie,
        username: username ?? null,
      });
    }
  },

  async listInstalledApps(): Promise<InstalledAppInfo[]> {
    if (isTauriRuntime()) {
      return invokeTauri("list_installed_apps");
    }
    return [
      { packageName: "com.android.chrome", label: "Google Chrome" },
      { packageName: "com.whatsapp", label: "WhatsApp" },
      { packageName: "com.spotify.music", label: "Spotify" },
      { packageName: "com.microsoft.rdc.androidx", label: "Windows App (RDP)" },
    ];
  },

  async checkBiometricAvailable(): Promise<boolean> {
    if (isTauriRuntime()) {
      return invokeTauri("check_biometric_available");
    }
    return false;
  },

  async authenticateBiometric(title: string, subtitle: string): Promise<boolean> {
    if (isTauriRuntime()) {
      return invokeTauri("authenticate_biometric", { title, subtitle });
    }
    return true;
  },

  async getCurrentWifiSsid(): Promise<string | null> {
    if (isTauriRuntime()) {
      return invokeTauri("get_current_wifi_ssid");
    }
    return "Office-WiFi-5G";
  },

  async openSystemVpnSettings(): Promise<void> {
    if (isTauriRuntime()) {
      return invokeTauri("open_system_vpn_settings");
    }
  },

  async runNetworkDiagnostics(): Promise<NetworkDiagnosticsResult> {
    if (isTauriRuntime()) {
      return invokeTauri("run_network_diagnostics");
    }
    return {
      checkedAt: new Date().toISOString().slice(0, 19).replace("T", " ") + " UTC",
      vpnConnected: previewStatus.state === "connected",
      assignedVpnIp: previewStatus.assignedIp,
      publicIpv4: "198.51.100.42",
      publicIpv6: null,
      ipv6Exposed: false,
      dnsServers: ["10.0.0.53", "1.1.1.1"],
      gatewayHost: previewStatus.activeServer || "vpn.example.com",
      gatewayTcpMs: 24,
      dnsResolveOk: true,
    };
  },

  async clearSessionHistory(): Promise<PersistedStore> {
    if (isTauriRuntime()) {
      return invokeTauri("clear_session_history");
    }
    previewStore.sessionHistory = [];
    return structuredClone(previewStore);
  },

  async exportSanitizedDiagnostics(): Promise<string> {
    if (isTauriRuntime()) {
      return invokeTauri("export_sanitized_diagnostics");
    }
    return "=== GPClient Open Sanitized Diagnostics Report ===\nApp Version: 1.9.14\nPlatform: windows/x86_64\nLogs scrubbed: 0 sensitive tokens.\n";
  },

  async consumePendingQuickConnect(): Promise<boolean> {
    if (isTauriRuntime()) {
      return invokeTauri<boolean>("consume_pending_quick_connect").catch(() => false);
    }
    return false;
  },

  async saveExportedFile(
    filename: string,
    content: string,
    mimeType: string,
    os?: string
  ): Promise<"saved" | "shared" | "cancelled"> {
    if (isTauriRuntime()) {
      if (os === "ios") {
        if (typeof navigator !== "undefined" && typeof navigator.share === "function") {
          const file = new File([content], filename, {
            type: mimeType || "application/octet-stream",
          });
          if (!navigator.canShare || navigator.canShare({ files: [file] })) {
            try {
              await navigator.share({ files: [file], title: filename });
              return "shared";
            } catch (err) {
              if (err instanceof DOMException && err.name === "AbortError") {
                return "cancelled";
              }
              throw err;
            }
          }
        }
        throw new Error("File export sharing is not supported on this iOS runtime.");
      }
      if (os === "android") {
        const res = await invokeTauri<string>("save_exported_file", {
          filename,
          content,
          mimeType,
        });
        return res === "cancelled" ? "cancelled" : "shared";
      }
      const res = await invokeTauri<string>("save_exported_file", {
        filename,
        content,
        mimeType,
      });
      return res === "cancelled" ? "cancelled" : "saved";
    }
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 5000);
    return "saved";
  },

  async copySecretToClipboard(secret: string, ttlSeconds = 45): Promise<void> {
    if (isTauriRuntime()) {
      try {
        await invokeTauri("copy_secret_to_clipboard", { secret, ttlSeconds });
        return;
      } catch {
        // Fallback to WebView clipboard when native bridge is unavailable (e.g., iOS/preview)
      }
    }
    await navigator.clipboard.writeText(secret);
    if (fallbackClipboardTimer !== null) {
      window.clearTimeout(fallbackClipboardTimer);
      fallbackClipboardTimer = null;
    }
    const expected = secret;
    fallbackClipboardTimer = window.setTimeout(() => {
      fallbackClipboardTimer = null;
      void navigator.clipboard
        ?.readText?.()
        .then((cur) => {
          if (cur === expected) return navigator.clipboard.writeText("");
        })
        .catch(() => {});
    }, Math.max(5, Math.min(300, ttlSeconds)) * 1000);
  },

  async clearSecretClipboard(): Promise<void> {
    if (fallbackClipboardTimer !== null) {
      window.clearTimeout(fallbackClipboardTimer);
      fallbackClipboardTimer = null;
    }
    if (isTauriRuntime()) {
      await invokeTauri("clear_secret_clipboard").catch(() => {});
    }
  },

  async getProfilePasswordForExport(profileId: string): Promise<string | null> {
    if (isTauriRuntime()) {
      return invokeTauri("get_profile_password_for_export", { profileId });
    }
    return "preview-demo-password";
  },

  async getProfilePasswordsForExport(
    profileIds: string[]
  ): Promise<Record<string, string | null>> {
    if (profileIds.length === 0) return {};
    if (isTauriRuntime()) {
      return invokeTauri("get_profile_passwords_for_export", { profileIds });
    }
    const out: Record<string, string | null> = {};
    for (const id of profileIds) {
      out[id] = "preview-demo-password";
    }
    return out;
  },

  async launchOpenConnectSetup(): Promise<string> {
    if (isTauriRuntime()) {
      return invokeTauri("launch_openconnect_setup");
    }
    return "choco install openconnect";
  },

  async openExternalUrl(url: string): Promise<void> {
    const trimmed = url.trim();
    if (
      !trimmed ||
      trimmed.length > 8192 ||
      Array.from(trimmed).some((ch) => {
        const code = ch.charCodeAt(0);
        return code <= 0x1f || code === 0x7f;
      })
    ) {
      throw new Error("Invalid URL.");
    }
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error("Invalid URL.");
    }
    if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password) {
      throw new Error("Only credential-free HTTPS URLs are permitted.");
    }
    if (isTauriRuntime()) {
      const { openUrl } = await import("@tauri-apps/plugin-opener");
      await openUrl(parsed.toString());
      return;
    }
    window.open(parsed.toString(), "_blank", "noopener,noreferrer");
  },

  async pickFile(filters: { name: string; extensions: string[] }[]): Promise<string | null> {
    if (isTauriRuntime()) {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const res = await open({ multiple: false, filters });
      return typeof res === "string" ? res : null;
    }
    return null;
  },

  async subscribeEvents(
    onState: (s: VpnStatusSnapshot) => void,
    onLog: (l: LogEntry) => void,
    onStore?: (store: PersistedStore) => void,
    onSmsOtp?: (code: string) => void,
    onQuickConnect?: () => void,
    onUpdateProgress?: (progress: UpdateProgressEvent) => void,
    onImportUri?: (uri: string) => void,
    onUpdateError?: (message: string) => void
  ): Promise<() => void> {
    if (isTauriRuntime()) {
      const { listen } = await import("@tauri-apps/api/event");
      const [unState, unLog, unStore, unSms, unQuick, unUpd, unImport, unUpdErr] =
        await Promise.all([
          listen<VpnStatusSnapshot>("vpn://state", (e) => onState(e.payload)),
          listen<LogEntry>("vpn://log", (e) => onLog(e.payload)),
          onStore
            ? listen<PersistedStore>("vpn://store", (e) => onStore(e.payload))
            : Promise.resolve(null),
          onSmsOtp
            ? listen<string>("vpn://sms-otp", (e) => onSmsOtp(e.payload))
            : Promise.resolve(null),
          onQuickConnect
            ? listen<boolean>("vpn://quick-connect", () => onQuickConnect())
            : Promise.resolve(null),
          onUpdateProgress
            ? listen<UpdateProgressEvent>("vpn://update-progress", (e) =>
                onUpdateProgress(e.payload)
              )
            : Promise.resolve(null),
          onImportUri
            ? listen<string>("vpn://import-uri", (e) => onImportUri(e.payload))
            : Promise.resolve(null),
          onUpdateError
            ? listen<string>("vpn://update-error", (e) => onUpdateError(e.payload))
            : Promise.resolve(null),
        ]);
      return () => {
        unState();
        unLog();
        unStore?.();
        unSms?.();
        unQuick?.();
        unUpd?.();
        unImport?.();
        unUpdErr?.();
      };
    }
    previewStateListeners.add(onState);
    previewLogListeners.add(onLog);
    return () => {
      previewStateListeners.delete(onState);
      previewLogListeners.delete(onLog);
    };
  },
};
