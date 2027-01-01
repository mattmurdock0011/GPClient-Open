export type VpnProtocol =
  | "gp"
  | "anyconnect"
  | "fortinet"
  | "pulse"
  | "nc"
  | "f5"
  | "array";

export type VpnState =
  | "disconnected"
  | "connecting"
  | "waiting_for_cert_approval"
  | "waiting_for_sms"
  | "verifying_sms"
  | "waiting_for_gateway_selection"
  | "waiting_for_saml"
  | "connected"
  | "disconnecting"
  | "error";

export interface GatewayOption {
  name: string;
  host: string;
  priority: number | null;
}

export interface GatewayLatencyResult {
  name: string;
  host: string;
  latencyMs: number | null;
}

export interface TotpCodeSnapshot {
  code: string;
  secondsRemaining: number;
}

export interface ServerCertInspection {
  host: string;
  port: number;
  pinSha256: string;
  certSha256Hex: string;
  subjectCn: string;
  issuerCn: string;
  notBefore: string;
  notAfter: string;
}

export type LanguageCode = "en" | "de" | "es" | "fr" | "tr";
export type ThemeMode = "light" | "system" | "dark";
export type ProfileEnvironment = "" | "production" | "staging" | "client" | "personal";

export interface VpnProfile {
  id: string;
  name: string;
  server: string;
  protocol: VpnProtocol;
  useDirectGateway: boolean;
  authGroup: string;
  username: string;
  hasSavedPassword: boolean;
  hasTotpSecret?: boolean;
  pinned?: boolean;
  environment?: ProfileEnvironment | string;
  serverCertPin: string;
  notes: string;
  lastConnectedAt: string | null;
  cachedGateways: GatewayOption[];
  preferredGateway: string | null;
  customIncludeRoutes?: string[];
  customExcludeRoutes?: string[];
  customDns?: string[];
  postConnectHook?: string;
  postDisconnectHook?: string;
  clientCertPath?: string;
  hasClientCertPassword?: boolean;
  managed?: boolean;
}

export interface SaveProfileInput {
  id: string | null;
  name: string;
  server: string;
  protocol: VpnProtocol;
  useDirectGateway: boolean;
  authGroup: string;
  username: string;
  password: string | null;
  totpSecret?: string | null;
  pinned?: boolean;
  environment?: ProfileEnvironment | string;
  serverCertPin: string;
  notes: string;
  customIncludeRoutes?: string[];
  customExcludeRoutes?: string[];
  customDns?: string[];
  postConnectHook?: string;
  postDisconnectHook?: string;
  clientCertPath?: string;
  clientCertPassword?: string | null;
}

export interface AppSettings {
  theme: ThemeMode;
  language: LanguageCode;
  systemTrayFlyout: boolean;
  atLogin: "dont_start" | "start_minimized" | "start_and_show";
  onManualLaunch: "show_main" | "minimized";
  autoConnectOnLaunch?: boolean;
  desktopNotifications?: boolean;
  globalShortcutEnabled?: boolean;
  globalShortcut?: string;

  trafficRouting: "system_vpn" | "local_proxy";
  localProxyPort: number;
  reportedOs: "linux" | "win" | "mac" | "android";
  clientVersion: string;
  hostId?: string;
  gatewaySelection: "auto" | "manual";
  gatewayIpPreference: "auto" | "ipv4" | "ipv6";
  ipv4OnlyTunnel: boolean;
  forceTcpTransport: boolean;
  disableXmlPost: boolean;
  customHostname: string;
  reconnectTimeout: number;
  mtu: number | null;
  dpdInterval: number | null;
  splitTunnelMode: "all" | "exclude" | "include";
  splitTunnelApps: string[];
  trustedWifiSsids: string[];
  trustedWifiAction: "none" | "disconnect" | "auto_connect_untrusted";
  autoReconnectOnWake?: boolean;
  androidKillSwitch?: boolean;
  allowLan?: boolean;
  proxyUrl?: string;
  allowDesktopHooks?: boolean;
  sessionExpiryWarnMinutes?: number;

  hipEnabled: boolean;
  hipGenerationMode: "auto" | "custom_script";
  hipScriptPath: string;
  hipDetector: string;
  lastHipReportAt: string | null;

  rememberUsernames: boolean;
  rememberPasswords: boolean;
  rememberSessionCookies: boolean;
  autoReadSmsOtp: boolean;
  biometricLock: boolean;
  useSystemBrowser: boolean;
  browser: "auto" | "edge" | "chrome" | "firefox" | "safari";
  clientCertEnabled: boolean;
  clientCertPath: string;

  ignoreCertErrors: boolean;

  logLevel: "error" | "warn" | "info" | "debug" | "trace";
  openconnectPath: string;

  checkUpdatesAuto: boolean;
  featureHighlights: boolean;
}

export interface SessionHistoryEntry {
  id: string;
  profileName: string;
  server: string;
  protocol: string;
  startedAt: string;
  endedAt: string;
  durationSecs: number;
  rxBytes: number;
  txBytes: number;
  latencyMs: number | null;
  outcome: "disconnected" | "error" | string;
}

export interface NetworkDiagnosticsResult {
  checkedAt: string;
  vpnConnected: boolean;
  assignedVpnIp: string;
  publicIpv4: string | null;
  publicIpv6: string | null;
  ipv6Exposed: boolean;
  dnsServers: string[];
  gatewayHost: string;
  gatewayTcpMs: number | null;
  dnsResolveOk: boolean;
}

export interface PersistedStore {
  activeProfileId: string | null;
  profiles: VpnProfile[];
  settings: AppSettings;
  sessionHistory?: SessionHistoryEntry[];
}

export interface VpnStatusSnapshot {
  state: VpnState;
  message: string;
  activeProfileId: string | null;
  activeServer: string;
  assignedIp: string;
  tunnelProtocol: string;
  connectedAtEpochMs: number | null;
  pendingSmsPrompt: string | null;
  pendingCertServer: string | null;
  pendingCertPin: string | null;
  pendingGateways: GatewayOption[];
  pendingSamlUrl?: string | null;
  rxBytes?: number;
  txBytes?: number;
  rxBps?: number;
  txBps?: number;
  latencyMs?: number | null;
  gatewayIp?: string;
  mtu?: number | null;
  dnsServers?: string[];
  includeRoutes?: string[];
  excludeRoutes?: string[];
  sessionExpiresAt?: string | null;
  sessionExpiresAtEpochMs?: number | null;
}

export interface LogEntry {
  timestamp: string;
  level: string;
  message: string;
}

export interface EnvironmentInfo {
  os: string;
  arch: string;
  appVersion: string;
  openconnectPath: string;
  openconnectAvailable: boolean;
  openconnectVersion: string;
  logFilePath: string;
  configFilePath: string;
  backendKind: string;
  lockedSettings?: string[];
  selfUpdateSupported?: boolean;
}

export interface HipPreviewReport {
  generatedAt: string;
  osName: string;
  hostName: string;
  architecture: string;
  xmlPreview: string;
}

export interface UpdateCheckResult {
  updateAvailable: boolean;
  currentVersion: string;
  latestVersion: string;
  releaseUrl: string;
  publishedAt: string | null;
  releaseNotes: string;
  assetName?: string | null;
  assetDownloadUrl?: string | null;
  assetSizeBytes?: number | null;
  assetSha256?: string | null;
}

export interface InstalledAppInfo {
  packageName: string;
  label: string;
}

export interface UpdateProgressEvent {
  downloadedBytes: number;
  totalBytes: number;
  percent: number;
  stage:
    | "downloading"
    | "verifying"
    | "launching"
    | "permission_required"
    | "done"
    | "idle"
    | "error";
}

export type RouteId =
  | "connect"
  | "logs"
  | "settings"
  | "settings/general"
  | "settings/connection"
  | "settings/hip"
  | "settings/auth"
  | "settings/tls"
  | "settings/diagnostics"
  | "settings/about";

export const PROTOCOL_OPTIONS: { value: VpnProtocol; label: string; short: string }[] = [
  { value: "gp", label: "Palo Alto GlobalProtect", short: "GlobalProtect" },
  { value: "anyconnect", label: "Cisco AnyConnect / OpenConnect", short: "AnyConnect" },
  { value: "fortinet", label: "Fortinet FortiGate SSL VPN", short: "Fortinet" },
  { value: "pulse", label: "Ivanti / Pulse Connect Secure", short: "Pulse" },
  { value: "nc", label: "Juniper Network Connect", short: "Juniper NC" },
  { value: "f5", label: "F5 BIG-IP APM", short: "F5 BIG-IP" },
  { value: "array", label: "Array Networks SSL VPN", short: "Array" },
];
