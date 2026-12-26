import { useEffect, useMemo, useState } from "react";
import { getDictionary } from "./i18n";
import { vpnApi } from "./services/tauriApi";
import type {
  AppSettings,
  EnvironmentInfo,
  LogEntry,
  PersistedStore,
  RouteId,
  SaveProfileInput,
  ThemeMode,
  VpnProfile,
  VpnStatusSnapshot,
} from "./types/vpn";
import { ConnectView } from "./components/ConnectView";
import { SettingsView } from "./components/SettingsView";
import { ProfileDialog } from "./components/ProfileDialog";
import { LogsDialog } from "./components/LogsDialog";
import {
  BrandMark,
  IconConnect,
  IconGeneral,
  IconGlobe,
  IconHip,
  IconInfo,
  IconKey,
  IconLock,
  IconPulse,
} from "./components/Icons";

const VALID_ROUTES: RouteId[] = [
  "connect",
  "settings/general",
  "settings/connection",
  "settings/hip",
  "settings/auth",
  "settings/tls",
  "settings/diagnostics",
  "settings/about",
];

function parseRouteFromHash(): RouteId {
  const raw = window.location.hash.replace(/^#\/?/, "");
  return VALID_ROUTES.includes(raw as RouteId) ? (raw as RouteId) : "connect";
}

function applyThemeToRoot(theme: ThemeMode) {
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const resolved = theme === "system" ? (prefersDark ? "dark" : "light") : theme;
  document.documentElement.dataset.theme = resolved;
}

export function App() {
  const [route, setRoute] = useState<RouteId>(parseRouteFromHash);
  const [store, setStore] = useState<PersistedStore | null>(null);
  const [status, setStatus] = useState<VpnStatusSnapshot>({
    state: "disconnected",
    message: "",
    activeProfileId: null,
    activeServer: "",
    assignedIp: "",
    tunnelProtocol: "",
    connectedAtEpochMs: null,
    pendingSmsPrompt: null,
    pendingCertServer: null,
    pendingCertPin: null,
    pendingGateways: [],
  });
  const [envInfo, setEnvInfo] = useState<EnvironmentInfo | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [profileDialogOpen, setProfileDialogOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<VpnProfile | null>(null);
  const [logsDialogOpen, setLogsDialogOpen] = useState(false);

  // Hash navigation listener (real browser Back/Forward + deep links)
  useEffect(() => {
    const onHash = () => setRoute(parseRouteFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // Load initial state and subscribe to Tauri/Backend events
  useEffect(() => {
    let active = true;
    let unsub: (() => void) | undefined;

    (async () => {
      try {
        const [initialStore, initialStatus, info] = await vpnApi.getInitialState();
        const existingLogs = await vpnApi.getLogs();
        if (!active) return;
        setStore(initialStore);
        setStatus(initialStatus);
        setEnvInfo(info);
        setLogs(existingLogs);

        unsub = await vpnApi.subscribeEvents(
          (nextStatus) => {
            setStatus(nextStatus);
            // Bring user to Connect view automatically if SMS or Cert prompt arrives while in Settings
            if (
              nextStatus.state === "waiting_for_sms" ||
              nextStatus.state === "waiting_for_cert_approval" ||
              nextStatus.state === "waiting_for_gateway_selection"
            ) {
              window.location.hash = "#/connect";
            }
          },
          (entry) => {
            setLogs((prev) => [...prev.slice(-499), entry]);
          },
          (nextStore) => {
            setStore(nextStore);
          }
        );
      } catch (err) {
        if (active) setLoadError(String(err));
      }
    })();

    return () => {
      active = false;
      unsub?.();
    };
  }, []);

  // Sync theme & <html lang>
  useEffect(() => {
    const theme = store?.settings.theme ?? "system";
    applyThemeToRoot(theme);
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onMedia = () => {
      if ((store?.settings.theme ?? "system") === "system") applyThemeToRoot("system");
    };
    mq.addEventListener("change", onMedia);
    return () => mq.removeEventListener("change", onMedia);
  }, [store?.settings.theme]);

  useEffect(() => {
    if (store?.settings.language) {
      document.documentElement.lang = store.settings.language;
    }
  }, [store?.settings.language]);

  const dict = useMemo(
    () => getDictionary(store?.settings.language ?? "tr"),
    [store?.settings.language]
  );

  const handleSaveProfile = async (input: SaveProfileInput) => {
    const updated = await vpnApi.saveProfile(input);
    setStore(updated);
  };

  const handleDeleteProfile = async (profile: VpnProfile) => {
    if (!window.confirm(`${profile.name}: ${dict.connect.deleteConfirm}`)) return;
    const updated = await vpnApi.deleteProfile(profile.id);
    setStore(updated);
  };

  const handleSelectProfile = async (id: string) => {
    const updated = await vpnApi.setActiveProfile(id);
    setStore(updated);
  };

  const handleClearPassword = async (id: string) => {
    const updated = await vpnApi.clearProfilePassword(id);
    setStore(updated);
    if (editingProfile?.id === id) {
      setEditingProfile({ ...editingProfile, hasSavedPassword: false });
    }
  };

  const handleClearGatewayCache = async (id: string) => {
    const updated = await vpnApi.clearProfileGatewayCache(id);
    setStore(updated);
    if (editingProfile?.id === id) {
      setEditingProfile({ ...editingProfile, cachedGateways: [], preferredGateway: null });
    }
  };

  const handleUpdateSettings = async (next: AppSettings) => {
    const saved = await vpnApi.updateSettings(next);
    setStore((prev) => (prev ? { ...prev, settings: saved } : prev));
  };

  const handleResetSettings = async () => {
    const saved = await vpnApi.resetSettings();
    setStore((prev) => (prev ? { ...prev, settings: saved } : prev));
  };

  const handleRevokePin = async (profile: VpnProfile) => {
    const updated = await vpnApi.saveProfile({
      id: profile.id,
      name: profile.name,
      server: profile.server,
      protocol: profile.protocol,
      useDirectGateway: profile.useDirectGateway,
      authGroup: profile.authGroup,
      username: profile.username,
      password: null,
      serverCertPin: "",
      notes: profile.notes,
    });
    setStore(updated);
  };

  const handleConnect = async (profileId: string, oneTimePassword?: string) => {
    await vpnApi.connectVpn(profileId, oneTimePassword);
    // Refresh store in case password was saved to OS keychain
    const [refreshed] = await vpnApi.getInitialState();
    setStore(refreshed);
  };

  const navSettings: { id: Exclude<RouteId, "connect">; label: string; icon: React.ReactNode }[] = [
    { id: "settings/general", label: dict.nav.general, icon: <IconGeneral className="nav-icon" /> },
    { id: "settings/connection", label: dict.nav.connection, icon: <IconGlobe className="nav-icon" /> },
    { id: "settings/hip", label: dict.nav.hip, icon: <IconHip className="nav-icon" /> },
    { id: "settings/auth", label: dict.nav.auth, icon: <IconKey className="nav-icon" /> },
    { id: "settings/tls", label: dict.nav.tls, icon: <IconLock className="nav-icon" /> },
    { id: "settings/diagnostics", label: dict.nav.diagnostics, icon: <IconPulse className="nav-icon" /> },
    { id: "settings/about", label: dict.nav.about, icon: <IconInfo className="nav-icon" /> },
  ];

  if (loadError) {
    return (
      <main className="main-viewport">
        <div className="content-container">
          <div className="notice-banner error" role="alert">
            {loadError}
          </div>
        </div>
      </main>
    );
  }

  if (!store) {
    return (
      <main className="main-viewport" aria-busy="true">
        <div className="content-container">
          <p className="setting-desc">GPClient Open...</p>
        </div>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Navigation">
        <div className="sidebar-brand">
          <BrandMark size={26} />
          <div>
            <div className="sidebar-brand-name">{dict.appName}</div>
            <div className="sidebar-brand-status">{dict.status[status.state]}</div>
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="Main sections">
          <a
            href="#/connect"
            className={`nav-item ${route === "connect" ? "active" : ""}`}
            aria-current={route === "connect" ? "page" : undefined}
          >
            <IconConnect className="nav-icon" />
            <span>{dict.nav.connect}</span>
          </a>

          <div className="sidebar-divider" role="separator" />

          {navSettings.map((item) => (
            <a
              key={item.id}
              href={`#/${item.id}`}
              className={`nav-item ${route === item.id ? "active" : ""}`}
              aria-current={route === item.id ? "page" : undefined}
            >
              {item.icon}
              <span>{item.label}</span>
            </a>
          ))}
        </nav>
      </aside>

      <main className="main-viewport">
        {route === "connect" ? (
          <ConnectView
            profiles={store.profiles}
            activeProfileId={store.activeProfileId}
            status={status}
            envInfo={envInfo}
            logs={logs}
            dict={dict}
            onSelectProfile={handleSelectProfile}
            onAddProfile={() => {
              setEditingProfile(null);
              setProfileDialogOpen(true);
            }}
            onEditProfile={(prof) => {
              setEditingProfile(prof);
              setProfileDialogOpen(true);
            }}
            onDeleteProfile={handleDeleteProfile}
            onConnect={handleConnect}
            onDisconnect={() => vpnApi.disconnectVpn()}
            onSubmitSms={(code) => vpnApi.submitSmsCode(code)}
            onSelectGateway={(gw) => vpnApi.selectGateway(gw)}
            onRespondCert={(accept, savePin, pin) =>
              vpnApi.respondCertApproval(accept, savePin, pin)
            }
            onOpenLogs={() => setLogsDialogOpen(true)}
          />
        ) : (
          <SettingsView
            section={route}
            settings={store.settings}
            profiles={store.profiles}
            envInfo={envInfo}
            dict={dict}
            onUpdateSettings={handleUpdateSettings}
            onResetSettings={handleResetSettings}
            onRevokePin={handleRevokePin}
            onOpenLogs={() => setLogsDialogOpen(true)}
          />
        )}
      </main>

      <ProfileDialog
        open={profileDialogOpen}
        editing={editingProfile}
        dict={dict}
        onClose={() => setProfileDialogOpen(false)}
        onSave={handleSaveProfile}
        onClearPassword={handleClearPassword}
        onClearGatewayCache={handleClearGatewayCache}
      />

      <LogsDialog
        open={logsDialogOpen}
        logs={logs}
        dict={dict}
        onClose={() => setLogsDialogOpen(false)}
        onClear={() => {
          void vpnApi.clearLogs();
          setLogs([]);
        }}
      />
    </div>
  );
}

export default App;
