import { useEffect, useMemo, useRef, useState } from "react";
import { getDictionary } from "./i18n";
import { detectDefaultUiLanguage, vpnApi } from "./services/tauriApi";
import type {
  AppSettings,
  EnvironmentInfo,
  LogEntry,
  PersistedStore,
  RouteId,
  SaveProfileInput,
  ThemeMode,
  UpdateCheckResult,
  UpdateProgressEvent,
  VpnProfile,
  VpnStatusSnapshot,
} from "./types/vpn";
import { ConnectView } from "./components/ConnectView";
import { SettingsView } from "./components/SettingsView";
import { ProfileDialog } from "./components/ProfileDialog";
import { LogsDialog } from "./components/LogsDialog";
import { QrImportDialog, QrShareDialog } from "./components/QrTransferDialogs";
import { BackupDialog } from "./components/BackupDialog";
import { CommandPalette } from "./components/CommandPalette";
import {
  BrandMark,
  IconArrowLeft,
  IconChevronRight,
  IconConnect,
  IconGeneral,
  IconGlobe,
  IconHip,
  IconInfo,
  IconKey,
  IconLock,
  IconPulse,
  IconSearch,
  IconStatusGlyph,
} from "./components/Icons";

type SettingsSectionId =
  | "settings/general"
  | "settings/connection"
  | "settings/hip"
  | "settings/auth"
  | "settings/tls"
  | "settings/diagnostics"
  | "settings/about";

const VALID_ROUTES: RouteId[] = [
  "connect",
  "logs",
  "settings",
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
  const [logsCopied, setLogsCopied] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [profileDialogOpen, setProfileDialogOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<VpnProfile | null>(null);
  const [logsDialogOpen, setLogsDialogOpen] = useState(false);
  const [qrShareProfile, setQrShareProfile] = useState<VpnProfile | null>(null);
  const [qrImportOpen, setQrImportOpen] = useState(false);
  const [pendingImportUri, setPendingImportUri] = useState<string | null>(null);
  const [backupDialogOpen, setBackupDialogOpen] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [receivedSmsOtp, setReceivedSmsOtp] = useState<{ code: string; seq: number } | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressEvent | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [biometricAvailable, setBiometricAvailable] = useState(false);
  const [appLocked, setAppLocked] = useState(false);
  const [setupHint, setSetupHint] = useState<string | null>(null);

  const latestStoreRef = useRef<PersistedStore | null>(null);
  const latestSettingsRef = useRef<AppSettings | null>(null);
  const settingsQueueRef = useRef<Promise<void>>(Promise.resolve());
  const pendingSettingsKeysRef = useRef<Map<keyof AppSettings, number>>(new Map());
  const latestStatusRef = useRef<VpnStatusSnapshot>(status);
  const appLockedRef = useRef<boolean>(appLocked);
  const bioAuthInFlightRef = useRef<boolean>(false);
  const lastBioFinishedAtRef = useRef<number>(0);
  const lockedByBgTimerRef = useRef<boolean>(false);
  const updateDownloadInFlightRef = useRef<boolean>(false);
  const updateDownloadGenRef = useRef<number>(0);
  const refreshInFlightRef = useRef<boolean>(false);
  const refreshCancelRef = useRef<boolean>(false);
  const logsCopyTimerRef = useRef<number | null>(null);
  const otherModalOpenRef = useRef<boolean>(false);
  latestStoreRef.current = store;
  latestStatusRef.current = status;
  appLockedRef.current = appLocked;
  otherModalOpenRef.current = Boolean(
    profileDialogOpen || qrShareProfile || qrImportOpen || backupDialogOpen || logsDialogOpen
  );

  const setLocked = (next: boolean) => {
    appLockedRef.current = next;
    setAppLocked(next);
  };

  useEffect(() => {
    return () => {
      if (logsCopyTimerRef.current !== null) {
        window.clearTimeout(logsCopyTimerRef.current);
      }
    };
  }, []);

  const withBiometricGuard = async <T,>(fn: () => Promise<T>): Promise<T> => {
    if (bioAuthInFlightRef.current) {
      throw new Error("Biometric prompt already active.");
    }
    bioAuthInFlightRef.current = true;
    try {
      return await fn();
    } finally {
      bioAuthInFlightRef.current = false;
      lastBioFinishedAtRef.current = Date.now();
    }
  };

  const closeTransientDialogs = () => {
    setProfileDialogOpen(false);
    setQrShareProfile(null);
    setQrImportOpen(false);
    setBackupDialogOpen(false);
    setCommandPaletteOpen(false);
    setLogsDialogOpen(false);
  };

  // Hash navigation listener (real browser & Android Back gesture support)
  useEffect(() => {
    const onHash = () => setRoute(parseRouteFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // Redirect mobile-only #/settings index to #/settings/general on desktop viewports
  useEffect(() => {
    if (route !== "settings") return;
    const mq = window.matchMedia("(min-width: 721px)");
    const maybeRedirect = () => {
      if (mq.matches && window.location.hash.replace(/^#\/?/, "") === "settings") {
        window.location.hash = "#/settings/general";
      }
    };
    maybeRedirect();
    mq.addEventListener("change", maybeRedirect);
    return () => mq.removeEventListener("change", maybeRedirect);
  }, [route]);

  // Global keyboard shortcut: Ctrl/Cmd + K opens Command Palette (blocked while locked or another dialog is open)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (appLockedRef.current) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        if (otherModalOpenRef.current) return;
        e.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Subscribe to backend events first, buffer early events until initial state hydrates,
  // then replay buffered live events so fast startup transitions are never clobbered.
  useEffect(() => {
    let active = true;
    let hydrated = false;
    let unsub: (() => void) | undefined;
    let bufferedStatus: VpnStatusSnapshot | null = null;
    let bufferedStore: PersistedStore | null = null;
    const bufferedLogs: LogEntry[] = [];
    let bufferedQuickConnect = false;

    const applyIncomingStatus = (nextStatus: VpnStatusSnapshot) => {
      latestStatusRef.current = nextStatus;
      setStatus(nextStatus);
      if (nextStatus.state !== "waiting_for_sms") {
        setReceivedSmsOtp(null);
      }
      if (
        nextStatus.state === "waiting_for_sms" ||
        nextStatus.state === "waiting_for_cert_approval" ||
        nextStatus.state === "waiting_for_gateway_selection" ||
        nextStatus.state === "waiting_for_saml"
      ) {
        window.location.hash = "#/connect";
      }
    };

    const applyIncomingStore = (nextStore: PersistedStore) => {
      let mergedSettings = nextStore.settings;
      if (pendingSettingsKeysRef.current.size > 0 && latestSettingsRef.current) {
        mergedSettings = { ...nextStore.settings };
        for (const key of pendingSettingsKeysRef.current.keys()) {
          (mergedSettings as unknown as Record<string, unknown>)[key] =
            latestSettingsRef.current[key];
        }
      }
      const nextSnapshot: PersistedStore = { ...nextStore, settings: mergedSettings };
      latestSettingsRef.current = mergedSettings;
      latestStoreRef.current = nextSnapshot;
      setStore(nextSnapshot);
    };

    const triggerQuickConnectIfReady = () => {
      if (!active || appLockedRef.current) return;
      const st = latestStoreRef.current;
      const cur = latestStatusRef.current;
      if (!st || cur.state !== "disconnected") return;
      const target =
        st.profiles.find((p) => p.id === st.activeProfileId) ?? st.profiles[0];
      if (target && (target.hasSavedPassword || target.protocol === "gp")) {
        window.location.hash = "#/connect";
        void vpnApi.connectVpn(target.id).catch(() => {});
      }
    };

    (async () => {
      try {
        const subCleanup = await vpnApi.subscribeEvents(
          (nextStatus) => {
            if (!active) return;
            if (!hydrated) {
              bufferedStatus = nextStatus;
              return;
            }
            applyIncomingStatus(nextStatus);
          },
          (entry) => {
            if (!active) return;
            if (!hydrated) {
              bufferedLogs.push(entry);
              return;
            }
            setLogs((prev) => [...prev.slice(-499), entry]);
          },
          (nextStore) => {
            if (!active) return;
            if (!hydrated) {
              bufferedStore = nextStore;
              return;
            }
            applyIncomingStore(nextStore);
          },
          (code) => {
            if (!active) return;
            setReceivedSmsOtp((prev) => ({ code, seq: (prev?.seq ?? 0) + 1 }));
          },
          () => {
            if (!active) return;
            void vpnApi.consumePendingQuickConnect();
            if (!hydrated) {
              bufferedQuickConnect = true;
              return;
            }
            triggerQuickConnectIfReady();
          },
          (prog) => {
            if (!active) return;
            if (prog.stage === "idle" || prog.stage === "error") {
              setUpdateProgress(null);
              return;
            }
            if (
              !updateDownloadInFlightRef.current &&
              prog.stage !== "permission_required" &&
              prog.stage !== "done"
            ) {
              return;
            }
            setUpdateProgress(prog);
          },
          (uri) => {
            if (!active) return;
            const cleaned = uri.trim();
            if (cleaned) {
              setPendingImportUri(cleaned);
              if (!appLockedRef.current) {
                setQrImportOpen(true);
              }
            }
          },
          (errMsg) => {
            if (!active) return;
            setUpdateProgress(null);
            setUpdateError(errMsg);
          }
        );
        if (!active) {
          subCleanup();
          return;
        }
        unsub = subCleanup;

        const [[initialStore, initialStatus, info], existingLogs, bioAvail, pendingQc] =
          await Promise.all([
            vpnApi.getInitialState(),
            vpnApi.getLogs(),
            vpnApi.checkBiometricAvailable().catch(() => false),
            vpnApi.consumePendingQuickConnect(),
          ]);
        if (!active) return;

        const finalStore = bufferedStore ?? initialStore;
        const finalStatus = bufferedStatus ?? initialStatus;
        latestSettingsRef.current = finalStore.settings;
        latestStoreRef.current = finalStore;
        latestStatusRef.current = finalStatus;
        setStore(finalStore);
        setEnvInfo(info);
        const mergedLogs =
          bufferedLogs.length > 0
            ? [...existingLogs, ...bufferedLogs].slice(-500)
            : existingLogs;
        setLogs(mergedLogs);
        setBiometricAvailable(bioAvail);
        hydrated = true;
        applyIncomingStatus(finalStatus);

        if (bioAvail && finalStore.settings.biometricLock) {
          setLocked(true);
          bioAuthInFlightRef.current = true;
          void vpnApi
            .authenticateBiometric(
              getDictionary(finalStore.settings.language).connect.biometricLockedTitle,
              getDictionary(finalStore.settings.language).connect.biometricLockedDesc
            )
            .then((ok) => {
              if (active && ok) setLocked(false);
            })
            .catch(() => {})
            .finally(() => {
              bioAuthInFlightRef.current = false;
              lastBioFinishedAtRef.current = Date.now();
            });
        } else if (bufferedQuickConnect || pendingQc) {
          triggerQuickConnectIfReady();
        }

        if (finalStore.settings.checkUpdatesAuto) {
          void vpnApi
            .checkForUpdates()
            .then((res) => {
              if (active) setUpdateInfo(res);
            })
            .catch(() => {
              // Silent during offline startup
            });
        }
      } catch (err) {
        if (active) setLoadError(String(err));
      }
    })();

    return () => {
      active = false;
      unsub?.();
    };
  }, []);

  // Lock proactively after 15s in background & on resume when biometric lock is enabled
  useEffect(() => {
    if (!biometricAvailable || !store?.settings.biometricLock) return;
    let active = true;
    let hiddenAt: number | null = null;
    let bgLockTimer: number | null = null;

    const triggerLockNow = (promptUser: boolean) => {
      if (!active) return;
      closeTransientDialogs();
      setReceivedSmsOtp(null);
      void vpnApi.clearSecretClipboard();
      setLocked(true);
      if (promptUser && !bioAuthInFlightRef.current) {
        const lang = latestStoreRef.current?.settings.language ?? "en";
        const d = getDictionary(lang);
        bioAuthInFlightRef.current = true;
        void vpnApi
          .authenticateBiometric(d.connect.biometricLockedTitle, d.connect.biometricLockedDesc)
          .then((ok) => {
            if (active && ok) setLocked(false);
          })
          .catch(() => {})
          .finally(() => {
            bioAuthInFlightRef.current = false;
            lastBioFinishedAtRef.current = Date.now();
          });
      }
    };

    const onVisibility = () => {
      if (document.visibilityState === "hidden") {
        // Ignore transient WebView hide triggered by our own OS BiometricPrompt / file chooser sheet.
        if (bioAuthInFlightRef.current) return;
        hiddenAt = Date.now();
        if (bgLockTimer !== null) window.clearTimeout(bgLockTimer);
        bgLockTimer = window.setTimeout(() => {
          bgLockTimer = null;
          if (document.visibilityState === "hidden" && !bioAuthInFlightRef.current) {
            lockedByBgTimerRef.current = true;
            triggerLockNow(false);
          }
        }, 15_000);
      } else if (document.visibilityState === "visible") {
        if (bgLockTimer !== null) {
          window.clearTimeout(bgLockTimer);
          bgLockTimer = null;
        }
        const awayMs = hiddenAt !== null ? Date.now() - hiddenAt : 0;
        hiddenAt = null;
        // Cooldown prevents biometric dismissal / Cancel visibility bounce from looping BiometricPrompt.
        if (
          bioAuthInFlightRef.current ||
          Date.now() - lastBioFinishedAtRef.current < 1500
        ) {
          return;
        }
        const shouldPrompt = awayMs >= 15_000 || lockedByBgTimerRef.current;
        lockedByBgTimerRef.current = false;
        if (shouldPrompt) {
          triggerLockNow(true);
        }
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      active = false;
      if (bgLockTimer !== null) window.clearTimeout(bgLockTimer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [biometricAvailable, store?.settings.biometricLock]);

  // Open any deep-link import URI queued while biometric lock was active
  useEffect(() => {
    if (!appLocked && pendingImportUri) {
      setQrImportOpen(true);
    }
  }, [appLocked, pendingImportUri]);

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

  // Auto-detect OpenConnect when returning from installer or while setup is in progress
  useEffect(() => {
    if (
      !envInfo ||
      envInfo.openconnectAvailable ||
      envInfo.os === "android" ||
      envInfo.os === "ios"
    ) {
      return;
    }
    let cancelled = false;
    let inFlight = false;
    const rescan = async () => {
      if (cancelled || inFlight) return;
      inFlight = true;
      try {
        const info = await vpnApi.refreshEnvironment();
        if (!cancelled) {
          setEnvInfo(info);
          if (info.openconnectAvailable) {
            setSetupHint(null);
          }
        }
      } catch {
        // ignore transient probe errors while installer runs
      } finally {
        inFlight = false;
      }
    };
    const onFocus = () => {
      void rescan();
    };
    window.addEventListener("focus", onFocus);
    const timer = setupHint ? window.setInterval(() => void rescan(), 3000) : null;
    return () => {
      cancelled = true;
      window.removeEventListener("focus", onFocus);
      if (timer !== null) window.clearInterval(timer);
    };
  }, [envInfo?.openconnectAvailable, envInfo?.os, setupHint]);

  useEffect(() => {
    if (store?.settings.language) {
      document.documentElement.lang = store.settings.language;
    }
  }, [store?.settings.language]);

  const dict = useMemo(
    () => getDictionary(store?.settings.language ?? detectDefaultUiLanguage()),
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

  const handleTogglePin = async (id: string) => {
    const updated = await vpnApi.toggleProfilePin(id);
    setStore(updated);
  };

  const handleDuplicateProfile = async (id: string) => {
    const updated = await vpnApi.duplicateProfile(id, dict.profileDialog.duplicateSuffix);
    setStore(updated);
  };

  const handleClearPassword = async (id: string) => {
    const updated = await vpnApi.clearProfilePassword(id);
    setStore(updated);
    setEditingProfile((prev) => (prev?.id === id ? { ...prev, hasSavedPassword: false } : prev));
  };

  const handleClearTotp = async (id: string) => {
    const updated = await vpnApi.clearProfileTotp(id);
    setStore(updated);
    setEditingProfile((prev) => (prev?.id === id ? { ...prev, hasTotpSecret: false } : prev));
  };

  const handleClearCertPassword = async (id: string) => {
    const updated = await vpnApi.clearProfileCertPassword(id);
    setStore(updated);
    setEditingProfile((prev) =>
      prev?.id === id ? { ...prev, hasClientCertPassword: false } : prev
    );
  };

  const handleClearGatewayCache = async (id: string) => {
    const updated = await vpnApi.clearProfileGatewayCache(id);
    setStore(updated);
    setEditingProfile((prev) =>
      prev?.id === id ? { ...prev, cachedGateways: [], preferredGateway: null } : prev
    );
  };

  const handleUpdateSettings = (partial: Partial<AppSettings>): Promise<void> => {
    const keys = Object.keys(partial) as (keyof AppSettings)[];
    for (const k of keys) {
      pendingSettingsKeysRef.current.set(k, (pendingSettingsKeysRef.current.get(k) ?? 0) + 1);
    }
    const run = settingsQueueRef.current.then(async () => {
      const base = latestSettingsRef.current ?? latestStoreRef.current?.settings;
      if (!base) return;
      const merged: AppSettings = { ...base, ...partial };
      latestSettingsRef.current = merged;
      try {
        const saved = await vpnApi.updateSettings(merged);
        latestSettingsRef.current = saved;
        setStore((prev) => (prev ? { ...prev, settings: saved } : prev));
      } catch (err) {
        latestSettingsRef.current = latestStoreRef.current?.settings ?? base;
        throw err;
      } finally {
        for (const k of keys) {
          const nextCount = (pendingSettingsKeysRef.current.get(k) ?? 1) - 1;
          if (nextCount <= 0) pendingSettingsKeysRef.current.delete(k);
          else pendingSettingsKeysRef.current.set(k, nextCount);
        }
      }
    });
    settingsQueueRef.current = run.catch(() => {});
    return run;
  };

  const handleResetSettings = (): Promise<void> => {
    const run = settingsQueueRef.current.then(async () => {
      const saved = await vpnApi.resetSettings();
      latestSettingsRef.current = saved;
      setStore((prev) => (prev ? { ...prev, settings: saved } : prev));
    });
    settingsQueueRef.current = run.catch(() => {});
    return run;
  };

  const handleClearSessionHistory = async () => {
    const updated = await vpnApi.clearSessionHistory();
    setStore(updated);
  };

  const handleRevokePin = async (profile: VpnProfile) => {
    if (profile.managed) return;
    const updated = await vpnApi.saveProfile({
      id: profile.id,
      name: profile.name,
      server: profile.server,
      protocol: profile.protocol,
      useDirectGateway: profile.useDirectGateway,
      authGroup: profile.authGroup,
      username: profile.username,
      password: null,
      environment: profile.environment ?? "",
      serverCertPin: "",
      notes: profile.notes,
      customIncludeRoutes: profile.customIncludeRoutes ?? [],
      customExcludeRoutes: profile.customExcludeRoutes ?? [],
      customDns: profile.customDns ?? [],
      postConnectHook: profile.postConnectHook ?? "",
      postDisconnectHook: profile.postDisconnectHook ?? "",
      clientCertPath: profile.clientCertPath ?? "",
      clientCertPassword: null,
    });
    setStore(updated);
  };

  const handleConnect = async (profileId: string, oneTimePassword?: string) => {
    await vpnApi.connectVpn(profileId, oneTimePassword);
  };

  const handleDisconnect = async () => {
    refreshCancelRef.current = true;
    await vpnApi.disconnectVpn();
  };

  const handleRefreshSession = async () => {
    if (refreshInFlightRef.current || appLockedRef.current) return;
    const targetId =
      latestStatusRef.current.activeProfileId ??
      latestStoreRef.current?.activeProfileId ??
      latestStoreRef.current?.profiles[0]?.id;
    if (!targetId) return;
    refreshInFlightRef.current = true;
    refreshCancelRef.current = false;
    try {
      await vpnApi.disconnectVpn();
      const deadline = Date.now() + 8000;
      while (Date.now() < deadline) {
        if (refreshCancelRef.current || appLockedRef.current) return;
        const cur = latestStatusRef.current.state;
        if (cur === "disconnected" || cur === "error") {
          if (refreshCancelRef.current || appLockedRef.current) return;
          await handleConnect(targetId);
          return;
        }
        await new Promise((r) => window.setTimeout(r, 150));
      }
      throw new Error(dict.connect.disconnectTimeoutErr);
    } finally {
      refreshInFlightRef.current = false;
    }
  };

  const handleCheckUpdates = async () => {
    if (updateDownloadInFlightRef.current) return;
    setCheckingUpdate(true);
    setUpdateError(null);
    setUpdateProgress(null);
    try {
      const res = await vpnApi.checkForUpdates();
      setUpdateInfo(res);
    } catch (err) {
      setUpdateError(String(err));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleDownloadUpdate = async () => {
    if (updateDownloadInFlightRef.current) return;
    if (!updateInfo?.assetDownloadUrl || !updateInfo?.assetName) return;
    updateDownloadInFlightRef.current = true;
    const gen = ++updateDownloadGenRef.current;
    setUpdateError(null);
    setUpdateProgress({
      downloadedBytes: 0,
      totalBytes: updateInfo.assetSizeBytes ?? 0,
      percent: 0,
      stage: "downloading",
    });
    try {
      const outcome = await vpnApi.downloadAndLaunchUpdate(
        updateInfo.assetDownloadUrl,
        updateInfo.assetName,
        updateInfo.assetSha256
      );
      if (updateDownloadGenRef.current === gen && outcome === "permission_required") {
        setUpdateProgress({
          downloadedBytes: updateInfo.assetSizeBytes ?? 0,
          totalBytes: updateInfo.assetSizeBytes ?? 0,
          percent: 100,
          stage: "permission_required",
        });
      }
    } catch (err) {
      if (updateDownloadGenRef.current === gen) {
        setUpdateError(String(err));
        setUpdateProgress(null);
      }
    } finally {
      updateDownloadInFlightRef.current = false;
    }
  };

  const handleRestoreProfiles = async (inputs: SaveProfileInput[]): Promise<number> => {
    let added = 0;
    let latest = store;
    try {
      for (const item of inputs) {
        latest = await vpnApi.saveProfile(item);
        added += 1;
      }
    } finally {
      if (latest) setStore(latest);
    }
    return added;
  };

  const handleRefreshEnv = async () => {
    const info = await vpnApi.refreshEnvironment();
    setEnvInfo(info);
    if (info.openconnectAvailable) {
      setSetupHint(null);
      if (info.openconnectPath && !info.lockedSettings?.includes("openconnectPath")) {
        if (latestSettingsRef.current) {
          latestSettingsRef.current = {
            ...latestSettingsRef.current,
            openconnectPath: info.openconnectPath,
          };
        }
        setStore((prev) =>
          prev && prev.settings.openconnectPath !== info.openconnectPath
            ? { ...prev, settings: { ...prev.settings, openconnectPath: info.openconnectPath } }
            : prev
        );
      }
    }
  };

  const handleLaunchSetup = async () => {
    try {
      const outcome = await vpnApi.launchOpenConnectSetup();
      if (outcome === "builtin") {
        setSetupHint(null);
        await handleRefreshEnv();
      } else if (outcome === "choco") {
        setSetupHint(dict.connect.setupLaunchedChoco);
      } else if (outcome === "browser") {
        setSetupHint(dict.connect.setupLaunchedBrowser);
      } else {
        setSetupHint(dict.connect.setupCommandHint.replace("{cmd}", outcome));
      }
    } catch (err) {
      setSetupHint(String(err));
    }
  };

  const navSettings: {
    id: SettingsSectionId;
    label: string;
    subtitle: string;
    icon: React.ReactNode;
  }[] = useMemo(() => {
    const s = store?.settings;
    const themeName =
      s?.theme === "light"
        ? dict.settings.general.themeLight
        : s?.theme === "dark"
        ? dict.settings.general.themeDark
        : dict.settings.general.themeSystem;
    const langName =
      s?.language === "tr"
        ? "Türkçe"
        : s?.language === "de"
        ? "Deutsch"
        : s?.language === "es"
        ? "Español"
        : s?.language === "fr"
        ? "Français"
        : "English";
    const gwName =
      s?.gatewaySelection === "manual" ? dict.common.manual : dict.common.automatic;

    return [
      {
        id: "settings/general",
        label: dict.nav.general,
        subtitle: `${themeName} • ${langName}`,
        icon: <IconGeneral className="nav-icon" />,
      },
      {
        id: "settings/connection",
        label: dict.nav.connection,
        subtitle: `${dict.settings.connection.gatewaySelectionTitle}: ${gwName}`,
        icon: <IconGlobe className="nav-icon" />,
      },
      {
        id: "settings/hip",
        label: dict.nav.hip,
        subtitle: s?.hipEnabled ? dict.common.on : dict.common.off,
        icon: <IconHip className="nav-icon" />,
      },
      {
        id: "settings/auth",
        label: dict.nav.auth,
        subtitle: s?.rememberPasswords ? dict.connect.savedKeychainBadge : dict.common.off,
        icon: <IconKey className="nav-icon" />,
      },
      {
        id: "settings/tls",
        label: dict.nav.tls,
        subtitle: s?.ignoreCertErrors
          ? dict.settings.tls.ignoreCertTitle
          : dict.settings.tls.validationGroup,
        icon: <IconLock className="nav-icon" />,
      },
      {
        id: "settings/diagnostics",
        label: dict.nav.diagnostics,
        subtitle: `${dict.settings.diagnostics.logLevelTitle}: ${(s?.logLevel ?? "info").toUpperCase()}`,
        icon: <IconPulse className="nav-icon" />,
      },
      {
        id: "settings/about",
        label: dict.nav.about,
        subtitle: `v${envInfo?.appVersion || "1.9.14"}`,
        icon: <IconInfo className="nav-icon" />,
      },
    ];
  }, [store?.settings, dict, envInfo?.appVersion]);

  const statusGlyphKind: "connected" | "warning" | "error" | "idle" =
    status.state === "connected"
      ? "connected"
      : status.state === "error"
      ? "error"
      : status.state === "disconnected"
      ? "idle"
      : "warning";

  const isSettingsSubroute = route.startsWith("settings/");
  const activeSettingsItem = navSettings.find((n) => n.id === route);

  const formattedLogs = useMemo(
    () =>
      logs.length === 0
        ? dict.settings.diagnostics.logsEmpty
        : logs.map((l) => `[${l.timestamp}] [${l.level}] ${l.message}`).join("\n"),
    [logs, dict.settings.diagnostics.logsEmpty]
  );

  const handleCopyLogs = async () => {
    try {
      await navigator.clipboard.writeText(formattedLogs);
      setLogsCopied(true);
      if (logsCopyTimerRef.current !== null) window.clearTimeout(logsCopyTimerRef.current);
      logsCopyTimerRef.current = window.setTimeout(() => {
        logsCopyTimerRef.current = null;
        setLogsCopied(false);
      }, 1600);
    } catch {
      // Clipboard may be unavailable
    }
  };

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

  if (appLocked) {
    return (
      <main className="main-viewport lock-screen">
        <div className="lock-card">
          <BrandMark size={54} />
          <h1 className="status-title">{dict.connect.biometricLockedTitle}</h1>
          <p className="setting-desc" style={{ margin: 0 }}>
            {dict.connect.biometricLockedDesc}
          </p>
          <button
            type="button"
            className="btn btn-primary btn-lg"
            onClick={async () => {
              if (bioAuthInFlightRef.current) return;
              bioAuthInFlightRef.current = true;
              try {
                const ok = await vpnApi.authenticateBiometric(
                  dict.connect.biometricLockedTitle,
                  dict.connect.biometricLockedDesc
                );
                if (ok) setLocked(false);
              } catch {
                // Keep lock screen active if biometric service throws
              } finally {
                bioAuthInFlightRef.current = false;
                lastBioFinishedAtRef.current = Date.now();
              }
            }}
          >
            <IconLock size={16} />
            <span>{dict.connect.biometricUnlockBtn}</span>
          </button>
        </div>
      </main>
    );
  }

  return (
    <div className="app-shell">
      {/* Desktop Left-Rail Sidebar (> 720px) */}
      <aside className="sidebar" aria-label={dict.nav.navigationLabel}>
        <div className="sidebar-brand">
          <BrandMark size={26} />
          <div>
            <div className="sidebar-brand-name">{dict.appName}</div>
            <div className="sidebar-brand-status">{dict.status[status.state]}</div>
          </div>
        </div>

        <button
          type="button"
          className="sidebar-search-btn"
          onClick={() => setCommandPaletteOpen(true)}
          aria-label={dict.connect.commandPaletteBtn}
        >
          <span className="sidebar-search-lead">
            <IconSearch size={14} />
            <span>{dict.connect.commandPaletteBtn}</span>
          </span>
          <kbd className="cmd-kbd">{envInfo?.os === "macos" ? "⌘ K" : "Ctrl K"}</kbd>
        </button>

        <nav className="sidebar-nav" aria-label={dict.nav.mainSectionsLabel}>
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

      {/* Mobile Native Material 3 Top App Bar (<= 720px) */}
      <header className="mobile-topbar">
        {isSettingsSubroute ? (
          <div className="mobile-topbar-lead">
            <a
              href="#/settings"
              className="mobile-back-btn"
              aria-label={dict.common.back}
            >
              <IconArrowLeft size={20} />
            </a>
            <span className="mobile-topbar-title">
              {activeSettingsItem?.label ?? dict.nav.settings}
            </span>
          </div>
        ) : (
          <div className="mobile-topbar-lead">
            {route === "connect" && <BrandMark size={26} />}
            <span className="mobile-topbar-title">
              {route === "connect"
                ? dict.appName
                : route === "logs"
                ? dict.nav.logs
                : dict.nav.settings}
            </span>
          </div>
        )}

        <div className={`mobile-status-chip ${statusGlyphKind}`}>
          <IconStatusGlyph state={statusGlyphKind} size={14} />
          <span>{dict.status[status.state]}</span>
        </div>
      </header>

      <main className="main-viewport">
        {route === "connect" ? (
          <ConnectView
            profiles={store.profiles}
            activeProfileId={store.activeProfileId}
            status={status}
            envInfo={envInfo}
            logs={logs}
            autoReadSmsOtp={store.settings.autoReadSmsOtp}
            receivedSmsOtp={receivedSmsOtp}
            setupHint={setupHint}
            pauseTotpPolling={profileDialogOpen}
            dict={dict}
            onSelectProfile={handleSelectProfile}
            onTogglePin={handleTogglePin}
            onAddProfile={() => {
              setEditingProfile(null);
              setProfileDialogOpen(true);
            }}
            onImportQr={() => setQrImportOpen(true)}
            onShareProfileQr={(prof) => setQrShareProfile(prof)}
            onEditProfile={(prof) => {
              setEditingProfile(prof);
              setProfileDialogOpen(true);
            }}
            onDeleteProfile={handleDeleteProfile}
            onConnect={handleConnect}
            onDisconnect={handleDisconnect}
            onRefreshSession={handleRefreshSession}
            sessionExpiryWarnMinutes={store.settings.sessionExpiryWarnMinutes ?? 10}
            onSubmitSms={(code) => vpnApi.submitSmsCode(code)}
            onSubmitSaml={(cookie) => vpnApi.submitSamlCookie(cookie)}
            onOpenExternalUrl={(url) => vpnApi.openExternalUrl(url)}
            onSelectGateway={(gw) => vpnApi.selectGateway(gw)}
            onRespondCert={(accept, savePin, pin) =>
              vpnApi.respondCertApproval(accept, savePin, pin)
            }
            onOpenLogs={() => setLogsDialogOpen(true)}
            onRefreshEnv={handleRefreshEnv}
            onLaunchSetup={handleLaunchSetup}
          />
        ) : route === "logs" ? (
          <div className="content-container mobile-logs-container">
            <div className="profiles-header">
              <h1 className="section-heading">
                {envInfo?.os === "android" || envInfo?.os === "ios"
                  ? dict.settings.diagnostics.appLogsTitle
                  : dict.settings.diagnostics.logsModalTitle}{" "}
                ({logs.length})
              </h1>
              <div className="setting-control setting-control-inline">
                <button type="button" className="btn" onClick={handleCopyLogs}>
                  {logsCopied ? dict.common.copied : dict.common.copy}
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => {
                    void vpnApi.clearLogs().catch(() => {});
                    setLogs([]);
                  }}
                >
                  {dict.common.clear}
                </button>
              </div>
            </div>
            <pre className="log-viewer log-viewer-full">{formattedLogs}</pre>
          </div>
        ) : route === "settings" ? (
          <div className="content-container">
            <h1 className="sr-only">{dict.nav.settings}</h1>
            <div className="setting-group mobile-settings-index">
              {navSettings.map((item) => (
                <a key={item.id} href={`#/${item.id}`} className="mobile-settings-row">
                  <span className="mobile-settings-icon">{item.icon}</span>
                  <span className="setting-copy">
                    <span className="setting-title">{item.label}</span>
                    <span className="setting-desc">{item.subtitle}</span>
                  </span>
                  <IconChevronRight className="mobile-settings-chevron" />
                </a>
              ))}
            </div>
          </div>
        ) : (
          <SettingsView
            section={route}
            settings={store.settings}
            profiles={store.profiles}
            sessionHistory={store.sessionHistory ?? []}
            envInfo={envInfo}
            updateInfo={updateInfo}
            checkingUpdate={checkingUpdate}
            updateError={updateError}
            updateProgress={updateProgress}
            biometricAvailable={biometricAvailable}
            setupHint={setupHint}
            dict={dict}
            withBiometricGuard={withBiometricGuard}
            onUpdateError={setUpdateError}
            onUpdateSettings={handleUpdateSettings}
            onResetSettings={handleResetSettings}
            onClearSessionHistory={handleClearSessionHistory}
            onRevokePin={handleRevokePin}
            onOpenLogs={() => setLogsDialogOpen(true)}
            onOpenBackup={() => setBackupDialogOpen(true)}
            onCheckUpdates={handleCheckUpdates}
            onDownloadUpdate={handleDownloadUpdate}
            onRefreshEnv={handleRefreshEnv}
            onLaunchSetup={handleLaunchSetup}
          />
        )}
      </main>

      {/* Mobile Native Material 3 Bottom Navigation Bar (<= 720px) */}
      <nav className="mobile-bottom-nav" aria-label={dict.nav.mobileNavigationLabel}>
        <a
          href="#/connect"
          className={`mobile-nav-tab ${route === "connect" ? "active" : ""}`}
          aria-current={route === "connect" ? "page" : undefined}
        >
          <span className="mobile-nav-pill">
            <IconConnect size={19} />
          </span>
          <span className="mobile-nav-label">{dict.nav.vpnShort}</span>
        </a>

        <a
          href="#/logs"
          className={`mobile-nav-tab ${route === "logs" ? "active" : ""}`}
          aria-current={route === "logs" ? "page" : undefined}
        >
          <span className="mobile-nav-pill">
            <IconPulse size={19} />
          </span>
          <span className="mobile-nav-label">{dict.nav.logs}</span>
        </a>

        <a
          href="#/settings"
          className={`mobile-nav-tab ${
            route === "settings" || isSettingsSubroute ? "active" : ""
          }`}
          aria-current={route === "settings" || isSettingsSubroute ? "page" : undefined}
        >
          <span className="mobile-nav-pill">
            <IconGeneral size={19} />
          </span>
          <span className="mobile-nav-label">{dict.nav.settings}</span>
        </a>
      </nav>

      <ProfileDialog
        open={profileDialogOpen}
        editing={editingProfile}
        isAndroid={envInfo?.os === "android" || envInfo?.os === "ios"}
        desktopHooksEnabled={Boolean(store.settings.allowDesktopHooks)}
        dict={dict}
        onClose={() => setProfileDialogOpen(false)}
        onSave={handleSaveProfile}
        onImportBatch={handleRestoreProfiles}
        onDuplicate={handleDuplicateProfile}
        onClearPassword={handleClearPassword}
        onClearTotp={handleClearTotp}
        onClearCertPassword={handleClearCertPassword}
        onClearGatewayCache={handleClearGatewayCache}
      />

      <CommandPalette
        open={commandPaletteOpen}
        profiles={store.profiles}
        activeProfileId={store.activeProfileId}
        status={status}
        isAndroid={envInfo?.os === "android" || envInfo?.os === "ios"}
        dict={dict}
        onClose={() => setCommandPaletteOpen(false)}
        onSelectAndConnectProfile={(profileId) => {
          const liveState = latestStatusRef.current.state;
          if (liveState !== "disconnected" && liveState !== "error") return;
          window.location.hash = "#/connect";
          void (async () => {
            try {
              await handleSelectProfile(profileId);
              const prof = latestStoreRef.current?.profiles.find((p) => p.id === profileId);
              const curState = latestStatusRef.current.state;
              if (
                prof &&
                (prof.hasSavedPassword || prof.protocol === "gp") &&
                (curState === "disconnected" || curState === "error")
              ) {
                await handleConnect(profileId);
              }
            } catch {
              // Error state is emitted by backend into ConnectView
            }
          })();
        }}
        onConnectActive={() => {
          const target =
            store.profiles.find((p) => p.id === store.activeProfileId) ?? store.profiles[0];
          if (!target) return;
          window.location.hash = "#/connect";
          if (target.hasSavedPassword || target.protocol === "gp") {
            void handleConnect(target.id).catch(() => {});
          }
        }}
        onDisconnect={() => {
          void handleDisconnect().catch(() => {});
        }}
        onCopyVpnIp={() => {
          if (status.assignedIp) {
            void navigator.clipboard?.writeText(status.assignedIp).catch(() => {});
          }
        }}
        onDuplicateActive={() => {
          const targetId = store.activeProfileId ?? store.profiles[0]?.id;
          if (targetId) void handleDuplicateProfile(targetId).catch(() => {});
        }}
        onAddServer={() => {
          window.location.hash = "#/connect";
          setEditingProfile(null);
          setProfileDialogOpen(true);
        }}
        onImportQr={() => setQrImportOpen(true)}
        onOpenBackup={() => setBackupDialogOpen(true)}
        onOpenLogs={() => {
          if (envInfo?.os === "android" || envInfo?.os === "ios") {
            window.location.hash = "#/logs";
          } else {
            setLogsDialogOpen(true);
          }
        }}
        onNavigate={(nextRoute) => {
          window.location.hash = `#/${nextRoute}`;
        }}
      />

      <LogsDialog
        open={logsDialogOpen}
        logs={logs}
        dict={dict}
        onClose={() => setLogsDialogOpen(false)}
        onClear={() => {
          void vpnApi.clearLogs().catch(() => {});
          setLogs([]);
        }}
      />

      <QrShareDialog
        key={qrShareProfile?.id ?? "closed"}
        profile={qrShareProfile}
        biometricRequired={biometricAvailable && Boolean(store.settings.biometricLock)}
        withBiometricGuard={withBiometricGuard}
        dict={dict}
        onClose={() => setQrShareProfile(null)}
      />

      <QrImportDialog
        open={qrImportOpen}
        initialUri={pendingImportUri}
        dict={dict}
        onClose={() => {
          setQrImportOpen(false);
          setPendingImportUri(null);
        }}
        onImport={handleSaveProfile}
      />

      <BackupDialog
        open={backupDialogOpen}
        profiles={store.profiles}
        os={envInfo?.os}
        biometricRequired={biometricAvailable && Boolean(store.settings.biometricLock)}
        withBiometricGuard={withBiometricGuard}
        dict={dict}
        onClose={() => setBackupDialogOpen(false)}
        onRestoreProfiles={handleRestoreProfiles}
      />
    </div>
  );
}

export default App;
