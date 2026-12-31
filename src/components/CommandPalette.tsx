import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import type { Dictionary } from "../i18n";
import { PROTOCOL_OPTIONS, type RouteId, type VpnProfile, type VpnStatusSnapshot } from "../types/vpn";
import { IconClose, IconSearch, IconStar } from "./Icons";

interface CommandItem {
  id: string;
  group: "profiles" | "actions" | "settings";
  label: string;
  meta?: string;
  pinned?: boolean;
  keywords: string;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  profiles: VpnProfile[];
  activeProfileId: string | null;
  status: VpnStatusSnapshot;
  isAndroid: boolean;
  dict: Dictionary;
  onClose: () => void;
  onSelectAndConnectProfile: (profileId: string) => void;
  onConnectActive: () => void;
  onDisconnect: () => void;
  onCopyVpnIp: () => void;
  onDuplicateActive: () => void;
  onAddServer: () => void;
  onImportQr: () => void;
  onOpenBackup: () => void;
  onOpenLogs: () => void;
  onNavigate: (route: RouteId) => void;
}

export function CommandPalette({
  open,
  profiles,
  activeProfileId,
  status,
  isAndroid,
  dict,
  onClose,
  onSelectAndConnectProfile,
  onConnectActive,
  onDisconnect,
  onCopyVpnIp,
  onDuplicateActive,
  onAddServer,
  onImportQr,
  onOpenBackup,
  onOpenLogs,
  onNavigate,
}: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open) {
      setQuery("");
      setActiveIndex(0);
      if (!dlg.open) dlg.showModal();
      window.setTimeout(() => inputRef.current?.focus(), 20);
    } else if (dlg.open) {
      dlg.close();
    }
  }, [open]);

  const t = dict.commandPalette;
  const isBusyOrConnected =
    status.state !== "disconnected" && status.state !== "error";

  const items = useMemo<CommandItem[]>(() => {
    const list: CommandItem[] = [];

    if (!isBusyOrConnected) {
      const sortedProfiles = [...profiles].sort(
        (a, b) => Number(Boolean(b.pinned)) - Number(Boolean(a.pinned))
      );
      for (const p of sortedProfiles) {
        const proto = PROTOCOL_OPTIONS.find((x) => x.value === p.protocol)?.short ?? p.protocol;
        list.push({
          id: `prof:${p.id}`,
          group: "profiles",
          label: p.name,
          meta: `${proto} • ${p.server}`,
          pinned: Boolean(p.pinned),
          keywords: `${p.name} ${p.server} ${p.username} ${proto} ${p.protocol}`.toLowerCase(),
          onSelect: () => {
            onClose();
            onSelectAndConnectProfile(p.id);
          },
        });
      }
    }

    if (isBusyOrConnected) {
      list.push({
        id: "act:disconnect",
        group: "actions",
        label: t.actionDisconnect,
        meta: status.activeServer || undefined,
        keywords: `disconnect stop off ${t.actionDisconnect}`.toLowerCase(),
        onSelect: () => {
          onClose();
          onDisconnect();
        },
      });
    } else if (activeProfileId) {
      const activeProf = profiles.find((p) => p.id === activeProfileId);
      list.push({
        id: "act:connect",
        group: "actions",
        label: t.actionConnect,
        meta: activeProf?.name,
        keywords: `connect start on ${t.actionConnect} ${activeProf?.name ?? ""}`.toLowerCase(),
        onSelect: () => {
          onClose();
          onConnectActive();
        },
      });
    }

    if (status.state === "connected" && status.assignedIp) {
      list.push({
        id: "act:copy-ip",
        group: "actions",
        label: t.actionCopyIp,
        meta: status.assignedIp,
        keywords: `copy ip address ${status.assignedIp} ${t.actionCopyIp}`.toLowerCase(),
        onSelect: () => {
          onClose();
          onCopyVpnIp();
        },
      });
    }

    list.push({
      id: "act:diag",
      group: "actions",
      label: t.actionRunDiag,
      meta: dict.nav.diagnostics,
      keywords: `dns ipv6 leak test diagnostics ping ${t.actionRunDiag}`.toLowerCase(),
      onSelect: () => {
        onClose();
        onNavigate("settings/diagnostics");
      },
    });

    const activeProfForDup = activeProfileId
      ? profiles.find((p) => p.id === activeProfileId)
      : undefined;
    if (activeProfForDup && !activeProfForDup.managed) {
      list.push({
        id: "act:duplicate",
        group: "actions",
        label: t.actionDuplicateActive,
        keywords: `duplicate clone copy profile ${t.actionDuplicateActive}`.toLowerCase(),
        onSelect: () => {
          onClose();
          onDuplicateActive();
        },
      });
    }

    list.push(
      {
        id: "act:add",
        group: "actions",
        label: t.actionAddServer,
        keywords: `add new server profile ${t.actionAddServer}`.toLowerCase(),
        onSelect: () => {
          onClose();
          onAddServer();
        },
      },
      {
        id: "act:qr",
        group: "actions",
        label: t.actionImportQr,
        keywords: `qr scan import transfer ${t.actionImportQr}`.toLowerCase(),
        onSelect: () => {
          onClose();
          onImportQr();
        },
      },
      {
        id: "act:backup",
        group: "actions",
        label: t.actionBackup,
        keywords: `backup restore export encrypted gpclient ${t.actionBackup}`.toLowerCase(),
        onSelect: () => {
          onClose();
          onOpenBackup();
        },
      },
      {
        id: "act:logs",
        group: "actions",
        label: t.actionOpenLogs,
        keywords: `logs console debug openconnect ${t.actionOpenLogs}`.toLowerCase(),
        onSelect: () => {
          onClose();
          onOpenLogs();
        },
      }
    );

    const settingRoutes: { route: RouteId; label: string }[] = [
      { route: "settings/general", label: dict.nav.general },
      { route: "settings/connection", label: dict.nav.connection },
      { route: "settings/hip", label: dict.nav.hip },
      { route: "settings/auth", label: dict.nav.auth },
      { route: "settings/tls", label: dict.nav.tls },
      { route: "settings/diagnostics", label: dict.nav.diagnostics },
      { route: "settings/about", label: dict.nav.about },
    ];
    for (const s of settingRoutes) {
      list.push({
        id: `nav:${s.route}`,
        group: "settings",
        label: s.label,
        meta: dict.nav.settings,
        keywords: `settings ${s.label} ${s.route}`.toLowerCase(),
        onSelect: () => {
          onClose();
          onNavigate(s.route);
        },
      });
    }

    return list;
  }, [
    profiles,
    activeProfileId,
    status,
    isBusyOrConnected,
    t,
    dict.nav,
    onClose,
    onSelectAndConnectProfile,
    onConnectActive,
    onDisconnect,
    onCopyVpnIp,
    onDuplicateActive,
    onAddServer,
    onImportQr,
    onOpenBackup,
    onOpenLogs,
    onNavigate,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        (item.meta?.toLowerCase().includes(q) ?? false) ||
        item.keywords.includes(q)
    );
  }, [items, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (activeIndex >= filtered.length) {
      setActiveIndex(Math.max(0, filtered.length - 1));
    }
  }, [activeIndex, filtered.length]);

  useEffect(() => {
    if (!open || !listRef.current) return;
    const el = listRef.current.querySelector<HTMLElement>(`[data-cmd-idx="${activeIndex}"]`);
    el?.scrollIntoView({ block: "nearest" });
  }, [open, activeIndex]);

  const groupLabels: Record<CommandItem["group"], string> = {
    profiles: t.profilesGroup,
    actions: t.actionsGroup,
    settings: t.settingsGroup,
  };

  let lastGroup: CommandItem["group"] | null = null;

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog cmd-palette-dialog"
      aria-label={t.title}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
    >
      <div className="cmd-palette-search-row">
        <IconSearch size={16} className="cmd-palette-search-icon" />
        <input
          ref={inputRef}
          id="command-palette-input"
          type="text"
          role="combobox"
          aria-expanded={open}
          aria-controls="command-palette-list"
          aria-activedescendant={filtered[activeIndex] ? `cmd-opt-${filtered[activeIndex].id}` : undefined}
          aria-label={t.placeholder}
          className="cmd-palette-input"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setActiveIndex((prev) => (filtered.length > 0 ? (prev + 1) % filtered.length : 0));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setActiveIndex((prev) =>
                filtered.length > 0 ? (prev - 1 + filtered.length) % filtered.length : 0
              );
            } else if (e.key === "Enter") {
              e.preventDefault();
              filtered[activeIndex]?.onSelect();
            } else if (e.key === "Escape") {
              e.preventDefault();
              onClose();
            }
          }}
          placeholder={t.placeholder}
          autoComplete="off"
          spellCheck={false}
        />
        {!isAndroid && <kbd className="cmd-kbd">ESC</kbd>}
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={onClose}
          aria-label={dict.common.close}
        >
          <IconClose size={15} />
        </button>
      </div>

      <div
        ref={listRef}
        id="command-palette-list"
        role="listbox"
        aria-label={t.title}
        className="cmd-palette-list"
      >
        {filtered.length === 0 ? (
          <div className="cmd-palette-empty">{t.empty}</div>
        ) : (
          filtered.map((item, idx) => {
            const showHeader = item.group !== lastGroup;
            lastGroup = item.group;
            const isActive = idx === activeIndex;
            return (
              <Fragment key={item.id}>
                {showHeader && (
                  <div className="cmd-palette-group-label" role="presentation">
                    {groupLabels[item.group]}
                  </div>
                )}
                <button
                  id={`cmd-opt-${item.id}`}
                  data-cmd-idx={idx}
                  type="button"
                  role="option"
                  tabIndex={-1}
                  aria-selected={isActive}
                  className={`cmd-palette-item ${isActive ? "active" : ""}`}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={item.onSelect}
                >
                  <span className="cmd-palette-item-main">
                    {item.pinned && <IconStar size={13} filled className="cmd-palette-pin" />}
                    <span className="cmd-palette-item-label">{item.label}</span>
                  </span>
                  {item.meta && <span className="cmd-palette-item-meta">{item.meta}</span>}
                </button>
              </Fragment>
            );
          })
        )}
      </div>
    </dialog>
  );
}
