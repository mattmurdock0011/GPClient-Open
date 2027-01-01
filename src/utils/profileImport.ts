import type { SaveProfileInput, VpnProtocol } from "../types/vpn";

export interface ImportedProfileDraft {
  name: string;
  server: string;
  protocol: VpnProtocol;
  useDirectGateway: boolean;
  authGroup: string;
  username: string;
  serverCertPin: string;
  notes: string;
}

const PROTOCOL_MAP: Record<string, VpnProtocol> = {
  gp: "gp",
  globalprotect: "gp",
  anyconnect: "anyconnect",
  cisco: "anyconnect",
  fortinet: "fortinet",
  fortigate: "fortinet",
  pulse: "pulse",
  ivanti: "pulse",
  nc: "nc",
  juniper: "nc",
  f5: "f5",
  array: "array",
};

function tokenizeShellCommand(cmd: string): string[] {
  const tokens: string[] = [];
  let cur = "";
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (ch === "\\" && quote !== "'" && i + 1 < cmd.length) {
      const nxt = cmd[i + 1];
      if (nxt === "\n" || nxt === "\r") {
        i += nxt === "\r" && cmd[i + 2] === "\n" ? 2 : 1;
        continue;
      }
      // Only interpret POSIX shell escapes for quotes, backslash, and whitespace
      // so Windows paths (`C:\Program Files`) and `DOMAIN\user` stay intact.
      if (
        nxt === "\\" ||
        nxt === '"' ||
        (quote === null && (nxt === "'" || /\s/.test(nxt)))
      ) {
        cur += nxt;
        i++;
        continue;
      }
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = "";
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) tokens.push(cur);
  return tokens;
}

function cleanServerHost(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/[/?#].*$/, "")
    .replace(/^[^@]*@/, "")
    .trim();
  if (!cleaned || cleaned.startsWith("-")) return "";
  for (let i = 0; i < cleaned.length; i++) {
    const code = cleaned.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return "";
  }
  return cleaned;
}

function friendlyNameFromHost(host: string): string {
  const cleanedHost = cleanServerHost(host);
  let clean: string;
  if (cleanedHost.startsWith("[")) {
    const end = cleanedHost.indexOf("]");
    clean = end > 1 ? cleanedHost.slice(1, end) : cleanedHost;
  } else if (cleanedHost.split(":").length > 2) {
    clean = cleanedHost;
  } else {
    clean = cleanedHost.split(":")[0];
  }
  const first = clean.split(".")[0] || clean;
  return first.length > 2 && !clean.includes(":")
    ? `${first[0].toUpperCase()}${first.slice(1)} VPN`
    : clean || "Imported VPN";
}

/**
 * Parses an OpenConnect CLI invocation (e.g.
 * `openconnect --protocol=gp --usergroup=gateway --user=alice vpn.corp.com`)
 * into a pre-filled profile draft.
 */
export function parseOpenConnectCliCommand(input: string): ImportedProfileDraft | null {
  const trimmed = input.trim();
  if (!trimmed) return null;

  const tokens = tokenizeShellCommand(trimmed);
  if (tokens.length === 0) return null;

  let protocol: VpnProtocol = "gp";
  let useDirectGateway = false;
  let authGroup = "";
  let username = "";
  let serverCertPin = "";
  let server = "";

  const startIdx = tokens[0].toLowerCase().includes("openconnect") || tokens[0].toLowerCase() === "sudo"
    ? tokens[0].toLowerCase() === "sudo" && tokens[1]?.toLowerCase().includes("openconnect")
      ? 2
      : tokens[0].toLowerCase().includes("openconnect")
      ? 1
      : 0
    : 0;

  for (let i = startIdx; i < tokens.length; i++) {
    const tok = tokens[i];
    const next = tokens[i + 1];

    // Stop scanning at shell pipelines / redirects / command chains so downstream args
    // (e.g. `| tee vpn.log` or `> out.txt`) never overwrite the VPN server hostname.
    if (
      tok === "|" ||
      tok === "||" ||
      tok === "&&" ||
      tok === ";" ||
      tok === "&" ||
      tok.startsWith(">") ||
      tok.startsWith("<") ||
      /^\d+[<>]/.test(tok)
    ) {
      break;
    }

    if (tok.startsWith("--protocol=") || tok.startsWith("--prot=")) {
      const val = tok.slice(tok.indexOf("=") + 1).toLowerCase();
      if (Object.hasOwn(PROTOCOL_MAP, val)) protocol = PROTOCOL_MAP[val];
    } else if ((tok === "--protocol" || tok === "--prot") && next) {
      const val = next.toLowerCase();
      if (Object.hasOwn(PROTOCOL_MAP, val)) protocol = PROTOCOL_MAP[val];
      i++;
    } else if (tok.startsWith("--user=")) {
      username = tok.slice("--user=".length);
    } else if ((tok === "-u" || tok === "--user") && next) {
      username = next;
      i++;
    } else if (tok.startsWith("--usergroup=")) {
      const ug = tok.slice("--usergroup=".length).trim();
      if (ug.toLowerCase() === "gateway") {
        useDirectGateway = true;
      } else {
        authGroup = ug;
      }
    } else if (tok === "--usergroup" && next) {
      if (next.trim().toLowerCase() === "gateway") {
        useDirectGateway = true;
      } else {
        authGroup = next.trim();
      }
      i++;
    } else if (tok.startsWith("--authgroup=")) {
      authGroup = tok.slice("--authgroup=".length).trim();
    } else if ((tok === "-g" || tok === "--authgroup") && next) {
      authGroup = next.trim();
      i++;
    } else if (tok.startsWith("--servercert=")) {
      serverCertPin = tok.slice("--servercert=".length).trim();
    } else if (tok === "--servercert" && next) {
      serverCertPin = next.trim();
      i++;
    } else if (tok.startsWith("--server=")) {
      const candidate = cleanServerHost(tok.slice("--server=".length));
      if (candidate) server = candidate;
    } else if (tok === "--server" && next) {
      const candidate = cleanServerHost(next);
      if (candidate) server = candidate;
      i++;
    } else if (tok.startsWith("-")) {
      // Skip value-bearing flags so paths/proxy URLs never overwrite the VPN server hostname.
      if (
        !tok.includes("=") &&
        [
          "--os",
          "--mtu",
          "-m",
          "--reconnect-timeout",
          "--force-dpd",
          "--local-hostname",
          "--version-string",
          "--useragent",
          "--proxy",
          "-P",
          "--proxy-auth",
          "--cafile",
          "--script",
          "-s",
          "--csd-wrapper",
          "--csd-user",
          "--cookie",
          "-C",
          "-c",
          "-k",
          "-p",
          "-U",
          "-F",
          "-x",
          "--certificate",
          "--sslkey",
          "--key-password",
          "--resolve",
          "--pid-file",
          "--interface",
          "-i",
          "--token-mode",
          "--token-secret",
          "--config",
          "--base-mtu",
          "--dtls-ciphers",
          "--ciphers",
          "--gnutls-priority",
          "-H",
          "--header",
          "--http-auth",
          "--compression",
          "--setuid",
        ].includes(tok) &&
        next &&
        !next.startsWith("-")
      ) {
        i++;
      }
    } else if (
      (!tok.includes("=") || /^https?:\/\//i.test(tok)) &&
      !tok.startsWith("/") &&
      (tok.includes(".") || tok.includes(":"))
    ) {
      const candidate = cleanServerHost(tok);
      if (candidate) server = candidate;
    }
  }

  if (!server) return null;

  return {
    name: friendlyNameFromHost(server),
    server,
    protocol,
    useDirectGateway,
    authGroup,
    username,
    serverCertPin,
    notes: "Imported from OpenConnect CLI",
  };
}

/**
 * Parses official Cisco AnyConnect / Secure Client `.xml` profiles (`<ServerList><HostEntry>`).
 */
export function parseCiscoAnyConnectXml(xmlText: string): ImportedProfileDraft[] {
  const trimmed = xmlText.trim();
  if (!trimmed.startsWith("<")) return [];

  const doc = new DOMParser().parseFromString(trimmed, "application/xml");
  if (doc.querySelector("parsererror")) return [];

  const entries = Array.from(doc.querySelectorAll("HostEntry")).slice(0, 256);
  const drafts: ImportedProfileDraft[] = [];

  for (const entry of entries) {
    const rawAddr = entry.querySelector("HostAddress")?.textContent?.trim() ?? "";
    const server = cleanServerHost(rawAddr);
    if (!server) continue;

    const rawName = entry.querySelector("HostName")?.textContent?.trim() ?? "";
    const userGroup = entry.querySelector("UserGroup")?.textContent?.trim() ?? "";
    const primaryProto = entry.querySelector("PrimaryProtocol")?.textContent?.trim().toLowerCase() ?? "";

    drafts.push({
      name: rawName || friendlyNameFromHost(server),
      server,
      protocol: primaryProto.includes("gp") ? "gp" : "anyconnect",
      useDirectGateway: false,
      authGroup: userGroup,
      username: "",
      serverCertPin: "",
      notes: "Imported from Cisco AnyConnect XML",
    });
  }

  return drafts;
}

export function draftToSaveProfileInput(draft: ImportedProfileDraft): SaveProfileInput {
  return {
    id: null,
    name: draft.name,
    server: draft.server,
    protocol: draft.protocol,
    useDirectGateway: draft.useDirectGateway,
    authGroup: draft.authGroup,
    username: draft.username,
    password: "",
    totpSecret: null,
    pinned: false,
    environment: "",
    serverCertPin: draft.serverCertPin,
    notes: draft.notes,
    customIncludeRoutes: [],
    customExcludeRoutes: [],
    customDns: [],
  };
}
