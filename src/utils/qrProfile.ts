import type { SaveProfileInput, VpnProfile, VpnProtocol } from "../types/vpn";

const VALID_PROTOCOLS: VpnProtocol[] = [
  "gp",
  "anyconnect",
  "fortinet",
  "pulse",
  "nc",
  "f5",
  "array",
];

export interface EncryptedPasswordBlob {
  s: string;  // base64url salt
  iv: string; // base64url iv
  ct: string; // base64url ciphertext
}

interface QrPayloadV1 {
  v: 1;
  n: string;
  s: string;
  p: VpnProtocol;
  dg: boolean;
  ag?: string;
  u?: string;
  cp?: string;
  nt?: string;
  inc?: string[];
  exc?: string[];
  dns?: string[];
  enc?: EncryptedPasswordBlob;
}

export interface ParsedQrProfile {
  profile: Omit<SaveProfileInput, "id" | "password">;
  encryptedPassword: EncryptedPasswordBlob | null;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(str: string): Uint8Array<ArrayBuffer> {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function generateTransferPin(): string {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return String(1000 + (buf[0] % 9000));
}

async function deriveAesKey(pin: string, salt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(pin.trim()),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 100_000,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptPasswordWithPin(
  password: string,
  pin: string
): Promise<EncryptedPasswordBlob> {
  const salt = new Uint8Array(new ArrayBuffer(12));
  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const key = await deriveAesKey(pin, salt);
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(password)
  );
  return {
    s: bytesToBase64Url(salt),
    iv: bytesToBase64Url(iv),
    ct: bytesToBase64Url(new Uint8Array(cipher)),
  };
}

export async function decryptPasswordWithPin(
  blob: EncryptedPasswordBlob,
  pin: string
): Promise<string> {
  const salt = base64UrlToBytes(blob.s);
  const iv = base64UrlToBytes(blob.iv);
  const ct = base64UrlToBytes(blob.ct);
  const key = await deriveAesKey(pin, salt);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return new TextDecoder().decode(plain);
}

export async function encodeProfileToQrUri(
  profile: VpnProfile,
  passwordToEncrypt?: { password: string; pin: string } | null
): Promise<string> {
  const payload: QrPayloadV1 = {
    v: 1,
    n: profile.name.trim(),
    s: profile.server.trim(),
    p: profile.protocol,
    dg: profile.useDirectGateway,
  };
  if (profile.authGroup.trim()) payload.ag = profile.authGroup.trim();
  if (profile.username.trim()) payload.u = profile.username.trim();
  if (profile.serverCertPin.trim()) payload.cp = profile.serverCertPin.trim();
  if (profile.notes.trim()) payload.nt = profile.notes.trim();
  if (profile.customIncludeRoutes?.length) payload.inc = profile.customIncludeRoutes;
  if (profile.customExcludeRoutes?.length) payload.exc = profile.customExcludeRoutes;
  if (profile.customDns?.length) payload.dns = profile.customDns;

  if (passwordToEncrypt && passwordToEncrypt.password) {
    payload.enc = await encryptPasswordWithPin(
      passwordToEncrypt.password,
      passwordToEncrypt.pin
    );
  }

  const encoded = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  return `gpclient://import?v=1&d=${encoded}`;
}

export function parseProfileFromQrUri(rawInput: string): ParsedQrProfile {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("EMPTY_QR");
  }

  let jsonStr = trimmed;
  if (trimmed.toLowerCase().startsWith("gpclient://")) {
    const queryIdx = trimmed.indexOf("?");
    if (queryIdx === -1) throw new Error("INVALID_QR");
    const params = new URLSearchParams(trimmed.slice(queryIdx + 1));
    const d = params.get("d");
    if (!d) throw new Error("INVALID_QR");
    jsonStr = new TextDecoder().decode(base64UrlToBytes(d));
  }

  const data = JSON.parse(jsonStr) as Partial<QrPayloadV1>;
  if (!data || data.v !== 1 || typeof data.s !== "string" || !data.s.trim()) {
    throw new Error("INVALID_QR");
  }
  const protocol: VpnProtocol =
    data.p && VALID_PROTOCOLS.includes(data.p) ? data.p : "gp";

  const encryptedPassword =
    data.enc &&
    typeof data.enc.s === "string" &&
    typeof data.enc.iv === "string" &&
    typeof data.enc.ct === "string"
      ? data.enc
      : null;

  return {
    profile: {
      name: (data.n && data.n.trim()) || data.s.trim(),
      server: data.s.trim(),
      protocol,
      useDirectGateway: Boolean(data.dg),
      authGroup: typeof data.ag === "string" ? data.ag.trim() : "",
      username: typeof data.u === "string" ? data.u.trim() : "",
      serverCertPin: typeof data.cp === "string" ? data.cp.trim() : "",
      notes: typeof data.nt === "string" ? data.nt.trim() : "",
      customIncludeRoutes: Array.isArray(data.inc) ? data.inc.filter((x): x is string => typeof x === "string") : [],
      customExcludeRoutes: Array.isArray(data.exc) ? data.exc.filter((x): x is string => typeof x === "string") : [],
      customDns: Array.isArray(data.dns) ? data.dns.filter((x): x is string => typeof x === "string") : [],
    },
    encryptedPassword,
  };
}
