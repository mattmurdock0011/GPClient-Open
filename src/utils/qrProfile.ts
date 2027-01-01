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
  it?: number; // PBKDF2-SHA256 iterations (defaults to 100_000 for legacy QRs)
}

interface QrPayloadBase {
  v: 1 | 2;
  n: string;
  s: string;
  p: VpnProtocol;
  dg: boolean;
  ag?: string;
  u?: string;
  env?: string;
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
  legacyUnboundAad?: boolean;
  aadContext?: Uint8Array<ArrayBuffer>;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(str: string): Uint8Array<ArrayBuffer> {
  if (!str || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("INVALID_QR");
  }
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

const QR_PBKDF2_ITERATIONS = 600_000;
const LEGACY_QR_PBKDF2_ITERATIONS = 100_000;

/**
 * Generates an unbiased 8-digit one-time transfer PIN (`100_000_000` possibilities)
 * using rejection sampling over CSPRNG bytes.
 */
export function generateTransferPin(): string {
  const limit = 4_200_000_000; // exact multiple of 100_000_000
  const buf = new Uint32Array(1);
  let value = 0;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return String(value % 100_000_000).padStart(8, "0");
}

function normalizePin(pin: string): string {
  return pin.replace(/[\s-]+/g, "").trim();
}

async function deriveAesKey(
  pin: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(normalizePin(pin)),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function buildQrAadBytes(payload: Omit<QrPayloadBase, "enc">, iterations: number): Uint8Array<ArrayBuffer> {
  const canonical = JSON.stringify({
    v: payload.v,
    s: payload.s,
    p: payload.p,
    dg: payload.dg,
    ag: payload.ag ?? "",
    u: payload.u ?? "",
    cp: payload.cp ?? "",
    inc: payload.inc ?? [],
    exc: payload.exc ?? [],
    dns: payload.dns ?? [],
    it: iterations,
  });
  const encoded = new TextEncoder().encode(canonical);
  const out = new Uint8Array(new ArrayBuffer(encoded.length));
  out.set(encoded);
  return out;
}

function sanitizeStringList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((x): x is string => typeof x === "string")
    .map((x) => x.trim())
    .filter((x) => x.length > 0 && x.length <= 255)
    .slice(0, 64);
}

export async function encryptPasswordWithPin(
  password: string,
  pin: string,
  aad?: Uint8Array<ArrayBuffer>
): Promise<EncryptedPasswordBlob> {
  const salt = new Uint8Array(new ArrayBuffer(16));
  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);
  const key = await deriveAesKey(pin, salt, QR_PBKDF2_ITERATIONS);
  const algo: AesGcmParams = aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv };
  const cipher = await crypto.subtle.encrypt(
    algo,
    key,
    new TextEncoder().encode(password)
  );
  return {
    s: bytesToBase64Url(salt),
    iv: bytesToBase64Url(iv),
    ct: bytesToBase64Url(new Uint8Array(cipher)),
    it: QR_PBKDF2_ITERATIONS,
  };
}

export async function decryptPasswordWithPin(
  blob: EncryptedPasswordBlob,
  pin: string,
  aad?: Uint8Array<ArrayBuffer>
): Promise<string> {
  let salt: Uint8Array<ArrayBuffer>;
  let iv: Uint8Array<ArrayBuffer>;
  let ct: Uint8Array<ArrayBuffer>;
  try {
    salt = base64UrlToBytes(blob.s);
    iv = base64UrlToBytes(blob.iv);
    ct = base64UrlToBytes(blob.ct);
  } catch {
    throw new Error("INVALID_QR");
  }
  if (salt.length < 16 || salt.length > 64 || iv.length !== 12 || ct.length < 16) {
    throw new Error("INVALID_QR");
  }
  let iterations = LEGACY_QR_PBKDF2_ITERATIONS;
  if (blob.it !== undefined) {
    if (
      typeof blob.it !== "number" ||
      !Number.isSafeInteger(blob.it) ||
      blob.it < 50_000 ||
      blob.it > 1_000_000
    ) {
      throw new Error("INVALID_QR");
    }
    iterations = blob.it;
  }
  const key = await deriveAesKey(pin, salt, iterations);
  const algo: AesGcmParams = aad ? { name: "AES-GCM", iv, additionalData: aad } : { name: "AES-GCM", iv };
  const plain = await crypto.subtle.decrypt(algo, key, ct);
  return new TextDecoder("utf-8", { fatal: true }).decode(plain);
}

export async function encodeProfileToQrUri(
  profile: VpnProfile,
  passwordToEncrypt?: { password: string; pin: string } | null
): Promise<string> {
  const hasPassword = Boolean(passwordToEncrypt && passwordToEncrypt.password);
  const payload: QrPayloadBase = {
    v: hasPassword ? 2 : 1,
    n: profile.name.trim(),
    s: profile.server.trim(),
    p: profile.protocol,
    dg: profile.useDirectGateway,
  };
  if (profile.authGroup.trim()) payload.ag = profile.authGroup.trim();
  if (profile.username.trim()) payload.u = profile.username.trim();
  if (profile.environment?.trim()) payload.env = profile.environment.trim().toLowerCase();
  if (profile.serverCertPin.trim()) payload.cp = profile.serverCertPin.trim();
  if (profile.notes.trim()) payload.nt = profile.notes.trim();
  if (profile.customIncludeRoutes?.length) payload.inc = sanitizeStringList(profile.customIncludeRoutes);
  if (profile.customExcludeRoutes?.length) payload.exc = sanitizeStringList(profile.customExcludeRoutes);
  if (profile.customDns?.length) payload.dns = sanitizeStringList(profile.customDns);

  if (hasPassword && passwordToEncrypt) {
    // v2 binds encrypted password to server, protocol, cert pin, routes, and DNS via AES-GCM AAD.
    const aad = buildQrAadBytes(payload, QR_PBKDF2_ITERATIONS);
    payload.enc = await encryptPasswordWithPin(
      passwordToEncrypt.password,
      passwordToEncrypt.pin,
      aad
    );
  }

  const encoded = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  return `gpclient://import?v=${payload.v}&d=${encoded}`;
}

export function parseProfileFromQrUri(rawInput: string): ParsedQrProfile {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("EMPTY_QR");
  }
  if (trimmed.length > 16_384) {
    throw new Error("INVALID_QR");
  }

  let jsonStr = trimmed;
  if (trimmed.toLowerCase().startsWith("gpclient://")) {
    const queryIdx = trimmed.indexOf("?");
    if (queryIdx === -1) throw new Error("INVALID_QR");
    const afterQuery = trimmed.slice(queryIdx + 1);
    const hashIdx = afterQuery.indexOf("#");
    const queryOnly = hashIdx === -1 ? afterQuery : afterQuery.slice(0, hashIdx);
    const params = new URLSearchParams(queryOnly);
    const d = params.get("d");
    if (!d) throw new Error("INVALID_QR");
    try {
      jsonStr = new TextDecoder("utf-8", { fatal: true }).decode(base64UrlToBytes(d));
    } catch {
      throw new Error("INVALID_QR");
    }
  }

  let rawData: unknown;
  try {
    rawData = JSON.parse(jsonStr);
  } catch {
    throw new Error("INVALID_QR");
  }
  if (!rawData || typeof rawData !== "object" || Array.isArray(rawData)) {
    throw new Error("INVALID_QR");
  }
  const data = rawData as Partial<QrPayloadBase>;
  if ((data.v !== 1 && data.v !== 2) || typeof data.s !== "string" || !data.s.trim()) {
    throw new Error("INVALID_QR");
  }
  const protocol: VpnProtocol =
    data.p && VALID_PROTOCOLS.includes(data.p) ? data.p : "gp";

  let encryptedPassword: EncryptedPasswordBlob | null = null;
  if (data.enc !== undefined && data.enc !== null) {
    if (
      typeof data.enc !== "object" ||
      Array.isArray(data.enc) ||
      typeof data.enc.s !== "string" ||
      typeof data.enc.iv !== "string" ||
      typeof data.enc.ct !== "string"
    ) {
      throw new Error("INVALID_QR");
    }
    if (data.enc.it !== undefined) {
      if (
        typeof data.enc.it !== "number" ||
        !Number.isSafeInteger(data.enc.it) ||
        data.enc.it < 50_000 ||
        data.enc.it > 1_000_000
      ) {
        throw new Error("INVALID_QR");
      }
    } else if (data.v === 2) {
      throw new Error("INVALID_QR");
    }
    encryptedPassword = {
      s: data.enc.s,
      iv: data.enc.iv,
      ct: data.enc.ct,
      ...(typeof data.enc.it === "number" ? { it: data.enc.it } : {}),
    };
  }

  const inc = sanitizeStringList(data.inc);
  const exc = sanitizeStringList(data.exc);
  const dns = sanitizeStringList(data.dns);
  const ag = typeof data.ag === "string" ? data.ag.trim() : "";
  const u = typeof data.u === "string" ? data.u.trim() : "";
  const cp = typeof data.cp === "string" ? data.cp.trim() : "";
  const dg = Boolean(data.dg);
  const srv = data.s.trim();

  const aadContext =
    data.v === 2 && encryptedPassword
      ? buildQrAadBytes(
          {
            v: 2,
            n: typeof data.n === "string" ? data.n.trim() : "",
            s: srv,
            p: protocol,
            dg,
            ...(ag ? { ag } : {}),
            ...(u ? { u } : {}),
            ...(cp ? { cp } : {}),
            ...(inc.length ? { inc } : {}),
            ...(exc.length ? { exc } : {}),
            ...(dns.length ? { dns } : {}),
          },
          encryptedPassword.it ?? LEGACY_QR_PBKDF2_ITERATIONS
        )
      : undefined;

  return {
    profile: {
      name: (typeof data.n === "string" && data.n.trim()) || srv,
      server: srv,
      protocol,
      useDirectGateway: dg,
      authGroup: ag,
      username: u,
      environment: typeof data.env === "string" ? data.env.trim().toLowerCase() : "",
      serverCertPin: cp,
      notes: typeof data.nt === "string" ? data.nt.trim() : "",
      customIncludeRoutes: inc,
      customExcludeRoutes: exc,
      customDns: dns,
    },
    encryptedPassword,
    legacyUnboundAad: data.v === 1 && Boolean(encryptedPassword),
    aadContext,
  };
}
