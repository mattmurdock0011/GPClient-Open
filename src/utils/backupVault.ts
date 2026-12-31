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

export interface BackupProfileItem {
  name: string;
  server: string;
  protocol: VpnProtocol;
  useDirectGateway: boolean;
  authGroup: string;
  username: string;
  password?: string;
  environment?: string;
  serverCertPin: string;
  notes: string;
  customIncludeRoutes?: string[];
  customExcludeRoutes?: string[];
  customDns?: string[];
}

interface EncryptedVaultEnvelope {
  format: "gpclient-backup";
  version: 1 | 2;
  kdf: "pbkdf2-sha256";
  iter: number;
  salt: string;
  iv: string;
  ct: string;
}

function buildVaultAad(
  version: 2,
  kdf: "pbkdf2-sha256",
  iter: number
): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(`gpclient-backup:v${version}:${kdf}:${iter}`);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

interface DecryptedBackupPayload {
  exportedAt: string;
  profiles: BackupProfileItem[];
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deriveVaultKey(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function createEncryptedBackupFile(
  profiles: VpnProfile[],
  passwordsById: Record<string, string | null>,
  passphrase: string
): Promise<string> {
  const iter = 600_000;
  const salt = new Uint8Array(new ArrayBuffer(16));
  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  const payload: DecryptedBackupPayload = {
    exportedAt: new Date().toISOString(),
    profiles: profiles
      .filter((p) => !p.managed)
      .map((p) => ({
        name: p.name,
        server: p.server,
        protocol: p.protocol,
        useDirectGateway: p.useDirectGateway,
        authGroup: p.authGroup,
        username: p.username,
        password: passwordsById[p.id] ?? undefined,
        environment: p.environment ?? "",
        serverCertPin: p.serverCertPin,
        notes: p.notes,
        customIncludeRoutes: p.customIncludeRoutes ?? [],
        customExcludeRoutes: p.customExcludeRoutes ?? [],
        customDns: p.customDns ?? [],
      })),
  };

  const key = await deriveVaultKey(passphrase, salt, iter);
  const additionalData = buildVaultAad(2, "pbkdf2-sha256", iter);
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData },
    key,
    new TextEncoder().encode(JSON.stringify(payload))
  );

  const envelope: EncryptedVaultEnvelope = {
    format: "gpclient-backup",
    version: 2,
    kdf: "pbkdf2-sha256",
    iter,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(cipher)),
  };

  return JSON.stringify(envelope, null, 2);
}

function sanitizeVaultList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((x): x is string => typeof x === "string")
    .map((x) => x.trim())
    .filter((x) => x.length > 0 && x.length <= 255)
    .slice(0, 64);
}

export async function decryptBackupFile(
  rawText: string,
  passphrase: string
): Promise<SaveProfileInput[]> {
  let rawParsed: unknown;
  try {
    rawParsed = JSON.parse(rawText);
  } catch {
    throw new Error("INVALID_FILE");
  }
  if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
    throw new Error("INVALID_FILE");
  }
  const envelope = rawParsed as Partial<EncryptedVaultEnvelope>;

  if (
    envelope.format !== "gpclient-backup" ||
    (envelope.version !== 1 && envelope.version !== 2) ||
    (envelope.version === 2 && (envelope.kdf !== "pbkdf2-sha256" || typeof envelope.iter !== "number")) ||
    (envelope.kdf !== undefined && envelope.kdf !== "pbkdf2-sha256") ||
    typeof envelope.salt !== "string" ||
    typeof envelope.iv !== "string" ||
    typeof envelope.ct !== "string"
  ) {
    throw new Error("INVALID_FILE");
  }

  let iter = 600_000;
  if (envelope.iter !== undefined) {
    if (
      typeof envelope.iter !== "number" ||
      !Number.isSafeInteger(envelope.iter) ||
      envelope.iter < 50_000 ||
      envelope.iter > 1_000_000
    ) {
      throw new Error("INVALID_FILE");
    }
    iter = envelope.iter;
  }

  let saltBytes: Uint8Array<ArrayBuffer>;
  let ivBytes: Uint8Array<ArrayBuffer>;
  let ctBytes: Uint8Array<ArrayBuffer>;
  try {
    saltBytes = base64ToBytes(envelope.salt);
    ivBytes = base64ToBytes(envelope.iv);
    ctBytes = base64ToBytes(envelope.ct);
  } catch {
    throw new Error("INVALID_FILE");
  }
  if (saltBytes.length < 16 || saltBytes.length > 64 || ivBytes.length !== 12 || ctBytes.length < 16) {
    throw new Error("INVALID_FILE");
  }

  let plainBytes: ArrayBuffer;
  try {
    const key = await deriveVaultKey(passphrase, saltBytes, iter);
    const decryptParams: AesGcmParams =
      envelope.version === 2
        ? { name: "AES-GCM", iv: ivBytes, additionalData: buildVaultAad(2, "pbkdf2-sha256", iter) }
        : { name: "AES-GCM", iv: ivBytes };
    plainBytes = await crypto.subtle.decrypt(decryptParams, key, ctBytes);
  } catch {
    throw new Error("WRONG_PASSPHRASE");
  }

  let decodedPayload: unknown;
  try {
    decodedPayload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plainBytes));
  } catch {
    throw new Error("INVALID_FILE");
  }
  if (!decodedPayload || typeof decodedPayload !== "object" || Array.isArray(decodedPayload)) {
    throw new Error("INVALID_FILE");
  }
  const payload = decodedPayload as Partial<DecryptedBackupPayload>;
  if (!Array.isArray(payload.profiles)) {
    throw new Error("INVALID_FILE");
  }

  return payload.profiles
    .filter((p): p is BackupProfileItem => Boolean(p && typeof p === "object" && typeof p.server === "string" && p.server.trim().length > 0))
    .slice(0, 256)
    .map((p) => ({
      id: null,
      name: (typeof p.name === "string" && p.name.trim()) || p.server.trim(),
      server: p.server.trim(),
      protocol: VALID_PROTOCOLS.includes(p.protocol) ? p.protocol : "gp",
      useDirectGateway: Boolean(p.useDirectGateway),
      authGroup: typeof p.authGroup === "string" ? p.authGroup : "",
      username: typeof p.username === "string" ? p.username : "",
      password: typeof p.password === "string" ? p.password : "",
      environment: typeof p.environment === "string" ? p.environment.trim().toLowerCase() : "",
      serverCertPin: typeof p.serverCertPin === "string" ? p.serverCertPin : "",
      notes: typeof p.notes === "string" ? p.notes : "",
      customIncludeRoutes: sanitizeVaultList(p.customIncludeRoutes),
      customExcludeRoutes: sanitizeVaultList(p.customExcludeRoutes),
      customDns: sanitizeVaultList(p.customDns),
    }));
}
