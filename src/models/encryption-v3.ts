/**
 * Versioned AES-GCM envelope for the opt-in OTP encryption migration.
 *
 * This module deliberately does not replace Encryption (the legacy CryptoJS
 * reader/writer). Callers must migrate records explicitly and only after
 * verifying a successful decrypt. Never discard the legacy ciphertext until
 * the migrated record has been persisted and read back successfully.
 */
const ENVELOPE_PREFIX = "authenticator:v3";
const PBKDF2_ITERATIONS = 310_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BITS = 128;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid AES-GCM envelope encoding");
  }
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveKey(password: string, salt: Uint8Array): Promise<CryptoKey> {
  if (!password) {
    throw new Error("A non-empty encryption password is required");
  }
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export class VersionedAesGcm {
  static isEnvelope(value: string): boolean {
    return typeof value === "string" && value.startsWith(ENVELOPE_PREFIX + ".");
  }

  static async encrypt(plaintext: string, password: string): Promise<string> {
    if (typeof plaintext !== "string") {
      throw new Error("Plaintext must be a string");
    }
    const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const key = await deriveKey(password, salt);
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, tagLength: TAG_BITS },
      key,
      encoder.encode(plaintext)
    );
    return [
      ENVELOPE_PREFIX,
      String(PBKDF2_ITERATIONS),
      bytesToBase64Url(salt),
      bytesToBase64Url(iv),
      bytesToBase64Url(new Uint8Array(ciphertext)),
    ].join(".");
  }

  static async decrypt(envelope: string, password: string): Promise<string> {
    if (!VersionedAesGcm.isEnvelope(envelope)) {
      throw new Error("Unsupported encryption envelope version");
    }
    const parts = envelope.split(".");
    if (parts.length !== 5 || parts[0] !== ENVELOPE_PREFIX) {
      throw new Error("Malformed AES-GCM envelope");
    }
    const iterations = Number(parts[1]);
    // Do not allow attacker-controlled work factors or resource exhaustion.
    if (iterations !== PBKDF2_ITERATIONS) {
      throw new Error("Unsupported AES-GCM key derivation parameters");
    }
    const salt = base64UrlToBytes(parts[2]);
    const iv = base64UrlToBytes(parts[3]);
    const ciphertext = base64UrlToBytes(parts[4]);
    if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || ciphertext.length < 16) {
      throw new Error("Malformed AES-GCM envelope");
    }
    const key = await deriveKey(password, salt);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, tagLength: TAG_BITS },
      key,
      ciphertext
    );
    return decoder.decode(plaintext);
  }
}
