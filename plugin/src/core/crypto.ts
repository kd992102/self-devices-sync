import { gcm } from "@noble/ciphers/aes.js";
import { randomBytes } from "@noble/ciphers/utils.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { pbkdf2, pbkdf2Async } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { normalizePath } from "./filter";

/** OWASP 2023+ recommended minimum iterations for PBKDF2-HMAC-SHA256 */
export const KDF_ITERATIONS = 600_000;
/** Legacy iteration count used for v0.2.0 vaults whose kdf_salt is plain base64 */
export const LEGACY_KDF_ITERATIONS = 210_000;
export const MIN_KDF_ITERATIONS = 210_000;
export const MIN_V2_KDF_ITERATIONS = 600_000;
export const KDF_SALT_V2_PREFIX = "v2:pbkdf2-sha256:";

export const BLOB_FORMAT_VERSION = 1;
export const ENC_PATH_PREFIX = "enc:";

const IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
/** Per-blob ciphertext framing overhead: 1-byte version + 12-byte IV + 16-byte AES-GCM tag */
export const BLOB_OVERHEAD_BYTES = 1 + IV_BYTES + GCM_TAG_BYTES;
const KEY_CHECK_INPUT = utf8ToBytes("self-devices-sync-key-check-v1");
const INFO_CONTENT = utf8ToBytes("self-devices-sync/content/v1");
const INFO_PATH = utf8ToBytes("self-devices-sync/path/v1");
const INFO_META = utf8ToBytes("self-devices-sync/meta/v1");
const INFO_CHECK = utf8ToBytes("self-devices-sync/check/v1");

export class WrongPassphraseError extends Error {
  constructor(message = "Incorrect encryption passphrase for this vault. Sync aborted to protect your notes.") {
    super(message);
    this.name = "WrongPassphraseError";
  }
}

export interface EncryptedFileMeta {
  /** Original normalized vault-relative file path */
  p: string;
  /** Plaintext SHA-256 hex digest (empty string for delete tombstones) */
  h: string;
}

export interface EncryptedBlobResult {
  cipherBytes: Uint8Array;
  cipherHash: string;
}

export interface NewVaultCryptoParams {
  encryption_mode: "aes-256-gcm";
  kdf_salt: string;
  key_check: string;
  session: VaultCryptoSession;
}

export interface ParsedKdfSalt {
  saltBytes: Uint8Array;
  iterations: number;
  version: 1 | 2;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function constantTimeEqualStrings(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function formatV2KdfSalt(saltBytes: Uint8Array, iterations = KDF_ITERATIONS): string {
  return `${KDF_SALT_V2_PREFIX}${iterations}:${bytesToBase64(saltBytes)}`;
}

/**
 * Parses either a versioned v2 salt ("v2:pbkdf2-sha256:<iters>:<base64>") or a legacy v0.2.0
 * plain base64 salt (defaulting to 210,000 iterations for seamless backward compatibility).
 * Enforces a client-side minimum iteration floor so a malicious server cannot weaken KDF work.
 */
export function parseKdfSalt(
  rawKdfSalt: string,
  overrideIterations?: number,
  enforceMinIterations = true
): ParsedKdfSalt {
  const trimmed = rawKdfSalt.trim();
  if (trimmed.startsWith(KDF_SALT_V2_PREFIX)) {
    const rest = trimmed.slice(KDF_SALT_V2_PREFIX.length);
    const sep = rest.indexOf(":");
    if (sep <= 0) {
      throw new Error("Invalid v2 kdf_salt format");
    }
    const itersStr = rest.slice(0, sep);
    const saltB64 = rest.slice(sep + 1);
    if (!/^\d+$/.test(itersStr)) {
      throw new Error("Invalid v2 kdf_salt iteration count");
    }
    const parsedIters = Number(itersStr);
    if (enforceMinIterations && (!Number.isSafeInteger(parsedIters) || parsedIters < MIN_V2_KDF_ITERATIONS)) {
      throw new Error(
        `Refusing weak KDF iteration count (${parsedIters}); minimum for v2 vaults is ${MIN_V2_KDF_ITERATIONS}`
      );
    }
    const saltBytes = base64ToBytes(saltB64);
    if (saltBytes.length < 16) {
      throw new Error("Invalid vault kdf_salt (expected at least 16 bytes)");
    }
    return { saltBytes, iterations: parsedIters, version: 2 };
  }

  const saltBytes = base64ToBytes(trimmed);
  if (saltBytes.length < 16) {
    throw new Error("Invalid vault kdf_salt (expected at least 16 bytes)");
  }
  const iters = overrideIterations ?? LEGACY_KDF_ITERATIONS;
  if (enforceMinIterations && iters < MIN_KDF_ITERATIONS) {
    throw new Error(`Refusing weak KDF iteration count (${iters}); minimum is ${MIN_KDF_ITERATIONS}`);
  }
  return { saltBytes, iterations: iters, version: 1 };
}

async function deriveMasterKeyAsync(
  passphrase: string,
  saltBytes: Uint8Array,
  iterations: number
): Promise<Uint8Array> {
  const passBytes = utf8ToBytes(passphrase);
  if (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.subtle?.importKey === "function" &&
    typeof globalThis.crypto.subtle?.deriveBits === "function"
  ) {
    try {
      const passCopy = new Uint8Array(passBytes.byteLength);
      passCopy.set(passBytes);
      const saltCopy = new Uint8Array(saltBytes.byteLength);
      saltCopy.set(saltBytes);
      const baseKey = await globalThis.crypto.subtle.importKey(
        "raw",
        passCopy.buffer,
        { name: "PBKDF2" },
        false,
        ["deriveBits"]
      );
      const bits = await globalThis.crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          hash: "SHA-256",
          salt: saltCopy.buffer,
          iterations
        },
        baseKey,
        256
      );
      return new Uint8Array(bits);
    } catch {
      // Fall back to async pure-JS PBKDF2 below if WebCrypto rejects in restricted WebViews.
    }
  }
  return pbkdf2Async(sha256, passBytes, saltBytes, {
    c: iterations,
    dkLen: 32,
    asyncTick: 10
  });
}

/**
 * Zero-knowledge client-side cryptography session for a single vault.
 * Keys are derived exclusively on the client from (passphrase, kdfSalt) and never sent to the server.
 *
 * - File bytes: AES-256-GCM with random 96-bit IV per upload: [0x01][12B IV][ciphertext + 16B tag]
 * - File paths on server: opaque deterministic HMAC-SHA256 ("enc:<64-hex>")
 * - Encrypted metadata (enc_meta): AES-256-GCM encrypted JSON {"p": realPath, "h": plaintextSha256}
 */
export class VaultCryptoSession {
  public readonly kdfSalt: string;
  public readonly iterations: number;
  public readonly keyCheckHex: string;

  private readonly contentKey: Uint8Array;
  private readonly pathKey: Uint8Array;
  private readonly metaKey: Uint8Array;

  constructor(
    passphrase: string,
    kdfSalt: string,
    iterations?: number,
    preDerived?: { masterKey: Uint8Array; saltBytes: Uint8Array; iterations: number }
  ) {
    if (!passphrase || passphrase.length < 1) {
      throw new WrongPassphraseError("Encryption passphrase is required for this vault.");
    }

    let saltBytes: Uint8Array;
    let effectiveIters: number;
    let masterKey: Uint8Array;

    if (preDerived) {
      saltBytes = preDerived.saltBytes;
      effectiveIters = preDerived.iterations;
      masterKey = preDerived.masterKey;
    } else {
      const parsed = parseKdfSalt(kdfSalt, iterations, iterations === undefined);
      saltBytes = parsed.saltBytes;
      effectiveIters = parsed.iterations;
      masterKey = pbkdf2(sha256, utf8ToBytes(passphrase), saltBytes, {
        c: effectiveIters,
        dkLen: 32
      });
    }

    this.kdfSalt = kdfSalt;
    this.iterations = effectiveIters;
    this.contentKey = hkdf(sha256, masterKey, saltBytes, INFO_CONTENT, 32);
    this.pathKey = hkdf(sha256, masterKey, saltBytes, INFO_PATH, 32);
    this.metaKey = hkdf(sha256, masterKey, saltBytes, INFO_META, 32);
    const checkKey = hkdf(sha256, masterKey, saltBytes, INFO_CHECK, 32);
    this.keyCheckHex = bytesToHex(hmac(sha256, checkKey, KEY_CHECK_INPUT));
  }

  /**
   * Preferred async factory: uses native WebCrypto PBKDF2 off the JS main thread (with
   * yielding pure-JS fallback) so 600,000 iterations never freeze mobile UI.
   */
  static async create(
    passphrase: string,
    kdfSalt: string,
    overrideIterations?: number
  ): Promise<VaultCryptoSession> {
    if (!passphrase || passphrase.length < 1) {
      throw new WrongPassphraseError("Encryption passphrase is required for this vault.");
    }
    const parsed = parseKdfSalt(kdfSalt, overrideIterations, overrideIterations === undefined);
    const masterKey = await deriveMasterKeyAsync(passphrase, parsed.saltBytes, parsed.iterations);
    return new VaultCryptoSession(passphrase, kdfSalt, parsed.iterations, {
      masterKey,
      saltBytes: parsed.saltBytes,
      iterations: parsed.iterations
    });
  }

  verifyKeyCheck(expectedHex: string): boolean {
    if (!expectedHex) return false;
    return constantTimeEqualStrings(this.keyCheckHex, expectedHex.toLowerCase().trim());
  }

  assertKeyCheck(expectedHex: string): void {
    if (!this.verifyKeyCheck(expectedHex)) {
      throw new WrongPassphraseError();
    }
  }

  encryptPathId(plainPath: string): string {
    const norm = normalizePath(plainPath);
    const digest = hmac(sha256, this.pathKey, utf8ToBytes(norm));
    return ENC_PATH_PREFIX + bytesToHex(digest);
  }

  encryptMeta(meta: EncryptedFileMeta): string {
    const iv = randomBytes(IV_BYTES);
    const plain = utf8ToBytes(JSON.stringify({ p: normalizePath(meta.p), h: meta.h }));
    const sealed = gcm(this.metaKey, iv).encrypt(plain);
    const framed = new Uint8Array(1 + IV_BYTES + sealed.byteLength);
    framed[0] = BLOB_FORMAT_VERSION;
    framed.set(iv, 1);
    framed.set(sealed, 1 + IV_BYTES);
    return bytesToBase64(framed);
  }

  decryptMeta(encMetaB64: string): EncryptedFileMeta {
    const framed = base64ToBytes(encMetaB64);
    if (framed.byteLength < 1 + IV_BYTES + 16 || framed[0] !== BLOB_FORMAT_VERSION) {
      throw new Error("Unsupported or corrupted encrypted metadata format");
    }
    const iv = framed.subarray(1, 1 + IV_BYTES);
    const sealed = framed.subarray(1 + IV_BYTES);
    let plain: Uint8Array;
    try {
      plain = gcm(this.metaKey, iv).decrypt(sealed);
    } catch {
      throw new WrongPassphraseError("Failed to decrypt file metadata (wrong passphrase or corrupted data).");
    }
    const parsed = JSON.parse(new TextDecoder("utf-8").decode(plain)) as Partial<EncryptedFileMeta>;
    if (typeof parsed.p !== "string" || !parsed.p) {
      throw new Error("Decrypted metadata missing file path");
    }
    return {
      p: normalizePath(parsed.p),
      h: typeof parsed.h === "string" ? parsed.h : ""
    };
  }

  encryptBlob(plainBytes: Uint8Array): EncryptedBlobResult {
    const iv = randomBytes(IV_BYTES);
    const sealed = gcm(this.contentKey, iv).encrypt(plainBytes);
    const cipherBytes = new Uint8Array(1 + IV_BYTES + sealed.byteLength);
    cipherBytes[0] = BLOB_FORMAT_VERSION;
    cipherBytes.set(iv, 1);
    cipherBytes.set(sealed, 1 + IV_BYTES);
    const cipherHash = bytesToHex(sha256(cipherBytes));
    return { cipherBytes, cipherHash };
  }

  decryptBlob(cipherBytes: Uint8Array): Uint8Array {
    if (cipherBytes.byteLength < 1 + IV_BYTES + 16 || cipherBytes[0] !== BLOB_FORMAT_VERSION) {
      throw new Error("Unsupported or corrupted encrypted blob format");
    }
    const iv = cipherBytes.subarray(1, 1 + IV_BYTES);
    const sealed = cipherBytes.subarray(1 + IV_BYTES);
    try {
      return gcm(this.contentKey, iv).decrypt(sealed);
    } catch {
      throw new WrongPassphraseError("Failed to decrypt file content (wrong passphrase or tampered ciphertext).");
    }
  }
}

export async function createNewVaultCryptoParamsAsync(
  passphrase: string,
  iterations = KDF_ITERATIONS
): Promise<NewVaultCryptoParams> {
  if (!passphrase || passphrase.length < 8) {
    throw new Error("Encryption passphrase must be at least 8 characters long.");
  }
  const saltBytes = randomBytes(32);
  const kdfSalt = formatV2KdfSalt(saltBytes, iterations);
  const session = await VaultCryptoSession.create(passphrase, kdfSalt, iterations === KDF_ITERATIONS ? undefined : iterations);
  return {
    encryption_mode: "aes-256-gcm",
    kdf_salt: kdfSalt,
    key_check: session.keyCheckHex,
    session
  };
}

export function createNewVaultCryptoParams(
  passphrase: string,
  iterations = LEGACY_KDF_ITERATIONS
): NewVaultCryptoParams {
  if (!passphrase || passphrase.length < 8) {
    throw new Error("Encryption passphrase must be at least 8 characters long.");
  }
  const saltBytes = randomBytes(32);
  const kdfSalt =
    iterations >= MIN_V2_KDF_ITERATIONS ? formatV2KdfSalt(saltBytes, iterations) : bytesToBase64(saltBytes);
  const session = new VaultCryptoSession(passphrase, kdfSalt, iterations);
  return {
    encryption_mode: "aes-256-gcm",
    kdf_salt: kdfSalt,
    key_check: session.keyCheckHex,
    session
  };
}
