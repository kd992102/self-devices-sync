import { gcm } from "@noble/ciphers/aes.js";
import { randomBytes } from "@noble/ciphers/utils.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { normalizePath } from "./filter";

export const KDF_ITERATIONS = 210_000;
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
  public readonly keyCheckHex: string;

  private readonly contentKey: Uint8Array;
  private readonly pathKey: Uint8Array;
  private readonly metaKey: Uint8Array;

  constructor(passphrase: string, kdfSaltBase64: string, iterations = KDF_ITERATIONS) {
    if (!passphrase || passphrase.length < 1) {
      throw new WrongPassphraseError("Encryption passphrase is required for this vault.");
    }
    const saltBytes = base64ToBytes(kdfSaltBase64);
    if (saltBytes.length < 16) {
      throw new Error("Invalid vault kdf_salt (expected at least 16 bytes)");
    }

    const masterKey = pbkdf2(sha256, utf8ToBytes(passphrase), saltBytes, {
      c: iterations,
      dkLen: 32
    });

    this.kdfSalt = kdfSaltBase64;
    this.contentKey = hkdf(sha256, masterKey, saltBytes, INFO_CONTENT, 32);
    this.pathKey = hkdf(sha256, masterKey, saltBytes, INFO_PATH, 32);
    this.metaKey = hkdf(sha256, masterKey, saltBytes, INFO_META, 32);
    const checkKey = hkdf(sha256, masterKey, saltBytes, INFO_CHECK, 32);
    this.keyCheckHex = bytesToHex(hmac(sha256, checkKey, KEY_CHECK_INPUT));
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

export function createNewVaultCryptoParams(passphrase: string, iterations = KDF_ITERATIONS): NewVaultCryptoParams {
  if (!passphrase || passphrase.length < 8) {
    throw new Error("Encryption passphrase must be at least 8 characters long.");
  }
  const saltBytes = randomBytes(32);
  const kdfSalt = bytesToBase64(saltBytes);
  const session = new VaultCryptoSession(passphrase, kdfSalt, iterations);
  return {
    encryption_mode: "aes-256-gcm",
    kdf_salt: kdfSalt,
    key_check: session.keyCheckHex,
    session
  };
}
