import { describe, expect, it } from "vitest";
import {
  createNewVaultCryptoParams,
  createNewVaultCryptoParamsAsync,
  ENC_PATH_PREFIX,
  KDF_ITERATIONS,
  KDF_SALT_V2_PREFIX,
  LEGACY_KDF_ITERATIONS,
  parseKdfSalt,
  VaultCryptoSession,
  WrongPassphraseError
} from "./crypto";

describe("Zero-Knowledge E2EE VaultCryptoSession", () => {
  // Use reduced iterations in fast unit tests while also covering full 600k WebCrypto & 210k legacy compat
  const TEST_ITERS = 2_000;

  it("encrypts and decrypts blobs and hides filenames deterministically", () => {
    const params = createNewVaultCryptoParams("correct-horse-battery-staple", TEST_ITERS);
    const sessionA = params.session;
    const sessionB = new VaultCryptoSession("correct-horse-battery-staple", params.kdf_salt, TEST_ITERS);

    expect(sessionB.verifyKeyCheck(params.key_check)).toBe(true);

    const path = "Journal/2026/私人筆記.md";
    const pathIdA = sessionA.encryptPathId(path);
    const pathIdB = sessionB.encryptPathId(path);
    expect(pathIdA).toBe(pathIdB);
    expect(pathIdA.startsWith(ENC_PATH_PREFIX)).toBe(true);
    expect(pathIdA).toHaveLength(ENC_PATH_PREFIX.length + 64);
    expect(pathIdA).not.toContain("Journal");
    expect(pathIdA).not.toContain("私人");

    const plainBytes = new TextEncoder().encode("# Secret Note\nZero knowledge test!\n");
    const enc1 = sessionA.encryptBlob(plainBytes);
    const enc2 = sessionA.encryptBlob(plainBytes);

    // Random IV ensures encrypting the same plaintext twice produces different ciphertexts
    expect(enc1.cipherHash).not.toBe(enc2.cipherHash);
    expect(new TextDecoder().decode(sessionB.decryptBlob(enc1.cipherBytes))).toBe(
      "# Secret Note\nZero knowledge test!\n"
    );

    // Encrypted metadata roundtrip
    const encMeta = sessionA.encryptMeta({ p: path, h: "abcd1234" });
    expect(encMeta).not.toContain("Journal");
    expect(sessionB.decryptMeta(encMeta)).toEqual({ p: path, h: "abcd1234" });
  });

  it("immediately rejects wrong passphrase via key_check and tampered ciphertext", () => {
    const params = createNewVaultCryptoParams("my-strong-passphrase-1", TEST_ITERS);
    const wrong = new VaultCryptoSession("my-strong-passphrase-2", params.kdf_salt, TEST_ITERS);

    expect(wrong.verifyKeyCheck(params.key_check)).toBe(false);
    expect(() => wrong.assertKeyCheck(params.key_check)).toThrow(WrongPassphraseError);

    const plain = new TextEncoder().encode("confidential");
    const { cipherBytes } = params.session.encryptBlob(plain);
    expect(() => wrong.decryptBlob(cipherBytes)).toThrow(WrongPassphraseError);

    // Flip 1 bit in ciphertext -> GCM authentication tag must reject
    const tampered = new Uint8Array(cipherBytes);
    tampered[tampered.length - 1] ^= 0x01;
    expect(() => params.session.decryptBlob(tampered)).toThrow(WrongPassphraseError);
  });

  it("creates new vaults with OWASP 600,000 PBKDF2-SHA256 iterations asynchronously via WebCrypto", async () => {
    const params = await createNewVaultCryptoParamsAsync("my-very-strong-passphrase-2026");
    expect(params.kdf_salt.startsWith(`${KDF_SALT_V2_PREFIX}${KDF_ITERATIONS}:`)).toBe(true);
    expect(params.session.iterations).toBe(600_000);

    const unlocked = await VaultCryptoSession.create("my-very-strong-passphrase-2026", params.kdf_salt);
    expect(unlocked.iterations).toBe(600_000);
    expect(unlocked.verifyKeyCheck(params.key_check)).toBe(true);
    expect(unlocked.encryptPathId("Notes/hello.md")).toBe(params.session.encryptPathId("Notes/hello.md"));
  });

  it("remains bit-for-bit compatible with legacy v0.2.0 plain-base64 (210,000 iteration) salts and rejects weak v2 salts", async () => {
    const legacy = createNewVaultCryptoParams("legacy-vault-passphrase", LEGACY_KDF_ITERATIONS);
    expect(legacy.kdf_salt.startsWith(KDF_SALT_V2_PREFIX)).toBe(false);

    const unlockedAsync = await VaultCryptoSession.create("legacy-vault-passphrase", legacy.kdf_salt);
    expect(unlockedAsync.iterations).toBe(LEGACY_KDF_ITERATIONS);
    expect(unlockedAsync.keyCheckHex).toBe(legacy.key_check);

    const plain = new TextEncoder().encode("existing encrypted note");
    const { cipherBytes } = legacy.session.encryptBlob(plain);
    expect(new TextDecoder().decode(unlockedAsync.decryptBlob(cipherBytes))).toBe("existing encrypted note");

    // Reject a compromised server trying to downgrade v2 iterations below 600,000
    expect(() => parseKdfSalt(`${KDF_SALT_V2_PREFIX}1000:${legacy.kdf_salt}`)).toThrow(/Refusing weak KDF/i);
  });
});
