/**
 * Deterministic encryption for `provider_sub` at rest.
 *
 * Google subject identifiers are stored in `grants`, `sessions`, and `codes`
 * as primary/lookup keys. To avoid storing them in plaintext while preserving
 * equality lookups, values are encrypted with a deterministic AEAD token:
 * HKDF-SHA-256 derives separate AES-256-GCM and HMAC-SHA-256 keys from
 * `PROVIDER_SUB_SECRET`; the synthetic IV is the first 12 bytes of
 * HMAC-SHA-256(ivKey, plaintext); AES-GCM authenticates with AAD
 * `auth2c:provider-sub:v1`.
 *
 * Format: `ps1.<iv>.<ciphertext>` (base64url). Legacy plaintext rows (no
 * prefix) are returned unchanged so existing grants/sessions survive rollout.
 */
import { base64url, base64urlDecode, utf8 } from "@auth2c/protocol";

const PREFIX = "ps1.";
const SALT = utf8("auth2c:provider-sub:salt:v1");
const INFO = utf8("auth2c:provider-sub:v1");
const ENC_INFO = utf8("enc");
const IV_INFO = utf8("iv");
const IV_BYTES = 12;
const MIN_SECRET_BYTES = 32;

function buf(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource;
}

/** Validate the minimum key length for `PROVIDER_SUB_SECRET`. */
export function validateProviderSubSecret(secret: string): void {
  if (utf8(secret).byteLength < MIN_SECRET_BYTES) {
    throw new Error(`PROVIDER_SUB_SECRET must be at least ${MIN_SECRET_BYTES} bytes`);
  }
}

async function deriveKeys(secret: string): Promise<{ encKey: CryptoKey; ivKey: CryptoKey }> {
  const master = await crypto.subtle.importKey("raw", buf(utf8(secret)), "HKDF", false, ["deriveBits"]);
  const [encBits, ivBits] = await Promise.all([
    crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: buf(SALT), info: buf(ENC_INFO) }, master, 256),
    crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: buf(SALT), info: buf(IV_INFO) }, master, 256),
  ]);
  const [encKey, ivKey] = await Promise.all([
    crypto.subtle.importKey("raw", encBits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]),
    crypto.subtle.importKey("raw", ivBits, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
  ]);
  return { encKey, ivKey };
}

/** Deterministically encrypt a raw Google subject into a lookup-safe token. */
export async function encryptProviderSub(raw: string, secret: string): Promise<string> {
  validateProviderSubSecret(secret);
  const { encKey, ivKey } = await deriveKeys(secret);
  const mac = await crypto.subtle.sign("HMAC", ivKey, buf(utf8(raw)));
  const iv = new Uint8Array(mac).slice(0, IV_BYTES);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: buf(iv), additionalData: buf(INFO) },
    encKey,
    buf(utf8(raw)),
  );
  return `${PREFIX}${base64url(iv)}.${base64url(ciphertext)}`;
}

/** Decrypt a stored provider_sub token; legacy plaintext values pass through. */
export async function decryptProviderSub(stored: string, secret: string | null): Promise<string> {
  if (!stored.startsWith(PREFIX)) return stored;
  if (!secret) throw new Error("Encrypted provider_sub requires PROVIDER_SUB_SECRET");
  validateProviderSubSecret(secret);

  const parts = stored.slice(PREFIX.length).split(".");
  if (parts.length !== 2) throw new Error("Malformed encrypted provider_sub");
  const [ivB64, ciphertextB64] = parts;
  const iv = base64urlDecode(ivB64);
  if (iv.byteLength !== IV_BYTES) throw new Error("Malformed encrypted provider_sub");

  const { encKey } = await deriveKeys(secret);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: buf(iv), additionalData: buf(INFO) },
    encKey,
    buf(base64urlDecode(ciphertextB64)),
  );
  return new TextDecoder().decode(plaintext);
}

/**
 * All DB forms that may identify the same provider subject during rollout:
 * the stored value, the decrypted raw value, and the encrypted token.
 */
export async function providerSubAliases(stored: string, secret: string | null): Promise<string[]> {
  const raw = await decryptProviderSub(stored, secret);
  const aliases = new Set<string>([stored, raw]);
  if (secret) aliases.add(await encryptProviderSub(raw, secret));
  return [...aliases];
}
