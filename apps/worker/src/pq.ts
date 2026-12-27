/**
 * Post-quantum primitives for Auth2C.
 *
 * Workers Web Crypto exposes ML-DSA (signatures) and ML-KEM (key encapsulation)
 * behind the `webcrypto_modern_algorithms` compatibility flag. The pinned
 * @cloudflare/workers-types do not describe those algorithms yet, so the narrow
 * surface used here is declared locally.
 *
 * Tokens are dual-signed: ES256 for relying parties on today's JOSE stack, plus
 * ML-DSA-65 (RFC 9964) for post-quantum verification. The stored profile on an
 * authorization-code row is encrypted with a hybrid ML-KEM-768 + AES-256-GCM
 * envelope (HKDF-SHA-256 key derivation, random salt and IV, AAD binding).
 */
import type { JWK } from "jose";
import { base64url, base64urlDecode, utf8 } from "@auth2c/protocol";

/** Active ES256 signing algorithm and default key id. */
export const ES256_ALG = "ES256";
export const ES256_KID = "auth2c-v1";
/** Post-quantum JWS signature algorithm (RFC 9964). */
export const PQ_SIGN_ALG = "ML-DSA-65";
/** Key id published for the ML-DSA-65 signing key. */
export const PQ_SIGN_KID = "auth2c-pq-v1";
/** Key encapsulation mechanism for the profile-at-rest envelope. */
export const PQ_KEM_ALG = "ML-KEM-768";

const PROFILE_PREFIX = "pq1.";
const PROFILE_INFO = utf8("auth2c:profile:v1");
const SALT_BYTES = 16;
const IV_BYTES = 12;
const SHARED_KEY_BYTES = 32;

/** AKP JWK shape for ML-DSA / ML-KEM (RFC 9964 / AKP draft). */
export interface AkpJwk extends JWK {
  kty: "AKP";
  alg: string;
  pub: string;
  priv?: string;
}

/** Runtime guard for AKP JWKs carrying the expected algorithm and key material. */
export function isAkpJwk(jwk: JWK, alg: string, requirePrivate: boolean): jwk is AkpJwk {
  if (jwk.kty !== "AKP" || jwk.alg !== alg) return false;
  if (typeof jwk.pub !== "string" || jwk.pub.length === 0) return false;
  if (requirePrivate && (typeof jwk.priv !== "string" || jwk.priv.length === 0)) return false;
  return true;
}

/** Strip private material before publishing a JWK in the public JWKS. */
export function toPublicAkpJwk(jwk: AkpJwk): AkpJwk {
  return { kty: "AKP", alg: jwk.alg, pub: jwk.pub };
}

/** Public EC P-256 JWK shape published in the JWKS. */
export interface EcPublicJwk extends JWK {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

/** Project an EC P-256 JWK down to its public coordinates and key id. */
export function toPublicEcJwk(jwk: JWK, kid: string): EcPublicJwk {
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new Error("Invalid EC P-256 public JWK");
  }
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, kid };
}

interface EncapsulateBitsResult {
  sharedKey: ArrayBuffer;
  ciphertext: ArrayBuffer;
}

interface ModernSubtleCrypto {
  importKey(
    format: "jwk",
    keyData: Record<string, unknown>,
    algorithm: { name: string },
    extractable: boolean,
    keyUsages: string[],
  ): Promise<CryptoKey>;
  encapsulateBits(algorithm: { name: string }, key: CryptoKey): Promise<EncapsulateBitsResult>;
  decapsulateBits(algorithm: { name: string }, key: CryptoKey, ciphertext: BufferSource): Promise<ArrayBuffer>;
}

// @cloudflare/workers-types does not yet declare ML-KEM; the runtime supports it
// behind the webcrypto_modern_algorithms compatibility flag.
const modernSubtle = crypto.subtle as unknown as ModernSubtleCrypto;

/** Narrow a Uint8Array to BufferSource (mirrors packages/protocol). */
function buf(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource;
}

async function importKemPublicKey(jwk: AkpJwk): Promise<CryptoKey> {
  return modernSubtle.importKey("jwk", { kty: "AKP", alg: PQ_KEM_ALG, pub: jwk.pub }, { name: PQ_KEM_ALG }, false, [
    "encapsulateBits",
  ]);
}

async function importKemPrivateKey(jwk: AkpJwk): Promise<CryptoKey> {
  if (!jwk.priv) throw new Error("PQ_KEM_PRIVATE_JWK is missing private material");
  return modernSubtle.importKey(
    "jwk",
    { kty: "AKP", alg: PQ_KEM_ALG, pub: jwk.pub, priv: jwk.priv },
    { name: PQ_KEM_ALG },
    false,
    ["decapsulateBits"],
  );
}

/** Derive an AES-256-GCM key from the ML-KEM shared secret via HKDF-SHA-256. */
async function deriveProfileKey(sharedSecret: ArrayBuffer, salt: Uint8Array): Promise<CryptoKey> {
  const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: buf(salt), info: buf(PROFILE_INFO) },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Encrypt a profile JSON string with a fresh ML-KEM-768 encapsulation and
 * AES-256-GCM. Format: `pq1.<kemCiphertext>.<salt>.<iv>.<aesCiphertext>`.
 */
export async function encryptProfileAtRest(profileJson: string, kemJwk: AkpJwk): Promise<string> {
  const publicKey = await importKemPublicKey(kemJwk);
  const { sharedKey, ciphertext } = await modernSubtle.encapsulateBits({ name: PQ_KEM_ALG }, publicKey);
  if (sharedKey.byteLength !== SHARED_KEY_BYTES) throw new Error("Unexpected ML-KEM shared secret length");

  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const aesKey = await deriveProfileKey(sharedKey, salt);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: buf(iv), additionalData: buf(PROFILE_INFO) },
    aesKey,
    buf(utf8(profileJson)),
  );

  return [PROFILE_PREFIX + base64url(ciphertext), base64url(salt), base64url(iv), base64url(encrypted)].join(".");
}

/**
 * Decrypt a stored profile. Rows written before PQ encryption (plain JSON) are
 * returned unchanged so an in-flight code survives the rollout.
 */
export async function decryptProfileAtRest(stored: string, kemJwk: AkpJwk | null): Promise<string> {
  if (!stored.startsWith(PROFILE_PREFIX)) return stored;
  if (!kemJwk) throw new Error("Encrypted profile requires PQ_KEM_PRIVATE_JWK");

  const parts = stored.slice(PROFILE_PREFIX.length).split(".");
  if (parts.length !== 4) throw new Error("Malformed encrypted profile");
  const [encapsulated, saltB64, ivB64, ciphertextB64] = parts;
  const salt = base64urlDecode(saltB64);
  const iv = base64urlDecode(ivB64);
  if (salt.byteLength !== SALT_BYTES || iv.byteLength !== IV_BYTES) {
    throw new Error("Malformed encrypted profile");
  }

  const privateKey = await importKemPrivateKey(kemJwk);
  const sharedKey = await modernSubtle.decapsulateBits(
    { name: PQ_KEM_ALG },
    privateKey,
    buf(base64urlDecode(encapsulated)),
  );
  if (sharedKey.byteLength !== SHARED_KEY_BYTES) throw new Error("Unexpected ML-KEM shared secret length");

  const aesKey = await deriveProfileKey(sharedKey, salt);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: buf(iv), additionalData: buf(PROFILE_INFO) },
    aesKey,
    buf(base64urlDecode(ciphertextB64)),
  );
  return new TextDecoder().decode(plaintext);
}
