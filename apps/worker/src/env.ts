/**
 * Worker environment binding and startup validation.
 *
 * `Env` is the Cloudflare Worker environment: bindings declared in
 * `wrangler.jsonc`. `validateEnv` parses and validates the bindings once per
 * request composition so route handlers receive a fully-typed, trusted config.
 */
import type { JWK } from "jose";
import { ES256_ALG, ES256_KID, isAkpJwk, PQ_KEM_ALG, PQ_SIGN_ALG, PQ_SIGN_KID, type AkpJwk } from "./pq.js";
import { validateProviderSubSecret } from "./provider-sub.js";

export interface Env {
  DB: D1Database;
  PUBLIC_URL: string;
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
  PAIRWISE_SECRET: string;
  PRIVATE_JWK: string;
  PUBLIC_JWK: string;
  /** ML-DSA-65 signing key pair (optional: enables PQ token issuance). */
  PQ_PRIVATE_JWK?: string;
  PQ_PUBLIC_JWK?: string;
  /** ML-KEM-768 private JWK (optional: enables profile-at-rest encryption). */
  PQ_KEM_PRIVATE_JWK?: string;
  /** JSON array of retired public signing JWKs kept in JWKS during rotation. */
  PREVIOUS_PUBLIC_JWKS?: string;
  /** Secret enabling deterministic encryption of provider_sub at rest. */
  PROVIDER_SUB_SECRET?: string;
}

/** A retired public signing key retained for verification during rotation. */
export interface RetiredPublicJwk {
  kid: string;
  alg: "ES256" | "ML-DSA-65";
  jwk: JWK;
}

/** Validated, derived runtime configuration. */
export interface AppConfig {
  db: D1Database;
  /** Canonical PUBLIC_URL with no trailing slash. */
  publicUrl: string;
  /** Normalized origin of PUBLIC_URL (the account-management origin). */
  accountOrigin: string;
  googleClientId: string;
  googleClientSecret: string;
  pairwiseSecret: string;
  privateJwk: JWK;
  publicJwk: JWK;
  /** Active ES256 signing key id. */
  es256Kid: string;
  /** ML-DSA-65 signing keys, or null when PQ issuance is not configured. */
  pqPrivateJwk: AkpJwk | null;
  pqPublicJwk: AkpJwk | null;
  /** Active ML-DSA-65 signing key id, or null when PQ issuance is disabled. */
  pqSignKid: string | null;
  /** Retired public signing keys still accepted and published during rotation. */
  retiredPublicJwks: RetiredPublicJwk[];
  /** ML-KEM-768 private key, or null when profile encryption is not configured. */
  pqKemPrivateJwk: AkpJwk | null;
  /** Secret for provider_sub encryption at rest, or null when disabled. */
  providerSubSecret: string | null;
}

function requireString(env: Record<string, unknown>, key: string): string {
  const v = env[key];
  if (typeof v !== "string" || v.length === 0) {
    throw new Error(`Missing required binding: ${key}`);
  }
  return v;
}

function optionalString(env: Record<string, unknown>, key: string): string | null {
  const v = env[key];
  if (v === undefined || v === "") return null;
  if (typeof v !== "string") throw new Error(`${key} must be a string`);
  return v;
}

function resolveKeyId(privateJwk: JWK, publicJwk: JWK, defaultKid: string, label: string): string {
  const privKid = typeof privateJwk.kid === "string" && privateJwk.kid ? privateJwk.kid : null;
  const pubKid = typeof publicJwk.kid === "string" && publicJwk.kid ? publicJwk.kid : null;
  if (privKid && pubKid && privKid !== pubKid) {
    throw new Error(`${label} private/public JWK kid mismatch`);
  }
  return pubKid ?? privKid ?? defaultKid;
}

function parseRetiredPublicJwks(raw: string | null, activeKids: Set<string>): RetiredPublicJwk[] {
  if (raw === null) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("PREVIOUS_PUBLIC_JWKS must be valid JSON");
  }
  if (!Array.isArray(parsed)) throw new Error("PREVIOUS_PUBLIC_JWKS must be a JSON array");
  if (parsed.length > 8) throw new Error("PREVIOUS_PUBLIC_JWKS supports at most 8 keys");

  const seen = new Set(activeKids);
  const retired: RetiredPublicJwk[] = [];
  for (const entry of parsed) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new Error("PREVIOUS_PUBLIC_JWKS entries must be JWK objects");
    }
    const jwk = entry as JWK;
    if (typeof jwk.kid !== "string" || jwk.kid.length === 0) {
      throw new Error("PREVIOUS_PUBLIC_JWKS entries require a non-empty kid");
    }
    if (seen.has(jwk.kid)) throw new Error(`Duplicate or active kid in PREVIOUS_PUBLIC_JWKS: ${jwk.kid}`);
    seen.add(jwk.kid);
    if (("d" in jwk && jwk.d !== undefined) || ("priv" in jwk && jwk.priv !== undefined)) {
      throw new Error("PREVIOUS_PUBLIC_JWKS must contain public keys only");
    }
    if (jwk.kty === "EC") {
      if (jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
        throw new Error("PREVIOUS_PUBLIC_JWKS EC entries must be P-256 public JWKs");
      }
      if (jwk.alg !== undefined && jwk.alg !== ES256_ALG) {
        throw new Error("PREVIOUS_PUBLIC_JWKS EC entries must use alg ES256");
      }
      retired.push({
        kid: jwk.kid,
        alg: ES256_ALG,
        jwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
      });
    } else if (jwk.kty === "AKP") {
      if (jwk.alg !== PQ_SIGN_ALG || typeof jwk.pub !== "string" || jwk.pub.length === 0) {
        throw new Error("PREVIOUS_PUBLIC_JWKS AKP entries must be ML-DSA-65 public JWKs");
      }
      retired.push({
        kid: jwk.kid,
        alg: PQ_SIGN_ALG,
        jwk: { kty: "AKP", alg: PQ_SIGN_ALG, pub: jwk.pub },
      });
    } else {
      throw new Error("PREVIOUS_PUBLIC_JWKS entries must be ES256 or ML-DSA-65 public JWKs");
    }
  }
  return retired;
}

function parseJwk(raw: string, label: string): JWK {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`${label} must be valid JSON`);
  }
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error(`${label} must be a JSON object`);
  }
  return parsed as JWK;
}

/** Derive the origin (scheme://host[:port]) from a URL string. */
export function originOf(url: string): string {
  return new URL(url).origin;
}

/**
 * Validate the raw Worker environment and produce a trusted {@link AppConfig}.
 * Throws on any missing/malformed binding; the caller maps that to a 500.
 */
export function validateEnv(env: Env): AppConfig {
  const publicUrl = requireString(env as unknown as Record<string, unknown>, "PUBLIC_URL").replace(/\/$/, "");
  let publicUrlOrigin: string;
  try {
    publicUrlOrigin = originOf(publicUrl);
  } catch {
    throw new Error("PUBLIC_URL is not a valid URL");
  }

  const googleClientId = requireString(env as unknown as Record<string, unknown>, "GOOGLE_CLIENT_ID");
  const googleClientSecret = requireString(env as unknown as Record<string, unknown>, "GOOGLE_CLIENT_SECRET");
  const pairwiseSecret = requireString(env as unknown as Record<string, unknown>, "PAIRWISE_SECRET");
  const privateJwkStr = requireString(env as unknown as Record<string, unknown>, "PRIVATE_JWK");
  const publicJwkStr = requireString(env as unknown as Record<string, unknown>, "PUBLIC_JWK");

  const privateJwk = parseJwk(privateJwkStr, "PRIVATE_JWK");
  const publicJwk = parseJwk(publicJwkStr, "PUBLIC_JWK");
  if (privateJwk.kty !== "EC" || publicJwk.kty !== "EC") {
    throw new Error("PRIVATE_JWK / PUBLIC_JWK must be EC JWKs");
  }
  if (privateJwk.crv !== "P-256" || publicJwk.crv !== "P-256") {
    throw new Error("PRIVATE_JWK / PUBLIC_JWK must use P-256");
  }
  if (typeof privateJwk.x !== "string" || typeof privateJwk.y !== "string" || typeof privateJwk.d !== "string") {
    throw new Error("PRIVATE_JWK must include P-256 x, y, d");
  }
  if (typeof publicJwk.x !== "string" || typeof publicJwk.y !== "string") {
    throw new Error("PUBLIC_JWK must include P-256 x, y");
  }
  if ("d" in publicJwk && publicJwk.d !== undefined) {
    throw new Error("PUBLIC_JWK must not contain private key material");
  }
  if (privateJwk.x !== publicJwk.x || privateJwk.y !== publicJwk.y) {
    throw new Error("PRIVATE_JWK / PUBLIC_JWK do not match");
  }
  const es256Kid = resolveKeyId(privateJwk, publicJwk, ES256_KID, "ES256");

  const rawEnv = env as unknown as Record<string, unknown>;
  const pqPrivateStr = optionalString(rawEnv, "PQ_PRIVATE_JWK");
  const pqPublicStr = optionalString(rawEnv, "PQ_PUBLIC_JWK");
  if ((pqPrivateStr === null) !== (pqPublicStr === null)) {
    throw new Error("PQ_PRIVATE_JWK and PQ_PUBLIC_JWK must be configured together");
  }
  let pqPrivateJwk: AkpJwk | null = null;
  let pqPublicJwk: AkpJwk | null = null;
  let pqSignKid: string | null = null;
  if (pqPrivateStr !== null && pqPublicStr !== null) {
    const parsedPrivate = parseJwk(pqPrivateStr, "PQ_PRIVATE_JWK");
    const parsedPublic = parseJwk(pqPublicStr, "PQ_PUBLIC_JWK");
    if (!isAkpJwk(parsedPrivate, PQ_SIGN_ALG, true)) {
      throw new Error(`PQ_PRIVATE_JWK must be an AKP ${PQ_SIGN_ALG} private JWK`);
    }
    if (!isAkpJwk(parsedPublic, PQ_SIGN_ALG, false)) {
      throw new Error(`PQ_PUBLIC_JWK must be an AKP ${PQ_SIGN_ALG} public JWK`);
    }
    if (parsedPrivate.pub !== parsedPublic.pub) {
      throw new Error("PQ_PRIVATE_JWK / PQ_PUBLIC_JWK do not match");
    }
    pqPrivateJwk = parsedPrivate;
    pqPublicJwk = parsedPublic;
    pqSignKid = resolveKeyId(parsedPrivate, parsedPublic, PQ_SIGN_KID, "PQ signing");
  }

  const pqKemStr = optionalString(rawEnv, "PQ_KEM_PRIVATE_JWK");
  let pqKemPrivateJwk: AkpJwk | null = null;
  if (pqKemStr !== null) {
    const parsedKem = parseJwk(pqKemStr, "PQ_KEM_PRIVATE_JWK");
    if (!isAkpJwk(parsedKem, PQ_KEM_ALG, true)) {
      throw new Error(`PQ_KEM_PRIVATE_JWK must be an AKP ${PQ_KEM_ALG} private JWK`);
    }
    pqKemPrivateJwk = parsedKem;
  }

  const activeKids = new Set<string>([es256Kid, ...(pqSignKid ? [pqSignKid] : [])]);
  const retiredPublicJwks = parseRetiredPublicJwks(optionalString(rawEnv, "PREVIOUS_PUBLIC_JWKS"), activeKids);

  const providerSubSecret = optionalString(rawEnv, "PROVIDER_SUB_SECRET");
  if (providerSubSecret !== null) validateProviderSubSecret(providerSubSecret);

  if (!env.DB) throw new Error("Missing D1 database binding: DB");

  return {
    db: env.DB,
    publicUrl,
    accountOrigin: publicUrlOrigin,
    googleClientId,
    googleClientSecret,
    pairwiseSecret,
    privateJwk,
    publicJwk,
    es256Kid,
    pqPrivateJwk,
    pqPublicJwk,
    pqSignKid,
    retiredPublicJwks,
    pqKemPrivateJwk,
    providerSubSecret,
  };
}
