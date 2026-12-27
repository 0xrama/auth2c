/**
 * Auth2C token signing and strict bearer/session validation.
 *
 * Signing produces ES256 tokens and, when ML-DSA-65 keys are configured, a
 * parallel post-quantum token (RFC 9964) carrying the same claims. Validation
 * is strict: it verifies the signature/issuer/expiry, requires a scalar
 * audience, and then enforces an *active session row* keyed by `jti` — a
 * signed-but-revoked token is rejected immediately, because Auth2C revocation
 * is row-level. Both ES256 and ML-DSA-65 bearer tokens are accepted.
 */
import { createLocalJWKSet, importJWK, jwtVerify, SignJWT, type CryptoKey as JoseCryptoKey, type JWK } from "jose";
import {
  pairwiseSubject,
  parseVerifiedClaims,
  originFromAudience,
  timingSafeEqual,
  TOKEN_TTL_SECONDS,
} from "@auth2c/protocol";
import type { AppConfig } from "./env.js";
import { getActiveGrant, getActiveSession, type GrantRow, type SessionRow } from "./db.js";
import { ES256_ALG, PQ_SIGN_ALG, toPublicAkpJwk, toPublicEcJwk } from "./pq.js";
import { decryptProviderSub, providerSubAliases } from "./provider-sub.js";

/** Result of authenticating a bearer token against the live session/grant state. */
export interface AuthenticatedSession {
  claims: {
    sub: string;
    aud: string;
    jti: string;
    iat: number;
    exp: number;
  };
  origin: string;
  /** Raw provider subject (decrypted from the stored DB form). */
  providerSub: string;
  /** All DB provider_sub forms for this subject (legacy raw, encrypted token). */
  providerSubs: string[];
  /** Safe display-only profile fields from the verified signed token. */
  profile: {
    email: string | null;
    emailVerified: boolean;
    name: string | null;
    picture: string | null;
  };
  session: SessionRow;
  grant: GrantRow;
}

/** Outcome of strict bearer validation. */
export type ValidateTokenResult =
  | { ok: true; auth: AuthenticatedSession }
  | { ok: false; status: number; body: { error: string } };

/** Public JWKS entries for active and retired signing keys (ES256 first). */
export function publicJwks(config: AppConfig): JWK[] {
  const keys: JWK[] = [{ ...toPublicEcJwk(config.publicJwk, config.es256Kid), use: "sig", alg: ES256_ALG }];
  if (config.pqPublicJwk && config.pqSignKid) {
    keys.push({ ...toPublicAkpJwk(config.pqPublicJwk), kid: config.pqSignKid, use: "sig", alg: PQ_SIGN_ALG });
  }
  for (const retired of config.retiredPublicJwks) {
    keys.push({ ...retired.jwk, kid: retired.kid, use: "sig", alg: retired.alg });
  }
  return keys;
}

/** Signing algorithms advertised in discovery (active issuance keys only). */
export function supportedSigningAlgs(config: AppConfig): string[] {
  return config.pqPublicJwk ? [ES256_ALG, PQ_SIGN_ALG] : [ES256_ALG];
}

/** Algorithms accepted for bearer verification, including retired PQ keys. */
function acceptedSigningAlgs(config: AppConfig): string[] {
  const hasPq = config.pqPublicJwk !== null || config.retiredPublicJwks.some((k) => k.alg === PQ_SIGN_ALG);
  return hasPq ? [ES256_ALG, PQ_SIGN_ALG] : [ES256_ALG];
}

/** Build a verification key set from the configured public JWKs. */
function verificationKeySet(config: AppConfig) {
  return createLocalJWKSet({ keys: publicJwks(config) });
}

/** Host-only HttpOnly cookie carrying the first-party account session token. */
export const SESSION_COOKIE = "a2c_session";

function readCookie(req: Request, name: string): string | undefined {
  return req.headers.get("cookie")?.match(new RegExp(`(?:^|; )${name}=([^;]+)`))?.[1];
}

/** Profile fields embedded in a signed token (display-only). */
export interface ProfileClaims {
  email?: string;
  email_verified?: boolean;
  name?: string;
  picture?: string;
  [k: string]: unknown;
}

/** Inputs shared by every signed identity token. */
export interface IdentityTokenInput {
  issuer: string;
  audience: string;
  sessionId: string;
  pairwiseSub: string;
  profile: ProfileClaims;
  nowMs: number;
}

/** Tokens issued for one session: ES256 plus optional ML-DSA-65. */
export interface IssuedIdentityTokens {
  idToken: string;
  pqIdToken: string | null;
}

async function signIdentityJwt(
  alg: string,
  kid: string,
  key: JoseCryptoKey,
  input: IdentityTokenInput,
): Promise<string> {
  const nowSeconds = Math.floor(input.nowMs / 1000);
  return new SignJWT({ sub: input.pairwiseSub, pairwise_sub: input.pairwiseSub, ...input.profile })
    .setProtectedHeader({ alg, kid })
    .setIssuer(input.issuer)
    .setAudience(input.audience)
    .setIssuedAt(nowSeconds)
    .setExpirationTime(nowSeconds + TOKEN_TTL_SECONDS)
    .setJti(input.sessionId)
    .sign(key);
}

/**
 * Sign an Auth2C identity token with ES256 and, when configured, ML-DSA-65.
 * Both tokens carry identical claims and are bound to the same session id.
 */
export async function issueIdentityTokens(config: AppConfig, input: IdentityTokenInput): Promise<IssuedIdentityTokens> {
  const es256Key = await importJWK({ ...config.privateJwk, kid: config.es256Kid }, ES256_ALG);
  if (es256Key instanceof Uint8Array) throw new Error("PRIVATE_JWK must be an asymmetric signing key");
  const idToken = await signIdentityJwt(ES256_ALG, config.es256Kid, es256Key, input);

  let pqIdToken: string | null = null;
  if (config.pqPrivateJwk && config.pqSignKid) {
    const pqKey = await importJWK({ ...config.pqPrivateJwk, kid: config.pqSignKid }, PQ_SIGN_ALG);
    if (pqKey instanceof Uint8Array) throw new Error("PQ_PRIVATE_JWK must be an asymmetric signing key");
    pqIdToken = await signIdentityJwt(PQ_SIGN_ALG, config.pqSignKid, pqKey, input);
  }

  return { idToken, pqIdToken };
}

/**
 * Strictly validate a bearer token against live session/grant rows.
 *
 * Steps:
 *  1. Verify the ES256 or ML-DSA-65 signature, exact issuer, expiry, and a
 *     scalar `origin:<origin>` audience; parse required claims.
 *  2. Load the session by id (`jti`) and require it active (unrevoked/unexpired).
 *  3. Require the session's origin to match the audience origin.
 *  4. Recompute the pairwise subject from the session's stored `provider_sub`
 *     and origin, and require it to equal the token `sub`.
 *  5. Require an active (non-revoked) grant for that provider/origin.
 *
 * Returns a typed failure (HTTP status + body) or the authenticated binding.
 */
export async function validateBearer(req: Request, config: AppConfig, now: number): Promise<ValidateTokenResult> {
  const authHeader = req.headers.get("authorization");
  const headerToken = authHeader?.replace(/^Bearer\s+/i, "");
  const cookieToken = readCookie(req, SESSION_COOKIE);
  const fromCookie = authHeader === null && !!cookieToken;
  const token = authHeader !== null ? headerToken : cookieToken;
  if (!token) {
    return { ok: false, status: 401, body: { error: "invalid_token" } };
  }

  // Cookie-authenticated state-changing requests must be same-origin to the
  // account origin (CSRF defense; SameSite=Lax is the first layer).
  if (fromCookie) {
    const method = req.method.toUpperCase();
    const safeMethod = method === "GET" || method === "HEAD" || method === "OPTIONS";
    if (!safeMethod && req.headers.get("origin") !== config.accountOrigin) {
      return { ok: false, status: 401, body: { error: "invalid_token" } };
    }
  }

  let claims;
  let profile: AuthenticatedSession["profile"];
  try {
    const keySet = verificationKeySet(config);
    const { payload } = await jwtVerify(token, keySet, {
      issuer: config.publicUrl,
      currentDate: new Date(now),
      algorithms: acceptedSigningAlgs(config),
    });
    claims = parseVerifiedClaims(payload as Record<string, unknown>);
    profile = {
      email: typeof payload.email === "string" ? payload.email : null,
      emailVerified: payload.email_verified === true,
      name: typeof payload.name === "string" ? payload.name : null,
      picture: typeof payload.picture === "string" ? payload.picture : null,
    };
  } catch {
    return { ok: false, status: 401, body: { error: "invalid_token" } };
  }

  // Scalar audience of exactly origin:<origin> is enforced by parseVerifiedClaims.
  const audienceOrigin = originFromAudience(claims.aud);

  const session = await getActiveSession(config.db, claims.jti, now);
  if (!session) {
    return { ok: false, status: 401, body: { error: "invalid_token" } };
  }

  // Session origin must match the audience origin.
  if (session.origin !== audienceOrigin) {
    return { ok: false, status: 401, body: { error: "invalid_token" } };
  }

  // Resolve the raw provider subject and every DB form it may be stored under.
  let providerSub: string;
  let providerSubs: string[];
  try {
    providerSub = await decryptProviderSub(session.provider_sub, config.providerSubSecret);
    providerSubs = await providerSubAliases(session.provider_sub, config.providerSubSecret);
  } catch {
    return { ok: false, status: 401, body: { error: "invalid_token" } };
  }

  // Recompute pairwise subject from the raw provider subject + origin.
  const expectedSub = await pairwiseSubject(config.pairwiseSecret, providerSub, session.origin);
  if (!(await timingSafeEqual(expectedSub, claims.sub))) {
    return { ok: false, status: 401, body: { error: "invalid_token" } };
  }

  const grant = await getActiveGrant(config.db, providerSubs, session.origin);
  if (!grant) {
    return { ok: false, status: 401, body: { error: "invalid_token" } };
  }

  return {
    ok: true,
    auth: {
      claims,
      origin: session.origin,
      providerSub,
      providerSubs,
      profile,
      session,
      grant,
    },
  };
}
