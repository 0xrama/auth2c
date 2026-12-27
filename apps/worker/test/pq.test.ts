/**
 * Post-quantum coverage: dual ES256 + ML-DSA-65 token issuance, PQ bearer
 * validation, JWKS/discovery advertisement, ML-KEM-768 profile-at-rest
 * encryption, legacy plaintext rollout, and env validation.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT, type JWK } from "jose";
import {
  applyAllMigrations,
  authorize,
  baseDeps,
  call,
  db,
  decodeJwtHeader,
  decodeJwtPayload,
  getConfig,
  getTestKeys,
  GOOGLE_CLIENT_ID,
  GOOGLE_CLIENT_SECRET,
  googleCallback,
  jsonBody,
  locationParams,
  makeGoogleDeps,
  PAIRWISE_SECRET,
  PUBLIC_URL,
  resetTime,
  runLoginFlow,
  signGoogleIdToken,
  tokenExchange,
} from "./_helper.js";
import { handleRequest } from "../src/app.js";
import { validateEnv } from "../src/env.js";
import {
  decryptProfileAtRest,
  encryptProfileAtRest,
  isAkpJwk,
  PQ_KEM_ALG,
  PQ_SIGN_ALG,
  PQ_SIGN_KID,
} from "../src/pq.js";

beforeAll(async () => {
  await applyAllMigrations();
});
afterAll(() => {
  resetTime();
});

/** Authorize + callback without redeeming; returns the raw code and verifier. */
async function callbackOnly(opts: { origin: string; googleSub: string }): Promise<{
  code: string;
  verifier: string;
  redirectUri: string;
}> {
  const redirectUri = `${opts.origin}/cb`;
  const ar = await authorize({ redirectUri, requestProfile: true, googleSub: opts.googleSub });
  const idToken = await signGoogleIdToken({
    sub: opts.googleSub,
    nonce: ar.nonce,
    email: "pq@example.com",
    emailVerified: true,
    name: "PQ User",
    picture: "https://example.test/pq.png",
  });
  const cb = await googleCallback({ flowId: ar.flowId, google: makeGoogleDeps({ idToken }) });
  if (cb.status !== 302) throw new Error(`callback failed: ${cb.status}: ${await cb.text()}`);
  return { code: locationParams(cb).get("code") ?? "", verifier: ar.verifier, redirectUri };
}

describe("pq: token signing and discovery", () => {
  it("issues ES256 and ML-DSA-65 tokens with identical claims and publishes both in JWKS", async () => {
    const r = await runLoginFlow({
      redirectUri: `${PUBLIC_URL}/account`,
      googleSub: "google-pq-dual",
      requestProfile: true,
    });
    expect(typeof r.idToken).toBe("string");
    expect(r.pqToken).not.toBeNull();
    const pqToken = r.pqToken ?? "";

    expect(decodeJwtHeader(r.idToken)).toMatchObject({ alg: "ES256", kid: "auth2c-v1" });
    expect(decodeJwtHeader(pqToken)).toMatchObject({ alg: "ML-DSA-65", kid: "auth2c-pq-v1" });
    expect(decodeJwtPayload(pqToken)).toEqual(decodeJwtPayload(r.idToken));
    expect(r.tokenBody.token_type).toBe("Bearer");
    expect(r.tokenBody.expires_in).toBe(900);

    const jwksRes = await call("GET", "/.well-known/jwks.json");
    expect(jwksRes.status).toBe(200);
    const jwks = await jsonBody(jwksRes);
    if (!Array.isArray(jwks.keys)) throw new Error("expected JWKS keys array");
    const keys = jwks.keys as JWK[];
    expect(keys).toHaveLength(2);
    expect(keys[0]).toMatchObject({ kty: "EC", crv: "P-256", alg: "ES256", kid: "auth2c-v1", use: "sig" });
    expect(keys[1]).toMatchObject({ kty: "AKP", alg: "ML-DSA-65", kid: "auth2c-pq-v1", use: "sig" });
    expect(keys[1].priv).toBeUndefined();
    expect(keys[1].d).toBeUndefined();

    // Independent verification of the PQ token against the published JWKS.
    const { payload } = await jwtVerify(pqToken, createLocalJWKSet({ keys }), {
      issuer: PUBLIC_URL,
      audience: `origin:${PUBLIC_URL}`,
      currentDate: new Date((r.claims.iat as number) * 1000),
    });
    expect(payload.sub).toBe(r.claims.sub);
    expect(payload.email).toBe("user@example.com");

    const disc = await jsonBody(await call("GET", "/.well-known/openid-configuration"));
    expect(disc.id_token_signing_alg_values_supported).toEqual(["ES256", "ML-DSA-65"]);
  });

  it("accepts ML-DSA-65 bearer tokens on session and account routes", async () => {
    const r = await runLoginFlow({
      redirectUri: `${PUBLIC_URL}/account`,
      googleSub: "google-pq-bearer",
      requestProfile: true,
    });
    const headers = { authorization: `Bearer ${r.pqToken}` };

    expect((await call("POST", "/session/check", { headers })).status).toBe(200);
    const overview = await call("GET", "/account/overview", { headers });
    expect(overview.status).toBe(200);
    expect((await jsonBody(overview)).currentSessionId).toBe(r.claims.jti);

    expect((await call("POST", "/session/revoke", { headers })).status).toBe(200);
    expect((await call("POST", "/session/check", { headers })).status).toBe(401);
  });

  it("rejects tampered and wrong-key ML-DSA-65 tokens", async () => {
    const r = await runLoginFlow({ redirectUri: `${PUBLIC_URL}/account`, googleSub: "google-pq-reject" });
    const parts = (r.pqToken ?? "").split(".");
    expect(parts).toHaveLength(3);

    const sig = parts[2];
    const flipped = sig[10] === "A" ? "B" : "A";
    const tampered = `${parts[0]}.${parts[1]}.${sig.slice(0, 10)}${flipped}${sig.slice(11)}`;
    const tamperedRes = await call("POST", "/session/check", {
      headers: { authorization: `Bearer ${tampered}` },
    });
    expect(tamperedRes.status).toBe(401);

    // Valid claims and session binding, but signed by a different ML-DSA key.
    const wrong = await generateKeyPair(PQ_SIGN_ALG, { extractable: true });
    const sub = typeof r.claims.sub === "string" ? r.claims.sub : "";
    const jti = typeof r.claims.jti === "string" ? r.claims.jti : "";
    const iat = typeof r.claims.iat === "number" ? r.claims.iat : 0;
    const exp = typeof r.claims.exp === "number" ? r.claims.exp : 0;
    const wrongToken = await new SignJWT({ sub, pairwise_sub: sub })
      .setProtectedHeader({ alg: PQ_SIGN_ALG, kid: PQ_SIGN_KID })
      .setIssuer(PUBLIC_URL)
      .setAudience(`origin:${PUBLIC_URL}`)
      .setIssuedAt(iat)
      .setExpirationTime(exp)
      .setJti(jti)
      .sign(wrong.privateKey);
    const wrongRes = await call("POST", "/session/check", {
      headers: { authorization: `Bearer ${wrongToken}` },
    });
    expect(wrongRes.status).toBe(401);
  });

  it("supports an ES256-only rollout config and rejects partial or mismatched PQ bindings", async () => {
    const k = await getTestKeys();
    const base = await getConfig();
    const baseEnv = {
      DB: base.db,
      PUBLIC_URL,
      GOOGLE_CLIENT_ID,
      GOOGLE_CLIENT_SECRET,
      PAIRWISE_SECRET,
      PRIVATE_JWK: JSON.stringify(k.configPrivate),
      PUBLIC_JWK: JSON.stringify(k.configPublic),
    };

    const noPq = validateEnv(baseEnv);
    expect(noPq.pqPrivateJwk).toBeNull();
    expect(noPq.pqPublicJwk).toBeNull();
    expect(noPq.pqKemPrivateJwk).toBeNull();

    const jwks = await jsonBody(
      await handleRequest(new Request(`${PUBLIC_URL}/.well-known/jwks.json`), noPq, baseDeps()),
    );
    expect(jwks.keys).toHaveLength(1);
    const disc = await jsonBody(
      await handleRequest(new Request(`${PUBLIC_URL}/.well-known/openid-configuration`), noPq, baseDeps()),
    );
    expect(disc.id_token_signing_alg_values_supported).toEqual(["ES256"]);

    expect(() => validateEnv({ ...baseEnv, PQ_PRIVATE_JWK: JSON.stringify(k.configPqPrivate) })).toThrow(
      /configured together/,
    );

    const other = await generateKeyPair(PQ_SIGN_ALG, { extractable: true });
    const otherPublic = { ...(await exportJWK(other.publicKey)), alg: PQ_SIGN_ALG };
    expect(() =>
      validateEnv({
        ...baseEnv,
        PQ_PRIVATE_JWK: JSON.stringify(k.configPqPrivate),
        PQ_PUBLIC_JWK: JSON.stringify(otherPublic),
      }),
    ).toThrow(/do not match/);

    expect(() => validateEnv({ ...baseEnv, PQ_KEM_PRIVATE_JWK: JSON.stringify(k.configPqPrivate) })).toThrow(
      /ML-KEM-768/,
    );
  });
});

describe("pq: profile-at-rest encryption", () => {
  it("round-trips with ML-KEM-768, randomizes ciphertext, and leaves legacy plaintext alone", async () => {
    const k = await getTestKeys();
    const kemJwk = k.configKemPrivate;
    if (!isAkpJwk(kemJwk, PQ_KEM_ALG, true)) throw new Error("test KEM JWK invalid");

    const profile = JSON.stringify({ email: "a@b.c", name: "Round Trip" });
    const first = await encryptProfileAtRest(profile, kemJwk);
    const second = await encryptProfileAtRest(profile, kemJwk);
    expect(first.startsWith("pq1.")).toBe(true);
    expect(first).not.toBe(second);
    expect(await decryptProfileAtRest(first, kemJwk)).toBe(profile);
    expect(await decryptProfileAtRest(profile, null)).toBe(profile);
    await expect(decryptProfileAtRest(first, null)).rejects.toThrow(/PQ_KEM_PRIVATE_JWK/);
  });

  it("stores the code profile encrypted and decrypts it into both issued tokens", async () => {
    const origin = "https://pq-profile.test";
    const { code, verifier, redirectUri } = await callbackOnly({ origin, googleSub: "google-pq-profile" });

    const stored = await db()
      .prepare("SELECT profile FROM codes WHERE origin = ?")
      .bind(origin)
      .first<{ profile: string | null }>();
    expect(stored?.profile).not.toBeNull();
    expect(stored?.profile?.startsWith("pq1.")).toBe(true);
    expect(stored?.profile).not.toContain("pq@example.com");

    const tok = await tokenExchange({ code, verifier, redirectUri });
    expect(tok.status).toBe(200);
    const body = await jsonBody(tok);
    const claims = decodeJwtPayload(body.id_token as string);
    expect(claims.email).toBe("pq@example.com");
    expect(claims.name).toBe("PQ User");
    expect(decodeJwtPayload(body.pq_id_token as string)).toEqual(claims);
  });

  it("accepts a legacy plaintext profile row from before PQ encryption", async () => {
    const origin = "https://pq-legacy.test";
    const { code, verifier, redirectUri } = await callbackOnly({ origin, googleSub: "google-pq-legacy" });
    await db()
      .prepare("UPDATE codes SET profile = ? WHERE origin = ?")
      .bind(JSON.stringify({ email: "legacy@example.com" }), origin)
      .run();

    const tok = await tokenExchange({ code, verifier, redirectUri });
    expect(tok.status).toBe(200);
    const body = await jsonBody(tok);
    expect(decodeJwtPayload(body.id_token as string).email).toBe("legacy@example.com");
  });

  it("fails closed without creating a session when an encrypted profile is corrupt", async () => {
    const origin = "https://pq-corrupt.test";
    const providerSub = "google-pq-corrupt";
    const { code, verifier, redirectUri } = await callbackOnly({ origin, googleSub: providerSub });
    await db().prepare("UPDATE codes SET profile = ? WHERE origin = ?").bind("pq1.aaaa.bbbb.cccc.dddd", origin).run();

    const tok = await tokenExchange({ code, verifier, redirectUri });
    expect(tok.status).toBe(400);
    expect((await jsonBody(tok)).error).toBe("invalid_grant");
    const sessions = await db()
      .prepare("SELECT COUNT(*) AS n FROM sessions WHERE provider_sub = ?")
      .bind(providerSub)
      .first<{ n: number }>();
    expect(sessions?.n).toBe(0);
  });
});
