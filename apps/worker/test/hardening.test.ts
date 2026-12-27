/**
 * High-value hardening coverage: multi-kid signing key rotation, Google error
 * sanitization and verified-email policy, HttpOnly cookie sessions with CSRF
 * origin checks, and deterministic provider_sub encryption with legacy
 * migration.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { exportJWK, generateKeyPair, type JWK } from "jose";
import { pairwiseSubject } from "@auth2c/protocol";
import {
  applyAllMigrations,
  authorize,
  call,
  db,
  decodeJwtHeader,
  decodeJwtPayload,
  getConfig,
  getTestKeys,
  googleCallback,
  jsonBody,
  locationParams,
  makeGoogleDeps,
  PAIRWISE_SECRET,
  parseSetCookie,
  PUBLIC_URL,
  resetTime,
  runLoginFlow,
  seedSession,
  signCustomIdentityToken,
  signGoogleIdToken,
  tokenExchange,
} from "./_helper.js";
import { decryptProviderSub, encryptProviderSub, providerSubAliases } from "../src/provider-sub.js";

beforeAll(async () => {
  await applyAllMigrations();
});
afterAll(() => {
  resetTime();
});

describe("hardening: signing key rotation", () => {
  it("publishes active and retired keys and verifies tokens signed by either", async () => {
    const k = await getTestKeys();
    const newEc = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const newEcPriv = { ...(await exportJWK(newEc.privateKey)), alg: "ES256", kid: "auth2c-v2" };
    const newEcPub = { ...(await exportJWK(newEc.publicKey)), alg: "ES256", kid: "auth2c-v2" };
    const newPq = await generateKeyPair("ML-DSA-65", { extractable: true });
    const newPqPriv = { ...(await exportJWK(newPq.privateKey)), alg: "ML-DSA-65", kid: "auth2c-pq-v2" };
    const newPqPub = { ...(await exportJWK(newPq.publicKey)), alg: "ML-DSA-65", kid: "auth2c-pq-v2" };

    const config = await getConfig({
      es256: { private: newEcPriv, public: newEcPub },
      pqKeys: { private: newPqPriv, public: newPqPub },
      previousPublicJwks: [
        { ...k.configPublic, kid: "auth2c-v1" },
        { ...k.configPqPublic, kid: "auth2c-pq-v1" },
      ],
    });

    const r = await runLoginFlow({
      redirectUri: `${PUBLIC_URL}/account`,
      googleSub: "google-rot-new",
      config,
    });
    expect(decodeJwtHeader(r.idToken)).toMatchObject({ alg: "ES256", kid: "auth2c-v2" });
    expect(decodeJwtHeader(r.pqToken ?? "")).toMatchObject({ alg: "ML-DSA-65", kid: "auth2c-pq-v2" });

    const jwks = await jsonBody(await call("GET", "/.well-known/jwks.json", { config }));
    if (!Array.isArray(jwks.keys)) throw new Error("expected JWKS keys array");
    const keys = jwks.keys as JWK[];
    expect(keys.map((key) => `${key.alg}:${key.kid}`)).toEqual([
      "ES256:auth2c-v2",
      "ML-DSA-65:auth2c-pq-v2",
      "ES256:auth2c-v1",
      "ML-DSA-65:auth2c-pq-v1",
    ]);
    expect(keys.some((key) => "d" in key || "priv" in key)).toBe(false);

    const oldSessionId = "sess-rot-old";
    const providerSub = "google-rot-old";
    await seedSession({ sessionId: oldSessionId, providerSub, origin: PUBLIC_URL });
    const oldSub = await pairwiseSubject(PAIRWISE_SECRET, providerSub, PUBLIC_URL);
    const oldEsToken = await signCustomIdentityToken({
      audience: `origin:${PUBLIC_URL}`,
      jti: oldSessionId,
      sub: oldSub,
    });
    const oldPqToken = await signCustomIdentityToken({
      audience: `origin:${PUBLIC_URL}`,
      jti: oldSessionId,
      sub: oldSub,
      alg: "ML-DSA-65",
    });

    // Tokens signed by retired keys still validate; newly issued tokens validate too.
    for (const token of [oldEsToken, oldPqToken, r.idToken, r.pqToken ?? ""]) {
      const res = await call("POST", "/session/check", {
        headers: { authorization: `Bearer ${token}` },
        config,
      });
      expect(res.status).toBe(200);
    }

    // Retired PQ key still verifies when active PQ issuance is disabled.
    const noActivePq = await getConfig({
      pq: false,
      previousPublicJwks: [{ ...k.configPqPublic, kid: "auth2c-pq-v1" }],
    });
    expect(
      (
        await call("POST", "/session/check", {
          headers: { authorization: `Bearer ${oldPqToken}` },
          config: noActivePq,
        })
      ).status,
    ).toBe(200);
    const disc = await jsonBody(await call("GET", "/.well-known/openid-configuration", { config: noActivePq }));
    expect(disc.id_token_signing_alg_values_supported).toEqual(["ES256"]);
  });

  it("rejects retired JWKs with private material, missing kid, or duplicate kid", async () => {
    const k = await getTestKeys();
    await expect(getConfig({ previousPublicJwks: [{ ...k.configPrivate, kid: "old-1" }] })).rejects.toThrow(
      /public keys only/,
    );
    await expect(getConfig({ previousPublicJwks: [{ ...k.configPqPrivate, kid: "old-pq" }] })).rejects.toThrow(
      /public keys only/,
    );
    await expect(getConfig({ previousPublicJwks: [{ ...k.configPublic }] })).rejects.toThrow(/non-empty kid/);
    await expect(getConfig({ previousPublicJwks: [{ ...k.configPublic, kid: "auth2c-v1" }] })).rejects.toThrow(
      /Duplicate or active kid/,
    );
  });
});

describe("hardening: Google claims and error handling", () => {
  it("does not echo Google error_description to end users", async () => {
    const ar = await authorize({ redirectUri: "https://generic-err.test/cb" });
    const cb = await googleCallback({
      flowId: ar.flowId,
      google: makeGoogleDeps({
        errorStatus: 400,
        errorBody: { error: "invalid_grant", error_description: "RAW-GOOGLE-SECRET-DETAIL" },
      }),
    });
    expect(cb.status).toBe(400);
    const text = await cb.text();
    expect(text).toContain("Google authorization code exchange failed");
    expect(text).not.toContain("RAW-GOOGLE-SECRET-DETAIL");
  });

  it("does not expose an unverified Google email as trusted account email", async () => {
    const r = await runLoginFlow({
      redirectUri: `${PUBLIC_URL}/account`,
      googleSub: "google-unverified-email",
      requestProfile: true,
      googleIdTokenOpts: { email: "unverified@example.com", emailVerified: false },
    });
    expect(r.claims.email).toBe("unverified@example.com");
    expect(r.claims.email_verified).toBe(false);

    const res = await call("GET", "/account/overview", {
      headers: { authorization: `Bearer ${r.idToken}` },
    });
    expect(res.status).toBe(200);
    expect((await jsonBody(res)).account).toMatchObject({ email: null, emailVerified: false });
  });
});

describe("hardening: HttpOnly cookie session", () => {
  it("sets an HttpOnly cookie for same-origin /token and enforces CSRF origin checks", async () => {
    const redirectUri = `${PUBLIC_URL}/account`;
    const ar = await authorize({ redirectUri, requestProfile: true, googleSub: "google-cookie" });
    const idToken = await signGoogleIdToken({
      sub: "google-cookie",
      nonce: ar.nonce,
      email: "cookie@example.com",
      emailVerified: true,
    });
    const cb = await googleCallback({ flowId: ar.flowId, google: makeGoogleDeps({ idToken }) });
    expect(cb.status).toBe(302);
    const code = locationParams(cb).get("code") ?? "";
    const tok = await tokenExchange({
      code,
      verifier: ar.verifier,
      redirectUri,
      headers: { origin: PUBLIC_URL },
    });
    expect(tok.status).toBe(200);
    const body = await jsonBody(tok);
    expect(body.cookie_session).toBe(true);
    const cookies = parseSetCookie(tok);
    expect(cookies.a2c_session).toBe(body.id_token);
    const rawCookie = tok.headers.get("set-cookie") ?? "";
    expect(rawCookie).toContain("HttpOnly");
    expect(rawCookie).toContain("Secure");
    expect(rawCookie).toContain("SameSite=Lax");
    expect(rawCookie).toContain("Max-Age=900");

    const cookieHeader = { cookie: `a2c_session=${cookies.a2c_session}` };
    const overview = await call("GET", "/account/overview", { headers: cookieHeader });
    expect(overview.status).toBe(200);

    // Cookie-authenticated state changes require Origin === account origin.
    const noOrigin = await call("POST", "/session/revoke", { headers: cookieHeader });
    expect(noOrigin.status).toBe(401);
    const badOrigin = await call("POST", "/session/revoke", {
      headers: { ...cookieHeader, origin: "https://evil.test" },
    });
    expect(badOrigin.status).toBe(401);

    const revoke = await call("POST", "/session/revoke", {
      headers: { ...cookieHeader, origin: PUBLIC_URL },
    });
    expect(revoke.status).toBe(200);
    expect(revoke.headers.get("set-cookie") ?? "").toContain("Max-Age=0");
    const after = await call("POST", "/session/check", {
      headers: { ...cookieHeader, origin: PUBLIC_URL },
    });
    expect(after.status).toBe(401);

    // Cross-origin relying-party token exchange does not receive a cookie session.
    const ar2 = await authorize({ redirectUri: "https://rp.test/cb", googleSub: "google-cookie-rp" });
    const id2 = await signGoogleIdToken({ sub: "google-cookie-rp", nonce: ar2.nonce });
    const cb2 = await googleCallback({ flowId: ar2.flowId, google: makeGoogleDeps({ idToken: id2 }) });
    const code2 = locationParams(cb2).get("code") ?? "";
    const tok2 = await tokenExchange({
      code: code2,
      verifier: ar2.verifier,
      redirectUri: "https://rp.test/cb",
      headers: { origin: "https://rp.test" },
    });
    const body2 = await jsonBody(tok2);
    expect(body2.cookie_session).toBeUndefined();
    expect(tok2.headers.get("set-cookie")).toBeNull();
  });
});

describe("hardening: provider_sub encryption at rest", () => {
  const SECRET = "provider-sub-secret-0123456789abcdef0123456789abcdef";

  it("encrypts deterministically, decrypts, and preserves legacy plaintext", async () => {
    const a = await encryptProviderSub("google-raw-1", SECRET);
    const b = await encryptProviderSub("google-raw-1", SECRET);
    const c = await encryptProviderSub("google-raw-2", SECRET);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
    expect(a.startsWith("ps1.")).toBe(true);
    expect(a).not.toContain("google-raw-1");
    expect(await decryptProviderSub(a, SECRET)).toBe("google-raw-1");
    expect(await decryptProviderSub("legacy-raw", null)).toBe("legacy-raw");
    await expect(decryptProviderSub(a, null)).rejects.toThrow(/PROVIDER_SUB_SECRET/);
    await expect(decryptProviderSub(a, "short")).rejects.toThrow(/at least 32 bytes/);
    expect(await providerSubAliases(a, SECRET)).toEqual(expect.arrayContaining([a, "google-raw-1"]));
    await expect(getConfig({ providerSubSecret: "short" })).rejects.toThrow(/at least 32 bytes/);
  });

  it("stores provider_sub encrypted in grants, sessions, and codes while authenticating", async () => {
    const config = await getConfig({ providerSubSecret: SECRET });
    const origin = "https://ps-code.test";
    const rawSub = "google-ps-code";
    const ar = await authorize({ redirectUri: `${origin}/cb`, requestProfile: true, googleSub: rawSub, config });
    const idToken = await signGoogleIdToken({
      sub: rawSub,
      nonce: ar.nonce,
      email: "ps@example.com",
      emailVerified: true,
    });
    const cb = await googleCallback({ flowId: ar.flowId, google: makeGoogleDeps({ idToken }), config });
    expect(cb.status).toBe(302);

    const codeRow = await db()
      .prepare("SELECT provider_sub FROM codes WHERE origin = ?")
      .bind(origin)
      .first<{ provider_sub: string }>();
    expect(codeRow?.provider_sub.startsWith("ps1.")).toBe(true);
    expect(codeRow?.provider_sub).not.toContain(rawSub);
    expect(await decryptProviderSub(codeRow?.provider_sub ?? "", SECRET)).toBe(rawSub);

    const code = locationParams(cb).get("code") ?? "";
    const tok = await tokenExchange({ code, verifier: ar.verifier, redirectUri: ar.redirectUri, config });
    expect(tok.status).toBe(200);
    const tokenBody = await jsonBody(tok);

    const expectedToken = await encryptProviderSub(rawSub, SECRET);
    const grant = await db()
      .prepare("SELECT provider_sub FROM grants WHERE origin = ? AND provider_sub = ?")
      .bind(origin, expectedToken)
      .first<{ provider_sub: string }>();
    expect(grant?.provider_sub).toBe(expectedToken);
    const sessionId = decodeJwtPayload(tokenBody.id_token as string).jti;
    if (typeof sessionId !== "string") throw new Error("expected jti claim");
    const session = await db()
      .prepare("SELECT provider_sub FROM sessions WHERE id = ?")
      .bind(sessionId)
      .first<{ provider_sub: string }>();
    expect(session?.provider_sub).toBe(expectedToken);

    // Account routes require an account-origin token; log in again on PUBLIC_URL.
    const r = await runLoginFlow({ redirectUri: `${PUBLIC_URL}/account`, googleSub: rawSub, config });
    for (const token of [r.idToken, r.pqToken ?? ""]) {
      const check = await call("POST", "/session/check", {
        headers: { authorization: `Bearer ${token}` },
        config,
      });
      expect(check.status).toBe(200);
    }
    const overview = await call("GET", "/account/overview", {
      headers: { authorization: `Bearer ${r.idToken}` },
      config,
    });
    expect(overview.status).toBe(200);
    const revoke = await call("POST", "/account/grants/revoke", {
      headers: { authorization: `Bearer ${r.idToken}` },
      body: { origin: PUBLIC_URL },
      config,
    });
    expect(revoke.status).toBe(200);
    const after = await call("POST", "/session/check", {
      headers: { authorization: `Bearer ${r.idToken}` },
      config,
    });
    expect(after.status).toBe(401);
  });

  it("accepts legacy plaintext rows and migrates them on next login", async () => {
    const config = await getConfig({ providerSubSecret: SECRET });
    const raw = "google-ps-legacy";
    const oldSession = "sess-ps-legacy";
    await seedSession({ sessionId: oldSession, providerSub: raw, origin: PUBLIC_URL });
    const sub = await pairwiseSubject(PAIRWISE_SECRET, raw, PUBLIC_URL);
    const oldToken = await signCustomIdentityToken({
      audience: `origin:${PUBLIC_URL}`,
      jti: oldSession,
      sub,
    });
    expect(
      (
        await call("POST", "/session/check", {
          headers: { authorization: `Bearer ${oldToken}` },
          config,
        })
      ).status,
    ).toBe(200);

    const r = await runLoginFlow({ redirectUri: `${PUBLIC_URL}/account`, googleSub: raw, config });
    const expectedToken = await encryptProviderSub(raw, SECRET);
    const rawGrant = await db()
      .prepare("SELECT 1 FROM grants WHERE provider_sub = ? AND origin = ?")
      .bind(raw, PUBLIC_URL)
      .first();
    expect(rawGrant).toBeNull();
    const tokenGrant = await db()
      .prepare("SELECT 1 FROM grants WHERE provider_sub = ? AND origin = ?")
      .bind(expectedToken, PUBLIC_URL)
      .first();
    expect(tokenGrant).not.toBeNull();
    const migratedSession = await db()
      .prepare("SELECT provider_sub FROM sessions WHERE id = ?")
      .bind(oldSession)
      .first<{ provider_sub: string }>();
    expect(migratedSession?.provider_sub).toBe(expectedToken);

    // Both the pre-migration token and the new token remain valid.
    for (const token of [oldToken, r.idToken]) {
      expect(
        (
          await call("POST", "/session/check", {
            headers: { authorization: `Bearer ${token}` },
            config,
          })
        ).status,
      ).toBe(200);
    }
  });
});
