import { SignJWT, UnsecuredJWT, generateKeyPair } from "jose";
import { describe, expect, it } from "vitest";
import { signToken, TokenError, verifyToken, websec } from "../src/index";
import { testEnv, STRONG } from "./helpers";

const key = new TextEncoder().encode(STRONG);

describe("JWT helpers", () => {
  websec(
    { jwt: { issuer: "https://auth.example", audience: "api" } },
    { env: testEnv, warn: () => undefined },
  );

  it("signs and verifies a token", async () => {
    const token = await signToken({ sub: "user-1", role: "editor" });
    const payload = await verifyToken(token);
    expect(payload).toMatchObject({
      sub: "user-1",
      role: "editor",
      iss: "https://auth.example",
      aud: "api",
    });
    expect((payload.exp ?? 0) - (payload.iat ?? 0)).toBe(15 * 60);
  });

  const forged = async (build: (jwt: SignJWT) => SignJWT, signingKey: Uint8Array = key) =>
    build(new SignJWT({ sub: "user-1" }).setProtectedHeader({ alg: "HS256" }).setIssuedAt()).sign(
      signingKey,
    );

  it.each([
    [
      "expired",
      () =>
        forged((j) =>
          j
            .setIssuer("https://auth.example")
            .setAudience("api")
            .setExpirationTime(Math.floor(Date.now() / 1000) - 60),
        ),
    ],
    [
      "wrong issuer",
      () =>
        forged((j) =>
          j.setIssuer("https://evil.example").setAudience("api").setExpirationTime("5m"),
        ),
    ],
    [
      "wrong audience",
      () =>
        forged((j) =>
          j.setIssuer("https://auth.example").setAudience("other").setExpirationTime("5m"),
        ),
    ],
    ["missing issuer", () => forged((j) => j.setAudience("api").setExpirationTime("5m"))],
    [
      "wrong key",
      () =>
        forged(
          (j) => j.setIssuer("https://auth.example").setAudience("api").setExpirationTime("5m"),
          new TextEncoder().encode("k".repeat(40)),
        ),
    ],
  ])("rejects a token that is %s", async (_label, make) => {
    await expect(verifyToken(await make())).rejects.toBeInstanceOf(TokenError);
  });

  it("rejects a different HMAC algorithm (HS512)", async () => {
    const token = await new SignJWT({ sub: "x" })
      .setProtectedHeader({ alg: "HS512" })
      .setIssuer("https://auth.example")
      .setAudience("api")
      .setExpirationTime("5m")
      .sign(key);
    await expect(verifyToken(token)).rejects.toBeInstanceOf(TokenError);
  });

  it("rejects an asymmetric token (algorithm confusion)", async () => {
    const { privateKey } = await generateKeyPair("RS256");
    const token = await new SignJWT({ sub: "x" })
      .setProtectedHeader({ alg: "RS256" })
      .setIssuer("https://auth.example")
      .setAudience("api")
      .setExpirationTime("5m")
      .sign(privateKey);
    await expect(verifyToken(token)).rejects.toBeInstanceOf(TokenError);
  });

  it('rejects alg "none"', async () => {
    const token = new UnsecuredJWT({ sub: "admin" })
      .setIssuer("https://auth.example")
      .setAudience("api")
      .setExpirationTime("5m")
      .encode();
    await expect(verifyToken(token)).rejects.toBeInstanceOf(TokenError);
  });

  it("rejects a tampered payload and never echoes the token", async () => {
    const token = await signToken({ sub: "user-1", role: "viewer" });
    const [header, , signature] = token.split(".");
    const evil = Buffer.from(
      JSON.stringify({
        sub: "user-1",
        role: "admin",
        iss: "https://auth.example",
        aud: "api",
        exp: 9_999_999_999,
      }),
    ).toString("base64url");
    const tampered = `${header ?? ""}.${evil}.${signature ?? ""}`;
    const error = await verifyToken(tampered).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(TokenError);
    expect((error as Error).message).not.toContain(tampered);
  });

  it("rejects garbage", async () => {
    await expect(verifyToken("not.a.jwt")).rejects.toBeInstanceOf(TokenError);
    await expect(verifyToken("")).rejects.toBeInstanceOf(TokenError);
  });
});
