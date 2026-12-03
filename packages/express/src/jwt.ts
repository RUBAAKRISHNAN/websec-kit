import { jwtVerify, SignJWT, type JWTPayload } from "jose";
import type { JwtConfig } from "@websec-kit/core";

/** One generic error for every verification failure. It never contains the token. */
export class TokenError extends Error {
  override name = "TokenError";
}

interface JwtSettings {
  readonly config: Readonly<JwtConfig>;
  readonly key: Uint8Array;
}

let current: JwtSettings | undefined;

/** Called by websec(): the JWT helpers use the latest instance's settings and JWT_SECRET. */
export function useJwtSettings(config: Readonly<JwtConfig>, secret: string | undefined): void {
  current = secret === undefined ? undefined : { config, key: new TextEncoder().encode(secret) };
}

function settings(): JwtSettings {
  if (current === undefined) {
    throw new Error(
      "websec-kit: Call websec() first (with JWT_SECRET in env.requiredSecrets) before signToken/verifyToken.",
    );
  }
  return current;
}

/**
 * Signs a short-lived HMAC token (HS256 by default) with JWT_SECRET. Sets
 * iat and exp (jwt.expiresIn, "15m" by default), plus iss/aud when configured.
 */
export async function signToken(claims: JWTPayload): Promise<string> {
  const { config, key } = settings();
  let builder = new SignJWT(claims)
    .setProtectedHeader({ alg: config.algorithm, typ: "JWT" })
    .setIssuedAt()
    .setExpirationTime(config.expiresIn);
  if (config.issuer !== undefined) builder = builder.setIssuer(config.issuer);
  if (config.audience !== undefined) builder = builder.setAudience(config.audience);
  return builder.sign(key);
}

/**
 * Verifies signature, algorithm, expiry, issuer and audience. Only the ONE
 * configured algorithm is accepted, which blocks `alg: none` and
 * HMAC/RSA confusion attacks. exp and iat are required, and a token older
 * than jwt.expiresIn is refused even if its own exp is later.
 */
export async function verifyToken(token: string): Promise<JWTPayload> {
  const { config, key } = settings();
  try {
    const { payload } = await jwtVerify(token, key, {
      algorithms: [config.algorithm],
      ...(config.issuer === undefined ? {} : { issuer: config.issuer }),
      ...(config.audience === undefined ? {} : { audience: config.audience }),
      clockTolerance: config.clockToleranceSec,
      // A token signed with our key but for a longer life (another purpose,
      // a refresh token) is refused: no token may be older than expiresIn.
      maxTokenAge: config.expiresIn,
      requiredClaims: ["exp", "iat"],
    });
    return payload;
  } catch {
    throw new TokenError("Invalid or expired token.");
  }
}
