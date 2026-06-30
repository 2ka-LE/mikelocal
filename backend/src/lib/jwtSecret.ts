import * as crypto from "crypto";

/**
 * Single source of truth for the HS256 signing secret used by both the
 * session JWTs (`auth/local.ts`) and the file-download tokens (`lib/storage.ts`).
 *
 * The secret arrives as hex in JWT_SECRET. Electron mints 32 random bytes per
 * launch and injects it at spawn (`electron/backend.ts`); standalone dev runs
 * read it from `.env`.
 */

export const MIN_SECRET_BYTES = 32;

/**
 * Decode and validate the signing secret from JWT_SECRET (hex).
 *
 * `Buffer.from(x, "hex")` silently produces a short/empty buffer for non-hex
 * or odd-length input, so the length guard — not the parse — is what actually
 * protects us from a weak key.
 */
export function getJwtSecret(): Buffer {
  const raw = process.env.JWT_SECRET;
  if (!raw) {
    throw new Error("JWT_SECRET is not configured");
  }
  const buf = Buffer.from(raw, "hex");
  if (buf.length < MIN_SECRET_BYTES) {
    throw new Error(
      `JWT_SECRET must be at least ${MIN_SECRET_BYTES} bytes of hex ` +
        `(decoded to ${buf.length} bytes — check it is valid hex and long enough)`,
    );
  }
  return buf;
}

/**
 * Validate JWT_SECRET at boot so a misconfiguration fails fast with a clear
 * message instead of surfacing later as a confusing per-request 401.
 *
 * Under Electron (signalled by WORKSPACE_PATH) a missing/invalid secret is a
 * real bug — exit so the launcher notices. In standalone dev runs we generate
 * a random per-process secret so the backend is usable for local API testing
 * without manual setup; set JWT_SECRET in `backend/.env` if you need a fixed
 * secret to mint tokens out-of-band.
 */
export function ensureJwtSecret(): void {
  try {
    getJwtSecret();
    return;
  } catch (err) {
    if (process.env.WORKSPACE_PATH) {
      console.error("[startup]", (err as Error).message);
      process.exit(1);
    }
    process.env.JWT_SECRET = crypto.randomBytes(MIN_SECRET_BYTES).toString("hex");
    console.warn(
      "[startup] JWT_SECRET missing or invalid; generated a random per-process " +
        "secret for standalone dev. Tokens are valid only until this process " +
        "exits. Set JWT_SECRET in backend/.env to use a fixed secret.",
    );
  }
}
