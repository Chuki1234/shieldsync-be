/**
 * Centralised environment loader.
 *
 * - Loads `.env` ONCE (idempotent).
 * - Validates required secrets at boot so we fail fast instead of crashing
 *   deep inside a request handler.
 * - Exposes a strongly-typed `env` object — no `process.env.X!` sprinkled
 *   around the codebase.
 *
 * Backward compatibility:
 *   - `MASTER_KEY`         (old) ↔ `MASTER_ENCRYPTION_KEY` (new, preferred)
 *   - `CORS_ORIGINS` (csv) (old) ↔ `CORS_ORIGIN`           (new, preferred)
 */

import dotenv from "dotenv";
import { Buffer } from "buffer";

dotenv.config();

function required(name: string, alt?: string): string {
  const v = process.env[name] ?? (alt ? process.env[alt] : undefined);
  if (!v || v.trim() === "") {
    const hint = alt ? ` (or legacy ${alt})` : "";
    throw new Error(
      `[env] Missing required environment variable: ${name}${hint}. ` +
        `Check your .env file (see .env.example).`,
    );
  }
  return v;
}

function optional(name: string, fallback: string): string {
  const v = process.env[name];
  return v && v.trim() !== "" ? v : fallback;
}

/**
 * Resolve the AES-256 master key.
 *
 * Accepts EITHER:
 *   - 64 hex characters (32 raw bytes), OR
 *   - any 32-character UTF-8 string (32 raw bytes — what the public spec
 *     and the .env.example describe).
 *
 * Returns the raw 32-byte Buffer.
 */
function resolveMasterKey(): Buffer {
  const raw = required("MASTER_ENCRYPTION_KEY", "MASTER_KEY");

  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }

  const utf8 = Buffer.from(raw, "utf8");
  if (utf8.length === 32) {
    return utf8;
  }

  throw new Error(
    "[env] MASTER_ENCRYPTION_KEY must be either a 32-character UTF-8 string " +
      "OR 64 hex characters (32 bytes). Generate one with: " +
      "node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"",
  );
}

function resolveCorsOrigins(): string[] {
  // Prefer the new singular CORS_ORIGIN; fall back to the old plural CSV.
  const single = process.env.CORS_ORIGIN;
  const multi = process.env.CORS_ORIGINS;
  const raw = single ?? multi ?? "http://localhost:3000";

  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export const env = {
  nodeEnv: optional("NODE_ENV", "development"),
  port: parseInt(optional("PORT", "5000"), 10),

  corsOrigins: resolveCorsOrigins(),

  supabase: {
    url: required("SUPABASE_URL"),
    serviceRoleKey: required("SUPABASE_SERVICE_ROLE_KEY"),
    anonKey: required("SUPABASE_ANON_KEY"),
  },

  // 32-byte raw key (Buffer). Validated at boot.
  masterKey: resolveMasterKey(),

  enzoic: {
    apiKey: required("ENZOIC_API_KEY"),
    apiSecret: required("ENZOIC_API_SECRET"),
    base: optional("ENZOIC_API_BASE", "https://api.enzoic.com/v1"),
    userAgent: optional("ENZOIC_USER_AGENT", "ShieldSync-Backend/0.2"),
  },
} as const;

export const isProd = env.nodeEnv === "production";
