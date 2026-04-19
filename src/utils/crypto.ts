/**
 * AES-256-GCM symmetric encryption helpers.
 *
 * We pack each ciphertext as a single base64 string with the layout:
 *
 *   [ 12-byte IV ][ 16-byte AUTH TAG ][ N-byte CIPHERTEXT ]
 *
 * That keeps the DB schema simple (one `text` column), prevents the IV
 * from ever being reused (we generate a fresh one per encrypt call), and
 * makes the format self-describing — `decrypt()` can verify integrity
 * without any out-of-band metadata.
 *
 * GCM gives us authenticated encryption: any tampering with the stored
 * blob will throw on decrypt instead of silently producing garbage.
 */

import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  type CipherGCM,
  type DecipherGCM,
} from "crypto";
import { env } from "../config/env";

const ALGO = "aes-256-gcm";
const IV_LENGTH = 12; // 96-bit IV is the GCM standard
const TAG_LENGTH = 16; // 128-bit auth tag

const KEY = env.masterKey;

if (KEY.length !== 32) {
  // Defensive — env.ts already validates length, but double-check at runtime.
  throw new Error("[crypto] MASTER_ENCRYPTION_KEY must decode to exactly 32 bytes");
}

export function encrypt(plaintext: string): string {
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ALGO, KEY, iv) as CipherGCM;

  const ciphertext = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  return Buffer.concat([iv, tag, ciphertext]).toString("base64");
}

export function decrypt(payloadB64: string): string {
  const buf = Buffer.from(payloadB64, "base64");

  if (buf.length < IV_LENGTH + TAG_LENGTH + 1) {
    throw new Error("[crypto] Ciphertext payload too short / malformed");
  }

  const iv = buf.subarray(0, IV_LENGTH);
  const tag = buf.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH);
  const ciphertext = buf.subarray(IV_LENGTH + TAG_LENGTH);

  const decipher = createDecipheriv(ALGO, KEY, iv) as DecipherGCM;
  decipher.setAuthTag(tag);

  const plaintext = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);

  return plaintext.toString("utf8");
}
