/**
 * Leak-detection service — provider-agnostic façade with an Enzoic backend.
 *
 * ───────────────────────────────────────────────────────────────────────────
 *  PROVIDER:   Enzoic Passwords API  (https://api.enzoic.com/v1/passwords)
 * ───────────────────────────────────────────────────────────────────────────
 *
 *  K-ANONYMITY MODEL
 *  -----------------
 *  We never send the raw password — and we never send its full hash either.
 *  We compute SHA-256(password) locally, then send only the FIRST 10 hex
 *  characters of that hash to Enzoic. Enzoic returns up to ~hundreds of
 *  candidate full hashes that share that prefix; we then compare locally.
 *
 *  Note: HIBP's classic K-Anonymity uses 5 chars of SHA-1. Enzoic's modern
 *  API uses 10 chars of SHA-256. The principle is identical (only a partial
 *  hash leaves the server) — Enzoic's prefix is longer because SHA-256 is
 *  a larger hash space; the privacy guarantee is preserved.
 *
 *  FALLBACK BEHAVIOUR
 *  ------------------
 *  Enzoic problems are isolated — we throw a typed `LeakProviderError`
 *  rather than crashing the request. The audit controller catches it and
 *  returns a clear `breach.status = "unavailable"` to the FE so the user
 *  still gets the strength report.
 */

import axios, { AxiosError } from "axios";
import { createHash } from "crypto";
import { env } from "../config/env";

export type BreachStatus = "safe" | "pwned" | "unavailable";

export type BreachReport = {
  status: BreachStatus;
  pwned: boolean;
  count: number;
  /** Human-readable explanation when `status === "unavailable"`. */
  message?: string;
  provider: "enzoic";
};

export class LeakProviderError extends Error {
  constructor(
    message: string,
    public readonly cause?: unknown,
  ) {
    super(message);
    this.name = "LeakProviderError";
  }
}

/** First 10 hex chars of SHA-256(password), uppercased — what Enzoic expects. */
function sha256PartialPrefix(password: string): { prefix: string; full: string } {
  const full = createHash("sha256")
    .update(password, "utf8")
    .digest("hex")
    .toUpperCase();
  return { prefix: full.slice(0, 10), full };
}

type EnzoicCandidate = {
  sha256: string;
  revealedInExposure?: boolean;
  exposureCount?: number;
};

type EnzoicResponse = {
  candidates?: EnzoicCandidate[];
};

const enzoicAuthHeader =
  "Basic " +
  Buffer.from(`${env.enzoic.apiKey}:${env.enzoic.apiSecret}`).toString(
    "base64",
  );

/**
 * Query the Enzoic Passwords API (K-Anonymity endpoint).
 *
 * Returns:
 *   - { status: "safe",  pwned: false } if no candidate matched our full hash
 *   - { status: "pwned", pwned: true, count } if a candidate matched
 *   - { status: "unavailable", message } if Enzoic is misconfigured / down
 *     (API key invalid, quota exceeded, network error, etc).
 */
export async function checkBreached(password: string): Promise<BreachReport> {
  if (!password) {
    return { status: "safe", pwned: false, count: 0, provider: "enzoic" };
  }

  const { prefix, full } = sha256PartialPrefix(password);

  try {
    const res = await axios.post<EnzoicResponse>(
      `${env.enzoic.base}/passwords`,
      { partialSHA256: prefix },
      {
        headers: {
          Authorization: enzoicAuthHeader,
          "Content-Type": "application/json",
          "User-Agent": env.enzoic.userAgent,
        },
        timeout: 8000,
        // 404 is a documented "no candidates" response — treat as safe, not error.
        validateStatus: (s) => s === 200 || s === 404,
      },
    );

    if (res.status === 404) {
      return { status: "safe", pwned: false, count: 0, provider: "enzoic" };
    }

    const candidates = res.data?.candidates ?? [];
    const match = candidates.find(
      (c) => c.sha256?.toUpperCase() === full,
    );

    if (!match) {
      return { status: "safe", pwned: false, count: 0, provider: "enzoic" };
    }

    return {
      status: "pwned",
      pwned: true,
      count: match.exposureCount ?? 1,
      provider: "enzoic",
    };
  } catch (err) {
    return mapEnzoicError(err);
  }
}

function mapEnzoicError(err: unknown): BreachReport {
  const ax = err as AxiosError;
  const code = ax.response?.status;

  let message: string;
  if (code === 401 || code === 403) {
    message =
      "Enzoic credentials rejected (check ENZOIC_API_KEY / ENZOIC_API_SECRET).";
  } else if (code === 429) {
    message = "Enzoic rate limit / quota exceeded — try again later.";
  } else if (ax.code === "ECONNABORTED") {
    message = "Enzoic request timed out.";
  } else if (code) {
    message = `Enzoic returned HTTP ${code}.`;
  } else {
    message = `Enzoic request failed: ${ax.code ?? "unknown error"}.`;
  }

  // Important: log server-side so we know about it, but never crash the request.
  console.warn(`[leak.enzoic] ${message}`);

  return {
    status: "unavailable",
    pwned: false,
    count: 0,
    message,
    provider: "enzoic",
  };
}
