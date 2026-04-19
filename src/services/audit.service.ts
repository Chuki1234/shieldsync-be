/**
 * Password audit service.
 *
 *   - `scoreStrength(password)` — wraps zxcvbn and returns a normalised
 *     report (score 0-4, crack-time estimate, warning + suggestions).
 *
 *   - `auditPassword(password)` — combines strength scoring with a leak
 *     check (delegated to `leak.service.ts` → Enzoic) and returns the
 *     combined report consumed by the FE.
 *
 * Zero-knowledge note: the raw password is held only in function-local
 * variables for the duration of the request and is never logged.
 */

import zxcvbn from "zxcvbn";
import { checkBreached, type BreachReport } from "./leak.service";

export type StrengthReport = {
  score: 0 | 1 | 2 | 3 | 4;
  label: "Very weak" | "Weak" | "Fair" | "Strong" | "Very strong";
  guessesLog10: number;
  crackTimeDisplay: string;
  warning: string;
  suggestions: string[];
};

export type AuditReport = {
  strength: StrengthReport;
  breach: BreachReport;
  /** Convenience flag for the FE: true if the user should rotate immediately. */
  recommendRotation: boolean;
};

const SCORE_LABELS: StrengthReport["label"][] = [
  "Very weak",
  "Weak",
  "Fair",
  "Strong",
  "Very strong",
];

export function scoreStrength(password: string): StrengthReport {
  const r = zxcvbn(password);
  const score = r.score as 0 | 1 | 2 | 3 | 4;

  return {
    score,
    label: SCORE_LABELS[score],
    guessesLog10: r.guesses_log10,
    crackTimeDisplay: String(
      r.crack_times_display.offline_slow_hashing_1e4_per_second,
    ),
    warning: r.feedback.warning || "",
    suggestions: r.feedback.suggestions || [],
  };
}

export async function auditPassword(password: string): Promise<AuditReport> {
  // Strength scoring is sync/CPU-bound; leak check is async/network-bound —
  // launch the latter in parallel.
  const strength = scoreStrength(password);
  const breach = await checkBreached(password);

  // Recommend rotation if breached OR weaker than "Strong" (score < 3).
  // If the leak check is unavailable, base the recommendation on strength only.
  const recommendRotation = breach.pwned || strength.score < 3;

  return { strength, breach, recommendRotation };
}
