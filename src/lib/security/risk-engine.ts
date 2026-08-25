/**
 * Centralized deterministic risk engine.
 *
 * All score aggregation and classification lives here so scanners
 * never scatter scoring rules across the codebase.
 */

import { RISK_BANDS } from "@/config/security";
import type {
  RiskClassification,
  ScanAnalysisResult,
  SecurityCheckResult,
} from "@/lib/security/types";

function clampScore(value: number): number {
  if (Number.isNaN(value) || !Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}

export function classifyScore(score: number): RiskClassification {
  const s = clampScore(score);
  if (s <= RISK_BANDS.low.max) return RISK_BANDS.low.label;
  if (s <= RISK_BANDS.caution.max) return RISK_BANDS.caution.label;
  if (s <= RISK_BANDS.suspicious.max) return RISK_BANDS.suspicious.label;
  return RISK_BANDS.high.label;
}

export function aggregateScore(checks: SecurityCheckResult[]): number {
  const total = checks.reduce((sum, check) => sum + check.scoreImpact, 0);
  return clampScore(total);
}

export function buildRecommendation(
  classification: RiskClassification,
  checks: SecurityCheckResult[],
): string {
  const dangers = checks.filter((c) => c.status === "danger");
  const warns = checks.filter((c) => c.status === "warn");

  switch (classification) {
    case "low-risk":
      return "No obvious URL-level threats were detected. This is not a guarantee the destination is safe — LinkGuard only inspected the URL string.";
    case "caution":
      return warns.length > 0
        ? "Some caution indicators were found at the URL level. Verify the destination carefully before opening the link."
        : "Minor URL-level concerns were noted. Proceed only if you trust the source of this link.";
    case "suspicious":
      return "Multiple suspicious URL-level patterns were detected. Do not open this link unless you can independently confirm the destination.";
    case "high-risk":
      return dangers.length > 0
        ? "High-risk URL patterns were detected. Do not open this link. Treat it as potentially malicious or deceptive until proven otherwise through other means."
        : "The URL scored in the high-risk range based on static indicators. Do not open it without strong independent verification.";
    default: {
      const _exhaustive: never = classification;
      return _exhaustive;
    }
  }
}

/**
 * Produce the final scan analysis payload from check results.
 */
export function evaluateRisk(
  normalizedUrl: string,
  hostname: string,
  checks: SecurityCheckResult[],
): ScanAnalysisResult {
  const score = aggregateScore(checks);
  const classification = classifyScore(score);
  const recommendation = buildRecommendation(classification, checks);

  return {
    normalizedUrl,
    hostname,
    score,
    classification,
    checks,
    recommendation,
  };
}
