/**
 * Centralized deterministic risk engine.
 *
 * Static URL heuristics and threat-intelligence evidence are scored
 * separately, then combined here as the single scoring authority.
 */

import { RISK_BANDS } from "@/config/security";
import {
  computeThreatIntelligenceScore,
  hasGoogleWebRiskThreatMatches,
  hasMaliciousThreatIntelligence,
  hasSuspiciousThreatIntelligence,
  isThreatIntelligenceUnavailable,
} from "@/lib/threat-intelligence/threat-intelligence-scoring";
import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";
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

export function aggregateStaticScore(checks: SecurityCheckResult[]): number {
  const total = checks.reduce((sum, check) => sum + check.scoreImpact, 0);
  return clampScore(total);
}

/** @deprecated Use aggregateStaticScore — kept for existing tests. */
export function aggregateScore(checks: SecurityCheckResult[]): number {
  return aggregateStaticScore(checks);
}

export function buildRecommendation(
  classification: RiskClassification,
  checks: SecurityCheckResult[],
  threatIntelligence: ThreatIntelligenceResult[] = [],
): string {
  const dangers = checks.filter((c) => c.status === "danger");
  const warns = checks.filter((c) => c.status === "warn");
  const maliciousTi = hasMaliciousThreatIntelligence(threatIntelligence);
  const suspiciousTi = hasSuspiciousThreatIntelligence(threatIntelligence);
  const googleThreats = hasGoogleWebRiskThreatMatches(threatIntelligence);
  const tiUnavailable = isThreatIntelligenceUnavailable(threatIntelligence);

  if (maliciousTi) {
    return "Multiple security vendors reported this URL as malicious in threat-intelligence databases. Do not open this link.";
  }

  if (googleThreats) {
    return "Google Web Risk reported known threats for this URL. Do not open this link unless you can independently verify it through other means.";
  }

  if (suspiciousTi) {
    return "Threat-intelligence providers flagged suspicious detections for this URL. Treat it as potentially unsafe even if static URL checks look benign.";
  }

  switch (classification) {
    case "low-risk":
      if (tiUnavailable) {
        return "No obvious URL-level threats were detected in static analysis. Threat intelligence could not be verified — this is not proof the destination is safe.";
      }
      return "No obvious URL-level threats were detected in static analysis. This is not a guarantee the destination is safe — LinkGuard only inspected the URL string and any available threat-intelligence reports.";
    case "caution":
      return warns.length > 0
        ? "Some caution indicators were found at the URL level. Verify the destination carefully before opening the link."
        : "Minor URL-level concerns were noted. Proceed only if you trust the source of this link.";
    case "suspicious":
      return "Multiple suspicious URL-level patterns were detected. Do not open this link unless you can independently confirm the destination.";
    case "high-risk":
      return dangers.length > 0
        ? "High-risk URL patterns were detected. Do not open this link. Treat it as potentially malicious or deceptive until proven otherwise through other means."
        : "The URL scored in the high-risk range based on static and threat-intelligence indicators. Do not open it without strong independent verification.";
    default: {
      const _exhaustive: never = classification;
      return _exhaustive;
    }
  }
}

/**
 * Produce the final scan analysis payload from static checks and
 * optional threat-intelligence evidence.
 */
export function evaluateRisk(
  normalizedUrl: string,
  hostname: string,
  checks: SecurityCheckResult[],
  threatIntelligence: ThreatIntelligenceResult[] = [],
): ScanAnalysisResult {
  const staticScore = aggregateStaticScore(checks);
  const threatScore = computeThreatIntelligenceScore(threatIntelligence);
  const score = clampScore(staticScore + threatScore);
  const classification = classifyScore(score);
  const recommendation = buildRecommendation(
    classification,
    checks,
    threatIntelligence,
  );

  return {
    normalizedUrl,
    hostname,
    score,
    classification,
    checks,
    threatIntelligence,
    recommendation,
  };
}
