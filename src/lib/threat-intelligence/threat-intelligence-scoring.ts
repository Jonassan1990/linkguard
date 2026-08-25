/**
 * Centralized deterministic scoring for threat-intelligence evidence.
 *
 * Static URL heuristics and threat intelligence are scored separately,
 * then combined in the risk engine.
 */

import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";

function clampScore(value: number): number {
  if (Number.isNaN(value) || !Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}

/** Maximum points threat intelligence can add on top of static analysis. */
export const THREAT_INTELLIGENCE_MAX_SCORE = 70;

/** Per-engine weight when VirusTotal reports malicious detections. */
export const MALICIOUS_ENGINE_WEIGHT = 7;

/** Per-engine weight when VirusTotal reports suspicious detections. */
export const SUSPICIOUS_ENGINE_WEIGHT = 4;

/** Unknown reputation (no VT report) — not treated as safe. */
export const NOT_FOUND_SCORE = 8;

/** Cap malicious contribution so a single provider cannot alone max the score. */
export const MALICIOUS_SCORE_CAP = 56;

/** Cap suspicious contribution. */
export const SUSPICIOUS_SCORE_CAP = 20;

/**
 * Compute additive threat-intelligence score from provider results.
 * Only "available" and "not-found" statuses affect scoring.
 * Unavailable / rate-limited / error / not-configured add zero.
 */
export function computeThreatIntelligenceScore(
  results: ThreatIntelligenceResult[],
): number {
  let total = 0;

  for (const result of results) {
    if (result.status === "available") {
      total += Math.min(
        result.malicious * MALICIOUS_ENGINE_WEIGHT,
        MALICIOUS_SCORE_CAP,
      );
      total += Math.min(
        result.suspicious * SUSPICIOUS_ENGINE_WEIGHT,
        SUSPICIOUS_SCORE_CAP,
      );
    } else if (result.status === "not-found") {
      total += NOT_FOUND_SCORE;
    }
  }

  return clampScore(Math.min(total, THREAT_INTELLIGENCE_MAX_SCORE));
}

export function hasMaliciousThreatIntelligence(
  results: ThreatIntelligenceResult[],
): boolean {
  return results.some(
    (result) => result.status === "available" && result.malicious > 0,
  );
}

export function hasSuspiciousThreatIntelligence(
  results: ThreatIntelligenceResult[],
): boolean {
  return results.some(
    (result) => result.status === "available" && result.suspicious > 0,
  );
}

export function isThreatIntelligenceUnavailable(
  results: ThreatIntelligenceResult[],
): boolean {
  return results.some((result) =>
    ["unavailable", "rate-limited", "error"].includes(result.status),
  );
}
