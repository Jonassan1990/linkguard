/**
 * Centralized deterministic scoring for threat-intelligence evidence.
 *
 * Static URL heuristics and threat intelligence are scored separately,
 * then combined in the risk engine.
 *
 * Scoring decisions (Phase 2B):
 * - VirusTotal malicious engines: +7 each (cap 56); suspicious: +4 each (cap 20)
 * - VirusTotal not-found: +8 (unknown coverage — not treated as safe)
 * - Google Web Risk MALWARE: +50; SOCIAL_ENGINEERING: +50; UNWANTED_SOFTWARE: +35
 * - Malware-class evidence is deduplicated across VT malicious counts and GWR MALWARE (max, not sum)
 * - Total TI contribution capped at THREAT_INTELLIGENCE_MAX_SCORE (80)
 *
 * Technical debt: future versions should separate Risk from Confidence/Coverage so
 * unknown/unavailable intelligence reduces confidence without increasing risk score.
 */

import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";

function clampScore(value: number): number {
  if (Number.isNaN(value) || !Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}

/** Maximum points threat intelligence can add on top of static analysis. */
export const THREAT_INTELLIGENCE_MAX_SCORE = 80;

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

/** Google Web Risk category weights. */
export const GWR_MALWARE_SCORE = 50;
export const GWR_SOCIAL_ENGINEERING_SCORE = 50;
export const GWR_UNWANTED_SOFTWARE_SCORE = 35;

/** Per-provider cap for summed Google Web Risk category weights. */
export const GWR_PROVIDER_SCORE_CAP = 75;

interface VirusTotalScoreParts {
  malware: number;
  suspicious: number;
  notFound: number;
}

interface GoogleWebRiskScoreParts {
  malware: number;
  socialEngineering: number;
  unwantedSoftware: number;
}

function scoreVirusTotalParts(
  result: ThreatIntelligenceResult | undefined,
): VirusTotalScoreParts {
  if (!result || result.provider !== "virustotal") {
    return { malware: 0, suspicious: 0, notFound: 0 };
  }

  if (result.status === "available") {
    return {
      malware: Math.min(
        result.malicious * MALICIOUS_ENGINE_WEIGHT,
        MALICIOUS_SCORE_CAP,
      ),
      suspicious: Math.min(
        result.suspicious * SUSPICIOUS_ENGINE_WEIGHT,
        SUSPICIOUS_SCORE_CAP,
      ),
      notFound: 0,
    };
  }

  if (result.status === "not-found") {
    return { malware: 0, suspicious: 0, notFound: NOT_FOUND_SCORE };
  }

  return { malware: 0, suspicious: 0, notFound: 0 };
}

function scoreGoogleWebRiskParts(
  result: ThreatIntelligenceResult | undefined,
): GoogleWebRiskScoreParts {
  if (
    !result ||
    result.provider !== "google-web-risk" ||
    result.status !== "available"
  ) {
    return { malware: 0, socialEngineering: 0, unwantedSoftware: 0 };
  }

  const threats = result.threats ?? [];
  const malware = threats.includes("MALWARE") ? GWR_MALWARE_SCORE : 0;
  const socialEngineering = threats.includes("SOCIAL_ENGINEERING")
    ? GWR_SOCIAL_ENGINEERING_SCORE
    : 0;
  const unwantedSoftware = threats.includes("UNWANTED_SOFTWARE")
    ? GWR_UNWANTED_SOFTWARE_SCORE
    : 0;

  const rawTotal = malware + socialEngineering + unwantedSoftware;
  if (rawTotal === 0) {
    return { malware: 0, socialEngineering: 0, unwantedSoftware: 0 };
  }

  const scale = rawTotal > GWR_PROVIDER_SCORE_CAP
    ? GWR_PROVIDER_SCORE_CAP / rawTotal
    : 1;

  return {
    malware: Math.round(malware * scale),
    socialEngineering: Math.round(socialEngineering * scale),
    unwantedSoftware: Math.round(unwantedSoftware * scale),
  };
}

/**
 * Compute additive threat-intelligence score from provider results.
 * Provider failures (unavailable / rate-limited / error / not-configured) add zero.
 * Google Web Risk no-match (available with empty threats) adds zero.
 */
export function computeThreatIntelligenceScore(
  results: ThreatIntelligenceResult[],
): number {
  const vt = results.find((result) => result.provider === "virustotal");
  const gwr = results.find((result) => result.provider === "google-web-risk");

  const vtParts = scoreVirusTotalParts(vt);
  const gwrParts = scoreGoogleWebRiskParts(gwr);

  const combinedMalware = Math.max(vtParts.malware, gwrParts.malware);
  const total =
    combinedMalware +
    vtParts.suspicious +
    vtParts.notFound +
    gwrParts.socialEngineering +
    gwrParts.unwantedSoftware;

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

export function hasGoogleWebRiskThreatMatches(
  results: ThreatIntelligenceResult[],
): boolean {
  return results.some(
    (result) =>
      result.provider === "google-web-risk" &&
      result.status === "available" &&
      (result.threats?.length ?? 0) > 0,
  );
}

export function isThreatIntelligenceUnavailable(
  results: ThreatIntelligenceResult[],
): boolean {
  return results.some((result) =>
    ["unavailable", "rate-limited", "error"].includes(result.status),
  );
}
