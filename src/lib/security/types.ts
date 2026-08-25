/**
 * Shared security analysis types.
 *
 * Future scanners (domain intelligence, VirusTotal, Web Risk, AI,
 * isolated browser) should produce compatible CheckResult values
 * so the risk engine remains the single scoring authority.
 */

export type CheckStatus = "pass" | "info" | "warn" | "danger";

export type CheckSeverity = "none" | "low" | "medium" | "high" | "critical";

export type RiskClassification =
  | "low-risk"
  | "caution"
  | "suspicious"
  | "high-risk";

export interface SecurityCheckResult {
  id: string;
  status: CheckStatus;
  severity: CheckSeverity;
  /** Points added to the aggregate risk score (0–100 scale contributions). */
  scoreImpact: number;
  title: string;
  explanation: string;
}

export interface NormalizedUrlParts {
  href: string;
  protocol: string;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  hash: string;
  username: string;
  password: string;
  /** True when hostname is a literal IPv4 or IPv6 address. */
  isIpAddress: boolean;
}

export interface UrlValidationSuccess {
  ok: true;
  parsed: URL;
  normalized: NormalizedUrlParts;
}

export interface UrlValidationFailure {
  ok: false;
  code:
    | "empty"
    | "too_long"
    | "malformed"
    | "unsupported_scheme"
    | "blocked_target";
  message: string;
}

export type UrlValidationResult = UrlValidationSuccess | UrlValidationFailure;

/**
 * Extensible scanner interface for Phase 2+.
 * Phase 1 implements StaticUrlScanner only.
 * Remote fetching must never occur inside the Vercel app.
 */
export interface UrlScanner {
  readonly id: string;
  readonly name: string;
  analyze(url: NormalizedUrlParts): Promise<SecurityCheckResult[]> | SecurityCheckResult[];
}

import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";

export interface ScanAnalysisResult {
  normalizedUrl: string;
  hostname: string;
  score: number;
  classification: RiskClassification;
  /** Phase 1 static URL analysis checks only. */
  checks: SecurityCheckResult[];
  /** Phase 2A+ threat-intelligence provider results. */
  threatIntelligence: ThreatIntelligenceResult[];
  recommendation: string;
}

export interface ScanApiErrorBody {
  error: {
    code: string;
    message: string;
  };
}

export type ScanApiSuccessBody = ScanAnalysisResult;
