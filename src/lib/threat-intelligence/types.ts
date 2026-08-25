/**
 * Normalized threat-intelligence results.
 *
 * LinkGuard uses its own schema — never expose raw provider responses to clients.
 */

export type ThreatIntelligenceProviderName = "virustotal";

export type ThreatIntelligenceStatus =
  | "available"
  | "not-found"
  | "unavailable"
  | "rate-limited"
  | "error"
  | "not-configured";

export interface ThreatIntelligenceResult {
  provider: ThreatIntelligenceProviderName;
  status: ThreatIntelligenceStatus;
  /** Engine counts — only meaningful when status is "available". */
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation?: number;
  lastAnalysisDate?: string;
  /** User-facing detail when the provider could not return a report. */
  message?: string;
}
