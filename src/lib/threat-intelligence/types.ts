/**
 * Normalized threat-intelligence results.
 *
 * LinkGuard uses its own schema — never expose raw provider responses to clients.
 */

export type ThreatIntelligenceProviderName = "virustotal" | "google-web-risk";

export type ThreatIntelligenceStatus =
  | "available"
  | "not-found"
  | "unavailable"
  | "rate-limited"
  | "error"
  | "not-configured";

/** Official Google Web Risk Lookup API threat categories. */
export type GoogleWebRiskThreatType =
  | "MALWARE"
  | "SOCIAL_ENGINEERING"
  | "UNWANTED_SOFTWARE";

export interface ThreatIntelligenceResult {
  provider: ThreatIntelligenceProviderName;
  status: ThreatIntelligenceStatus;
  /** VirusTotal engine counts — meaningful when provider is virustotal and status is available. */
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation?: number;
  lastAnalysisDate?: string;
  /** Google Web Risk matches — meaningful when provider is google-web-risk and status is available. */
  threats?: GoogleWebRiskThreatType[];
  /** User-facing detail when the provider could not return a report. */
  message?: string;
}
