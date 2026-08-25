/**
 * Google Web Risk Lookup API (read-only).
 *
 * SECURITY:
 * - Only calls the official Google Web Risk API — never fetch(userProvidedUrl).
 * - Uses GET /v1/uris:search for threat-list lookup.
 * - Never logs API keys, submitted URLs, or request URLs containing user input.
 */

import { GOOGLE_WEB_RISK_TIMEOUT_MS } from "@/config/security";
import type { ThreatIntelligenceProvider } from "@/lib/threat-intelligence/provider";
import type {
  GoogleWebRiskThreatType,
  ThreatIntelligenceResult,
} from "@/lib/threat-intelligence/types";

const GOOGLE_WEB_RISK_API_BASE = "https://webrisk.googleapis.com/v1";

const SEARCH_THREAT_TYPES: GoogleWebRiskThreatType[] = [
  "MALWARE",
  "SOCIAL_ENGINEERING",
  "UNWANTED_SOFTWARE",
];

const VALID_THREAT_TYPES = new Set<string>([
  ...SEARCH_THREAT_TYPES,
  "SOCIAL_ENGINEERING_EXTENDED_COVERAGE",
]);

function emptyCounts(): Pick<
  ThreatIntelligenceResult,
  "malicious" | "suspicious" | "harmless" | "undetected"
> {
  return {
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
  };
}

function notConfiguredResult(): ThreatIntelligenceResult {
  return {
    provider: "google-web-risk",
    status: "not-configured",
    threats: [],
    ...emptyCounts(),
    message:
      "Google Web Risk is not configured. Static analysis results are still available.",
  };
}

function unavailableResult(message: string): ThreatIntelligenceResult {
  return {
    provider: "google-web-risk",
    status: "unavailable",
    threats: [],
    ...emptyCounts(),
    message,
  };
}

function errorResult(message: string): ThreatIntelligenceResult {
  return {
    provider: "google-web-risk",
    status: "error",
    threats: [],
    ...emptyCounts(),
    message,
  };
}

function normalizeThreatType(raw: string): GoogleWebRiskThreatType | null {
  if (raw === "SOCIAL_ENGINEERING_EXTENDED_COVERAGE") {
    return "SOCIAL_ENGINEERING";
  }
  if (
    raw === "MALWARE" ||
    raw === "SOCIAL_ENGINEERING" ||
    raw === "UNWANTED_SOFTWARE"
  ) {
    return raw;
  }
  return null;
}

function parseThreatTypes(raw: unknown): GoogleWebRiskThreatType[] | null {
  if (!Array.isArray(raw)) return null;

  const threats = new Set<GoogleWebRiskThreatType>();
  for (const entry of raw) {
    if (typeof entry !== "string" || !VALID_THREAT_TYPES.has(entry)) {
      continue;
    }
    const normalized = normalizeThreatType(entry);
    if (normalized) {
      threats.add(normalized);
    }
  }

  return Array.from(threats);
}

function buildSearchUrl(apiKey: string, uri: string): string {
  const params = new URLSearchParams();
  params.append("uri", uri);
  for (const threatType of SEARCH_THREAT_TYPES) {
    params.append("threatTypes", threatType);
  }
  params.append("key", apiKey);
  return `${GOOGLE_WEB_RISK_API_BASE}/uris:search?${params.toString()}`;
}

export interface GoogleWebRiskClientOptions {
  apiKey?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export class GoogleWebRiskProvider implements ThreatIntelligenceProvider {
  readonly name = "google-web-risk" as const;

  private readonly apiKey: string | undefined;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: GoogleWebRiskClientOptions = {}) {
    this.apiKey = options.apiKey ?? process.env.GOOGLE_WEB_RISK_API_KEY;
    this.timeoutMs = options.timeoutMs ?? GOOGLE_WEB_RISK_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async lookup(url: string): Promise<ThreatIntelligenceResult> {
    if (!this.apiKey?.trim()) {
      return notConfiguredResult();
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(
        buildSearchUrl(this.apiKey, url),
        {
          method: "GET",
          headers: { Accept: "application/json" },
          signal: controller.signal,
        },
      );

      if (response.status === 429) {
        return {
          provider: "google-web-risk",
          status: "rate-limited",
          threats: [],
          ...emptyCounts(),
          message:
            "Google Web Risk rate limit reached. Static analysis results are still available.",
        };
      }

      if (response.status === 401 || response.status === 403) {
        return errorResult(
          "Google Web Risk rejected the API key. Static analysis results are still available.",
        );
      }

      if (response.status === 400) {
        return errorResult(
          "Google Web Risk rejected the lookup request. Static analysis results are still available.",
        );
      }

      if (response.status >= 500 || response.status === 503) {
        return unavailableResult(
          "Google Web Risk could not be checked. Static analysis results are still available.",
        );
      }

      if (!response.ok) {
        return errorResult(
          "Google Web Risk returned an unexpected response. Static analysis results are still available.",
        );
      }

      let payload: unknown;
      try {
        payload = await response.json();
      } catch {
        return errorResult(
          "Google Web Risk returned an unreadable response. Static analysis results are still available.",
        );
      }

      if (!payload || typeof payload !== "object") {
        return errorResult(
          "Google Web Risk returned an unexpected response. Static analysis results are still available.",
        );
      }

      const threat = (payload as { threat?: unknown }).threat;
      if (threat === undefined) {
        return {
          provider: "google-web-risk",
          status: "available",
          threats: [],
          ...emptyCounts(),
        };
      }

      if (!threat || typeof threat !== "object") {
        return errorResult(
          "Google Web Risk returned an unexpected response. Static analysis results are still available.",
        );
      }

      const threats = parseThreatTypes(
        (threat as { threatTypes?: unknown }).threatTypes,
      );
      if (threats === null) {
        return errorResult(
          "Google Web Risk returned an unexpected response. Static analysis results are still available.",
        );
      }

      return {
        provider: "google-web-risk",
        status: "available",
        threats,
        ...emptyCounts(),
      };
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        return unavailableResult(
          "Google Web Risk timed out. Static analysis results are still available.",
        );
      }
      return unavailableResult(
        "Google Web Risk could not be checked. Static analysis results are still available.",
      );
    } finally {
      clearTimeout(timeout);
    }
  }
}

export function createGoogleWebRiskProvider(
  options?: GoogleWebRiskClientOptions,
): GoogleWebRiskProvider {
  return new GoogleWebRiskProvider(options);
}
