/**
 * VirusTotal API v3 URL report lookup (read-only).
 *
 * SECURITY:
 * - Only calls the official VirusTotal API — never fetch(userProvidedUrl).
 * - Does NOT submit URLs for new scans (no POST /urls).
 * - Never logs API keys or full submitted URLs.
 */

import { VIRUSTOTAL_TIMEOUT_MS } from "@/config/security";
import type { ThreatIntelligenceProvider } from "@/lib/threat-intelligence/provider";
import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";

const VIRUSTOTAL_API_BASE = "https://www.virustotal.com/api/v3";

export function encodeUrlForVirusTotal(url: string): string {
  return Buffer.from(url, "utf-8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function notConfiguredResult(): ThreatIntelligenceResult {
  return {
    provider: "virustotal",
    status: "not-configured",
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
    message:
      "VirusTotal is not configured. Static analysis results are still available.",
  };
}

function parseAnalysisDate(raw: unknown): string | undefined {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return undefined;
  try {
    return new Date(raw * 1000).toISOString().slice(0, 10);
  } catch {
    return undefined;
  }
}

function parseStats(raw: unknown): Pick<
  ThreatIntelligenceResult,
  "malicious" | "suspicious" | "harmless" | "undetected"
> | null {
  if (!raw || typeof raw !== "object") return null;
  const stats = raw as Record<string, unknown>;
  const malicious = stats.malicious;
  const suspicious = stats.suspicious;
  const harmless = stats.harmless;
  const undetected = stats.undetected;

  if (
    typeof malicious !== "number" ||
    typeof suspicious !== "number" ||
    typeof harmless !== "number" ||
    typeof undetected !== "number"
  ) {
    return null;
  }

  return {
    malicious: Math.max(0, Math.floor(malicious)),
    suspicious: Math.max(0, Math.floor(suspicious)),
    harmless: Math.max(0, Math.floor(harmless)),
    undetected: Math.max(0, Math.floor(undetected)),
  };
}

function unavailableResult(message: string): ThreatIntelligenceResult {
  return {
    provider: "virustotal",
    status: "unavailable",
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
    message,
  };
}

function errorResult(message: string): ThreatIntelligenceResult {
  return {
    provider: "virustotal",
    status: "error",
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
    message,
  };
}

export interface VirusTotalClientOptions {
  apiKey?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export class VirusTotalProvider implements ThreatIntelligenceProvider {
  readonly name = "virustotal" as const;

  private readonly apiKey: string | undefined;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: VirusTotalClientOptions = {}) {
    this.apiKey = options.apiKey ?? process.env.VIRUSTOTAL_API_KEY;
    this.timeoutMs = options.timeoutMs ?? VIRUSTOTAL_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async lookup(url: string): Promise<ThreatIntelligenceResult> {
    if (!this.apiKey?.trim()) {
      return notConfiguredResult();
    }

    const urlId = encodeUrlForVirusTotal(url);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(
        `${VIRUSTOTAL_API_BASE}/urls/${urlId}`,
        {
          method: "GET",
          headers: {
            "x-apikey": this.apiKey,
            Accept: "application/json",
          },
          signal: controller.signal,
        },
      );

      if (response.status === 404) {
        return {
          provider: "virustotal",
          status: "not-found",
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          undetected: 0,
          message:
            "No VirusTotal report exists for this URL. Absence of a report is not proof the URL is safe.",
        };
      }

      if (response.status === 429) {
        return {
          provider: "virustotal",
          status: "rate-limited",
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          undetected: 0,
          message:
            "VirusTotal rate limit reached. Static analysis results are still available.",
        };
      }

      if (response.status === 401 || response.status === 403) {
        return errorResult(
          "VirusTotal rejected the API key. Static analysis results are still available.",
        );
      }

      if (response.status >= 500 || response.status === 503) {
        return unavailableResult(
          "VirusTotal could not be checked. Static analysis results are still available.",
        );
      }

      if (!response.ok) {
        return errorResult(
          "VirusTotal returned an unexpected response. Static analysis results are still available.",
        );
      }

      let payload: unknown;
      try {
        payload = await response.json();
      } catch {
        return errorResult(
          "VirusTotal returned an unreadable response. Static analysis results are still available.",
        );
      }

      if (!payload || typeof payload !== "object") {
        return errorResult(
          "VirusTotal returned an unexpected response. Static analysis results are still available.",
        );
      }

      const data = (payload as { data?: unknown }).data;
      if (!data || typeof data !== "object") {
        return errorResult(
          "VirusTotal returned an unexpected response. Static analysis results are still available.",
        );
      }

      const attributes = (data as { attributes?: unknown }).attributes;
      if (!attributes || typeof attributes !== "object") {
        return errorResult(
          "VirusTotal returned an unexpected response. Static analysis results are still available.",
        );
      }

      const stats = parseStats(
        (attributes as { last_analysis_stats?: unknown }).last_analysis_stats,
      );
      if (!stats) {
        return errorResult(
          "VirusTotal returned an unexpected response. Static analysis results are still available.",
        );
      }

      const reputationRaw = (attributes as { reputation?: unknown }).reputation;
      const reputation =
        typeof reputationRaw === "number" && Number.isFinite(reputationRaw)
          ? reputationRaw
          : undefined;

      return {
        provider: "virustotal",
        status: "available",
        ...stats,
        reputation,
        lastAnalysisDate: parseAnalysisDate(
          (attributes as { last_analysis_date?: unknown }).last_analysis_date,
        ),
      };
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        return unavailableResult(
          "VirusTotal timed out. Static analysis results are still available.",
        );
      }
      return unavailableResult(
        "VirusTotal could not be checked. Static analysis results are still available.",
      );
    } finally {
      clearTimeout(timeout);
    }
  }
}

export function createVirusTotalProvider(
  options?: VirusTotalClientOptions,
): VirusTotalProvider {
  return new VirusTotalProvider(options);
}
