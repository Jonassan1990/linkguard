import type { ThreatIntelligenceProvider } from "@/lib/threat-intelligence/provider";
import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";
import { createGoogleWebRiskProvider } from "@/lib/threat-intelligence/google-web-risk";
import { createVirusTotalProvider } from "@/lib/threat-intelligence/virustotal";

export type { ThreatIntelligenceProvider } from "@/lib/threat-intelligence/provider";
export type {
  GoogleWebRiskThreatType,
  ThreatIntelligenceResult,
  ThreatIntelligenceStatus,
} from "@/lib/threat-intelligence/types";
export {
  GoogleWebRiskProvider,
  createGoogleWebRiskProvider,
} from "@/lib/threat-intelligence/google-web-risk";
export {
  VirusTotalProvider,
  createVirusTotalProvider,
  encodeUrlForVirusTotal,
} from "@/lib/threat-intelligence/virustotal";

/**
 * Threat-intelligence providers enabled in LinkGuard.
 * Append additional providers here without changing the scan route.
 */
export function createThreatIntelligenceProviders(): ThreatIntelligenceProvider[] {
  return [createVirusTotalProvider(), createGoogleWebRiskProvider()];
}

function unavailableFallback(
  provider: ThreatIntelligenceProvider,
): ThreatIntelligenceResult {
  return {
    provider: provider.name,
    status: "unavailable",
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
    threats: provider.name === "google-web-risk" ? [] : undefined,
    message:
      "Threat intelligence could not be checked. Static analysis results are still available.",
  };
}

/**
 * Run all configured threat-intelligence lookups in parallel.
 * Provider failures are captured per-provider — they never throw to callers.
 */
export async function lookupThreatIntelligence(
  url: string,
  providers: ThreatIntelligenceProvider[] = createThreatIntelligenceProviders(),
): Promise<ThreatIntelligenceResult[]> {
  const results = await Promise.all(
    providers.map(async (provider) => {
      try {
        return await provider.lookup(url);
      } catch {
        return unavailableFallback(provider);
      }
    }),
  );
  return results;
}
