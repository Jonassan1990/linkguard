import type { ThreatIntelligenceProvider } from "@/lib/threat-intelligence/provider";
import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";
import { createVirusTotalProvider } from "@/lib/threat-intelligence/virustotal";

export type { ThreatIntelligenceProvider } from "@/lib/threat-intelligence/provider";
export type {
  ThreatIntelligenceResult,
  ThreatIntelligenceStatus,
} from "@/lib/threat-intelligence/types";
export {
  VirusTotalProvider,
  createVirusTotalProvider,
  encodeUrlForVirusTotal,
} from "@/lib/threat-intelligence/virustotal";

/**
 * Providers enabled for Phase 2A.
 * Additional providers can be appended here without changing the scan route.
 */
export function createThreatIntelligenceProviders(): ThreatIntelligenceProvider[] {
  return [createVirusTotalProvider()];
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
        return {
          provider: provider.name,
          status: "unavailable" as const,
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          undetected: 0,
          message:
            "Threat intelligence could not be checked. Static analysis results are still available.",
        };
      }
    }),
  );
  return results;
}
