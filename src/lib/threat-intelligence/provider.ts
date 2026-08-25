import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";

/**
 * Extensible threat-intelligence provider contract.
 * Future providers (Google Web Risk, etc.) implement this interface.
 */
export interface ThreatIntelligenceProvider {
  readonly name: ThreatIntelligenceResult["provider"];
  lookup(url: string): Promise<ThreatIntelligenceResult>;
}
