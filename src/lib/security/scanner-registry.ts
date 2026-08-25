/**
 * Future scanner pipeline interfaces (not implemented in Phase 1).
 *
 * LinkGuard
 *    ├── Static URL Analysis          ← Phase 1 (this app)
 *    ├── Domain Intelligence          ← future
 *    ├── Threat Intelligence
 *    │     ├── VirusTotal
 *    │     └── Google Web Risk
 *    ├── Brand Impersonation Detection
 *    ├── AI Explanation
 *    └── Isolated Browser Scanner     ← MUST run outside Vercel
 *
 * SECURITY: Never fetch user-provided URLs from this Next.js deployment.
 */

import type { SecurityCheckResult, UrlScanner } from "@/lib/security/types";
import { staticUrlScanner } from "@/lib/security/url-analyzer";

export type ScannerStage =
  | "static-url"
  | "domain-intelligence"
  | "threat-intelligence"
  | "brand-impersonation"
  | "ai-explanation"
  | "isolated-browser";

export interface ScannerRegistry {
  /** Scanners executed inside the Vercel app (string analysis only). */
  local: UrlScanner[];
  /**
   * Remote / isolated scanners invoked via a protected scanning service.
   * Phase 1: empty. Never point these at fetch(userUrl) in-process.
   */
  remote: UrlScanner[];
}

export function createPhase1Registry(): ScannerRegistry {
  return createStaticAnalysisRegistry();
}

/** Static URL analysis only (Phase 1). Threat intelligence runs separately. */
export function createStaticAnalysisRegistry(): ScannerRegistry {
  return {
    local: [staticUrlScanner],
    remote: [],
  };
}

/**
 * Merge check arrays from multiple scanners (future use).
 * Deduplicates by check id, keeping the higher scoreImpact.
 */
export function mergeChecks(
  batches: SecurityCheckResult[][],
): SecurityCheckResult[] {
  const byId = new Map<string, SecurityCheckResult>();
  for (const batch of batches) {
    for (const check of batch) {
      const existing = byId.get(check.id);
      if (!existing || check.scoreImpact > existing.scoreImpact) {
        byId.set(check.id, check);
      }
    }
  }
  return Array.from(byId.values());
}
