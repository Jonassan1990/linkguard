import { describe, expect, it } from "vitest";
import { analyzeUrl } from "@/lib/security/url-analyzer";
import { evaluateRisk } from "@/lib/security/risk-engine";
import { validateUrl } from "@/lib/security/url-validator";
import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";

function analyzeWithThreatIntelligence(
  raw: string,
  threatIntelligence: ThreatIntelligenceResult[] = [],
) {
  const validation = validateUrl(raw);
  if (!validation.ok) {
    return { validation, result: null };
  }
  const checks = analyzeUrl(validation.normalized);
  const result = evaluateRisk(
    validation.normalized.href,
    validation.normalized.hostname,
    checks,
    threatIntelligence,
  );
  return { validation, result, checks };
}

function availableResult(
  overrides: Partial<ThreatIntelligenceResult> = {},
): ThreatIntelligenceResult {
  return {
    provider: "virustotal",
    status: "available",
    malicious: 0,
    suspicious: 0,
    harmless: 50,
    undetected: 10,
    ...overrides,
  };
}

describe("risk engine with threat intelligence", () => {
  it("keeps a clean URL low-risk when VirusTotal reports zero detections", () => {
    const { result } = analyzeWithThreatIntelligence("https://example.com", [
      availableResult(),
    ]);
    expect(result!.classification).toBe("low-risk");
    expect(result!.recommendation.toLowerCase()).not.toMatch(
      /\b(this url is safe|url is safe)\b/,
    );
    expect(result!.threatIntelligence).toHaveLength(1);
  });

  it("substantially increases risk for malicious VirusTotal reports", () => {
    const baseline = analyzeWithThreatIntelligence("https://example.com");
    const withMalicious = analyzeWithThreatIntelligence("https://example.com", [
      availableResult({ malicious: 8, suspicious: 2 }),
    ]);

    expect(withMalicious.result!.score).toBeGreaterThan(
      baseline.result!.score + 40,
    );
    expect(["suspicious", "high-risk"]).toContain(
      withMalicious.result!.classification,
    );
    expect(withMalicious.result!.recommendation.toLowerCase()).toContain(
      "malicious",
    );
  });

  it("moderately increases risk for suspicious-only reports", () => {
    const baseline = analyzeWithThreatIntelligence("https://example.com");
    const withSuspicious = analyzeWithThreatIntelligence(
      "https://example.com",
      [availableResult({ malicious: 0, suspicious: 3 })],
    );

    expect(withSuspicious.result!.score).toBeGreaterThan(baseline.result!.score);
    expect(withSuspicious.result!.score).toBeGreaterThanOrEqual(12);
    expect(withSuspicious.result!.recommendation.toLowerCase()).toContain(
      "suspicious",
    );
  });

  it("does not treat not-found as safe", () => {
    const baseline = analyzeWithThreatIntelligence("https://example.com");
    const withNotFound = analyzeWithThreatIntelligence("https://example.com", [
      {
        provider: "virustotal",
        status: "not-found",
        malicious: 0,
        suspicious: 0,
        harmless: 0,
        undetected: 0,
      },
    ]);

    expect(withNotFound.result!.score).toBeGreaterThan(baseline.result!.score);
    expect(withNotFound.result!.recommendation.toLowerCase()).not.toMatch(
      /\b(this url is safe|url is safe)\b/,
    );
  });

  it("still succeeds when VirusTotal is unavailable", () => {
    const { result } = analyzeWithThreatIntelligence("https://example.com", [
      {
        provider: "virustotal",
        status: "unavailable",
        malicious: 0,
        suspicious: 0,
        harmless: 0,
        undetected: 0,
        message:
          "VirusTotal could not be checked. Static analysis results are still available.",
      },
    ]);

    expect(result!.score).toBeLessThanOrEqual(24);
    expect(result!.checks.length).toBeGreaterThan(0);
    expect(result!.recommendation.toLowerCase()).toContain("static");
  });

  it("still succeeds when VirusTotal is rate limited", () => {
    const { result } = analyzeWithThreatIntelligence("https://example.com", [
      {
        provider: "virustotal",
        status: "rate-limited",
        malicious: 0,
        suspicious: 0,
        harmless: 0,
        undetected: 0,
      },
    ]);

    expect(result!.classification).toBe("low-risk");
    expect(result!.score).toBeLessThanOrEqual(24);
  });

  it("still succeeds when API key is missing", () => {
    const { result } = analyzeWithThreatIntelligence("https://example.com", [
      {
        provider: "virustotal",
        status: "not-configured",
        malicious: 0,
        suspicious: 0,
        harmless: 0,
        undetected: 0,
      },
    ]);

    expect(result!.classification).toBe("low-risk");
    expect(result!.checks.length).toBeGreaterThan(0);
  });

  it("includes threatIntelligence in the scan payload", () => {
    const { result } = analyzeWithThreatIntelligence("https://example.com", [
      availableResult({ malicious: 1 }),
    ]);
    expect(result!.threatIntelligence[0]?.provider).toBe("virustotal");
    expect(result!.threatIntelligence[0]?.malicious).toBe(1);
  });
});
