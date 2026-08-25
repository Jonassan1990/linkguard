import { describe, expect, it, vi } from "vitest";
import {
  computeThreatIntelligenceScore,
  GWR_MALWARE_SCORE,
  GWR_SOCIAL_ENGINEERING_SCORE,
  GWR_UNWANTED_SOFTWARE_SCORE,
  THREAT_INTELLIGENCE_MAX_SCORE,
} from "@/lib/threat-intelligence/threat-intelligence-scoring";
import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";
import {
  GoogleWebRiskProvider,
  createGoogleWebRiskProvider,
} from "@/lib/threat-intelligence/google-web-risk";
import { lookupThreatIntelligence } from "@/lib/threat-intelligence";
import { analyzeUrl } from "@/lib/security/url-analyzer";
import { evaluateRisk } from "@/lib/security/risk-engine";
import { validateUrl } from "@/lib/security/url-validator";

function mockFetch(response: {
  status: number;
  body?: unknown;
  ok?: boolean;
}): typeof fetch {
  return vi.fn().mockResolvedValue({
    ok: response.ok ?? (response.status >= 200 && response.status < 300),
    status: response.status,
    json: async () => response.body,
  }) as unknown as typeof fetch;
}

function gwrAvailable(
  threats: ThreatIntelligenceResult["threats"] = [],
): ThreatIntelligenceResult {
  return {
    provider: "google-web-risk",
    status: "available",
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
    threats,
  };
}

function vtAvailable(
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

describe("GoogleWebRiskProvider", () => {
  it("returns not-configured when API key is missing", async () => {
    const provider = new GoogleWebRiskProvider({ apiKey: "" });
    const result = await provider.lookup("https://example.com");
    expect(result.status).toBe("not-configured");
    expect(result.threats).toEqual([]);
  });

  it("returns available with no threats when Google reports no match", async () => {
    const fetchImpl = mockFetch({ status: 200, body: {} });
    const provider = new GoogleWebRiskProvider({
      apiKey: "test-key",
      fetchImpl,
    });
    const result = await provider.lookup("https://example.com");

    expect(result.status).toBe("available");
    expect(result.threats).toEqual([]);
    expect(fetchImpl).toHaveBeenCalledWith(
      expect.stringContaining("webrisk.googleapis.com/v1/uris:search"),
      expect.objectContaining({ method: "GET" }),
    );
    expect(fetchImpl).toHaveBeenCalledWith(
      expect.stringContaining("threatTypes=MALWARE"),
      expect.anything(),
    );
  });

  it("maps malware matches", async () => {
    const provider = new GoogleWebRiskProvider({
      apiKey: "test-key",
      fetchImpl: mockFetch({
        status: 200,
        body: { threat: { threatTypes: ["MALWARE"] } },
      }),
    });
    const result = await provider.lookup("https://evil.example");
    expect(result.status).toBe("available");
    expect(result.threats).toEqual(["MALWARE"]);
  });

  it("maps social engineering matches", async () => {
    const provider = new GoogleWebRiskProvider({
      apiKey: "test-key",
      fetchImpl: mockFetch({
        status: 200,
        body: { threat: { threatTypes: ["SOCIAL_ENGINEERING"] } },
      }),
    });
    const result = await provider.lookup("https://phish.example");
    expect(result.threats).toEqual(["SOCIAL_ENGINEERING"]);
  });

  it("maps unwanted software matches", async () => {
    const provider = new GoogleWebRiskProvider({
      apiKey: "test-key",
      fetchImpl: mockFetch({
        status: 200,
        body: { threat: { threatTypes: ["UNWANTED_SOFTWARE"] } },
      }),
    });
    const result = await provider.lookup("https://bundle.example");
    expect(result.threats).toEqual(["UNWANTED_SOFTWARE"]);
  });

  it("normalizes extended social engineering coverage", async () => {
    const provider = new GoogleWebRiskProvider({
      apiKey: "test-key",
      fetchImpl: mockFetch({
        status: 200,
        body: {
          threat: { threatTypes: ["SOCIAL_ENGINEERING_EXTENDED_COVERAGE"] },
        },
      }),
    });
    const result = await provider.lookup("https://phish.example");
    expect(result.threats).toEqual(["SOCIAL_ENGINEERING"]);
  });

  it("returns rate-limited for HTTP 429", async () => {
    const provider = new GoogleWebRiskProvider({
      apiKey: "test-key",
      fetchImpl: mockFetch({ status: 429, ok: false }),
    });
    const result = await provider.lookup("https://example.com");
    expect(result.status).toBe("rate-limited");
  });

  it("returns error for HTTP 401/403 without leaking secrets", async () => {
    for (const status of [401, 403]) {
      const provider = new GoogleWebRiskProvider({
        apiKey: "secret-google-key",
        fetchImpl: mockFetch({ status, ok: false }),
      });
      const result = await provider.lookup("https://example.com");
      expect(result.status).toBe("error");
      expect(JSON.stringify(result)).not.toContain("secret-google-key");
    }
  });

  it("returns unavailable for HTTP 500/503", async () => {
    for (const status of [500, 503]) {
      const provider = new GoogleWebRiskProvider({
        apiKey: "test-key",
        fetchImpl: mockFetch({ status, ok: false }),
      });
      const result = await provider.lookup("https://example.com");
      expect(result.status).toBe("unavailable");
    }
  });

  it("returns unavailable on timeout", async () => {
    const fetchImpl = vi.fn((_url: string, init?: RequestInit) => {
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new DOMException("Aborted", "AbortError"));
        });
      });
    }) as unknown as typeof fetch;

    const provider = new GoogleWebRiskProvider({
      apiKey: "test-key",
      timeoutMs: 20,
      fetchImpl,
    });
    const result = await provider.lookup("https://example.com");
    expect(result.status).toBe("unavailable");
    expect(result.message?.toLowerCase()).toContain("timed out");
  });

  it("fails safely on malformed response", async () => {
    const provider = new GoogleWebRiskProvider({
      apiKey: "test-key",
      fetchImpl: mockFetch({
        status: 200,
        body: { threat: { threatTypes: "MALWARE" } },
      }),
    });
    const result = await provider.lookup("https://example.com");
    expect(result.status).toBe("error");
  });
});

describe("Google Web Risk scoring", () => {
  it("does not increase score for no-match results", () => {
    expect(computeThreatIntelligenceScore([gwrAvailable([])])).toBe(0);
  });

  it("adds strong score for malware matches", () => {
    expect(
      computeThreatIntelligenceScore([gwrAvailable(["MALWARE"])]),
    ).toBe(GWR_MALWARE_SCORE);
  });

  it("adds strong score for social engineering matches", () => {
    expect(
      computeThreatIntelligenceScore([gwrAvailable(["SOCIAL_ENGINEERING"])]),
    ).toBe(GWR_SOCIAL_ENGINEERING_SCORE);
  });

  it("adds significant score for unwanted software matches", () => {
    expect(
      computeThreatIntelligenceScore([gwrAvailable(["UNWANTED_SOFTWARE"])]),
    ).toBe(GWR_UNWANTED_SOFTWARE_SCORE);
  });

  it("combines multiple categories deterministically with a cap", () => {
    const score = computeThreatIntelligenceScore([
      gwrAvailable(["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]),
    ]);
    expect(score).toBeLessThanOrEqual(THREAT_INTELLIGENCE_MAX_SCORE);
    expect(score).toBeGreaterThanOrEqual(75);
  });

  it("deduplicates malware evidence across VirusTotal and Google Web Risk", () => {
    const score = computeThreatIntelligenceScore([
      vtAvailable({ malicious: 8 }),
      gwrAvailable(["MALWARE"]),
    ]);
    expect(score).toBeLessThanOrEqual(THREAT_INTELLIGENCE_MAX_SCORE);
    expect(score).toBeGreaterThanOrEqual(GWR_MALWARE_SCORE);
    expect(score).toBeLessThan(8 * 7 + GWR_MALWARE_SCORE);
  });
});

describe("multi-provider orchestration", () => {
  it("returns both provider results when configured", async () => {
    const vtProvider = {
      name: "virustotal" as const,
      lookup: vi.fn().mockResolvedValue({
        provider: "virustotal",
        status: "not-configured",
        malicious: 0,
        suspicious: 0,
        harmless: 0,
        undetected: 0,
      }),
    };
    const gwrProvider = {
      name: "google-web-risk" as const,
      lookup: vi.fn().mockResolvedValue(gwrAvailable([])),
    };

    const results = await lookupThreatIntelligence("https://example.com", [
      vtProvider,
      gwrProvider,
    ]);

    expect(results).toHaveLength(2);
    expect(results[0]?.provider).toBe("virustotal");
    expect(results[1]?.provider).toBe("google-web-risk");
  });

  it("continues when VirusTotal fails and Google succeeds", async () => {
    const validation = validateUrl("https://example.com");
    expect(validation.ok).toBe(true);
    if (!validation.ok) return;

    const checks = analyzeUrl(validation.normalized);
    const result = evaluateRisk(
      validation.normalized.href,
      validation.normalized.hostname,
      checks,
      [
        {
          provider: "virustotal",
          status: "unavailable",
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          undetected: 0,
        },
        gwrAvailable(["SOCIAL_ENGINEERING"]),
      ],
    );

    expect(result.checks.length).toBeGreaterThan(0);
    expect(result.threatIntelligence[1]?.status).toBe("available");
    expect(result.score).toBeGreaterThanOrEqual(GWR_SOCIAL_ENGINEERING_SCORE);
  });

  it("continues when Google fails and VirusTotal succeeds", async () => {
    const validation = validateUrl("https://example.com");
    expect(validation.ok).toBe(true);
    if (!validation.ok) return;

    const checks = analyzeUrl(validation.normalized);
    const result = evaluateRisk(
      validation.normalized.href,
      validation.normalized.hostname,
      checks,
      [
        vtAvailable({ malicious: 2 }),
        {
          provider: "google-web-risk",
          status: "rate-limited",
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          undetected: 0,
          threats: [],
        },
      ],
    );

    expect(result.checks.length).toBeGreaterThan(0);
    expect(result.threatIntelligence[0]?.malicious).toBe(2);
    expect(result.score).toBeGreaterThan(0);
  });

  it("still succeeds when both providers are unavailable", async () => {
    const validation = validateUrl("https://example.com");
    expect(validation.ok).toBe(true);
    if (!validation.ok) return;

    const checks = analyzeUrl(validation.normalized);
    const result = evaluateRisk(
      validation.normalized.href,
      validation.normalized.hostname,
      checks,
      [
        {
          provider: "virustotal",
          status: "unavailable",
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          undetected: 0,
        },
        {
          provider: "google-web-risk",
          status: "unavailable",
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          undetected: 0,
          threats: [],
        },
      ],
    );

    expect(result.classification).toBe("low-risk");
    expect(result.checks.length).toBeGreaterThan(0);
  });

  it("does not claim safe for Google no-match results", async () => {
    const validation = validateUrl("https://example.com");
    expect(validation.ok).toBe(true);
    if (!validation.ok) return;

    const checks = analyzeUrl(validation.normalized);
    const result = evaluateRisk(
      validation.normalized.href,
      validation.normalized.hostname,
      checks,
      [gwrAvailable([])],
    );

    expect(result.recommendation.toLowerCase()).not.toMatch(
      /\b(this url is safe|url is safe|google confirms)\b/,
    );
  });

  it("keeps combined provider score at or below 100", () => {
    const validation = validateUrl("https://bit.ly/abc123");
    expect(validation.ok).toBe(true);
    if (!validation.ok) return;

    const checks = analyzeUrl(validation.normalized);
    const result = evaluateRisk(
      validation.normalized.href,
      validation.normalized.hostname,
      checks,
      [
        vtAvailable({ malicious: 8, suspicious: 3 }),
        gwrAvailable(["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]),
      ],
    );

    expect(result.score).toBeLessThanOrEqual(100);
  });
});

describe("createGoogleWebRiskProvider", () => {
  it("exports a factory", () => {
    expect(createGoogleWebRiskProvider()).toBeInstanceOf(GoogleWebRiskProvider);
  });
});
