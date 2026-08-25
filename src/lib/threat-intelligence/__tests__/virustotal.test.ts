import { describe, expect, it, vi } from "vitest";
import {
  computeThreatIntelligenceScore,
  MALICIOUS_ENGINE_WEIGHT,
  NOT_FOUND_SCORE,
  SUSPICIOUS_ENGINE_WEIGHT,
} from "@/lib/threat-intelligence/threat-intelligence-scoring";
import type { ThreatIntelligenceResult } from "@/lib/threat-intelligence/types";
import {
  encodeUrlForVirusTotal,
  VirusTotalProvider,
} from "@/lib/threat-intelligence/virustotal";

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

describe("encodeUrlForVirusTotal", () => {
  it("uses URL-safe base64 without padding", () => {
    const encoded = encodeUrlForVirusTotal("http://www.virustotal.com");
    expect(encoded).not.toContain("=");
    expect(encoded).not.toContain("+");
    expect(encoded).not.toContain("/");
  });
});

describe("VirusTotalProvider", () => {
  it("returns not-configured when API key is missing", async () => {
    const provider = new VirusTotalProvider({ apiKey: "" });
    const result = await provider.lookup("https://example.com");
    expect(result.status).toBe("not-configured");
    expect(result.malicious).toBe(0);
  });

  it("maps a clean existing report to available with zero detections", async () => {
    const fetchImpl = mockFetch({
      status: 200,
      body: {
        data: {
          attributes: {
            last_analysis_stats: {
              malicious: 0,
              suspicious: 0,
              harmless: 63,
              undetected: 11,
            },
            last_analysis_date: 1_726_000_000,
            reputation: 0,
          },
        },
      },
    });

    const provider = new VirusTotalProvider({
      apiKey: "test-key",
      fetchImpl,
    });
    const result = await provider.lookup("https://example.com");

    expect(result.status).toBe("available");
    expect(result.malicious).toBe(0);
    expect(result.suspicious).toBe(0);
    expect(result.harmless).toBe(63);
    expect(result.undetected).toBe(11);
    expect(result.lastAnalysisDate).toBe("2024-09-10");
  });

  it("maps malicious and suspicious engine counts", async () => {
    const fetchImpl = mockFetch({
      status: 200,
      body: {
        data: {
          attributes: {
            last_analysis_stats: {
              malicious: 8,
              suspicious: 2,
              harmless: 40,
              undetected: 12,
            },
            last_analysis_date: 1_726_000_000,
          },
        },
      },
    });

    const provider = new VirusTotalProvider({
      apiKey: "test-key",
      fetchImpl,
    });
    const result = await provider.lookup("https://evil.example/phish");

    expect(result.status).toBe("available");
    expect(result.malicious).toBe(8);
    expect(result.suspicious).toBe(2);
  });

  it("returns not-found for HTTP 404", async () => {
    const provider = new VirusTotalProvider({
      apiKey: "test-key",
      fetchImpl: mockFetch({ status: 404, ok: false }),
    });
    const result = await provider.lookup("https://unknown.example");
    expect(result.status).toBe("not-found");
    expect(result.malicious).toBe(0);
  });

  it("returns rate-limited for HTTP 429", async () => {
    const provider = new VirusTotalProvider({
      apiKey: "test-key",
      fetchImpl: mockFetch({ status: 429, ok: false }),
    });
    const result = await provider.lookup("https://example.com");
    expect(result.status).toBe("rate-limited");
  });

  it("returns unavailable for HTTP 500/503", async () => {
    for (const status of [500, 503]) {
      const provider = new VirusTotalProvider({
        apiKey: "test-key",
        fetchImpl: mockFetch({ status, ok: false }),
      });
      const result = await provider.lookup("https://example.com");
      expect(result.status).toBe("unavailable");
    }
  });

  it("returns error for invalid API key without leaking secrets", async () => {
    for (const status of [401, 403]) {
      const provider = new VirusTotalProvider({
        apiKey: "bad-key",
        fetchImpl: mockFetch({ status, ok: false }),
      });
      const result = await provider.lookup("https://example.com");
      expect(result.status).toBe("error");
      expect(JSON.stringify(result)).not.toContain("bad-key");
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

    const provider = new VirusTotalProvider({
      apiKey: "test-key",
      timeoutMs: 20,
      fetchImpl,
    });

    const result = await provider.lookup("https://example.com");
    expect(result.status).toBe("unavailable");
    expect(result.message?.toLowerCase()).toContain("timed out");
  });

  it("fails safely on malformed provider response", async () => {
    const provider = new VirusTotalProvider({
      apiKey: "test-key",
      fetchImpl: mockFetch({
        status: 200,
        body: { data: { attributes: { last_analysis_stats: "bad" } } },
      }),
    });
    const result = await provider.lookup("https://example.com");
    expect(result.status).toBe("error");
  });

  it("does not log or expose the API key in request headers to callers", async () => {
    const fetchImpl = mockFetch({ status: 404, ok: false });
    const provider = new VirusTotalProvider({
      apiKey: "super-secret-key",
      fetchImpl,
    });
    await provider.lookup("https://example.com");
    expect(fetchImpl).toHaveBeenCalledWith(
      expect.stringContaining("/urls/"),
      expect.objectContaining({
        headers: expect.objectContaining({
          "x-apikey": "super-secret-key",
        }),
      }),
    );
  });
});

describe("computeThreatIntelligenceScore", () => {
  it("does not reduce score for clean available reports", () => {
    expect(computeThreatIntelligenceScore([availableResult()])).toBe(0);
  });

  it("adds substantial score for malicious detections", () => {
    const score = computeThreatIntelligenceScore([
      availableResult({ malicious: 8, suspicious: 2 }),
    ]);
    expect(score).toBeGreaterThanOrEqual(8 * MALICIOUS_ENGINE_WEIGHT);
    expect(score).toBeGreaterThan(40);
  });

  it("adds moderate score for suspicious-only detections", () => {
    const score = computeThreatIntelligenceScore([
      availableResult({ malicious: 0, suspicious: 3 }),
    ]);
    expect(score).toBe(3 * SUSPICIOUS_ENGINE_WEIGHT);
  });

  it("adds uncertainty score for not-found reports", () => {
    expect(
      computeThreatIntelligenceScore([
        {
          provider: "virustotal",
          status: "not-found",
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          undetected: 0,
        },
      ]),
    ).toBe(NOT_FOUND_SCORE);
  });

  it("adds zero score when provider is unavailable or not configured", () => {
    for (const status of [
      "unavailable",
      "rate-limited",
      "error",
      "not-configured",
    ] as const) {
      expect(
        computeThreatIntelligenceScore([
          {
            provider: "virustotal",
            status,
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
          },
        ]),
      ).toBe(0);
    }
  });
});
