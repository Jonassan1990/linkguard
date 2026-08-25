import { describe, expect, it } from "vitest";
import { analyzeUrl } from "@/lib/security/url-analyzer";
import { classifyScore, evaluateRisk } from "@/lib/security/risk-engine";
import { assessSsrfTarget } from "@/lib/security/ssrf-guard";
import { validateUrl } from "@/lib/security/url-validator";
import { redactUrlForLogging } from "@/lib/security/url-redaction";

function analyze(raw: string) {
  const validation = validateUrl(raw);
  if (!validation.ok) {
    return { validation, result: null };
  }
  const checks = analyzeUrl(validation.normalized);
  const result = evaluateRisk(
    validation.normalized.href,
    validation.normalized.hostname,
    checks,
  );
  return { validation, result, checks };
}

function findCheck(
  checks: ReturnType<typeof analyzeUrl>,
  id: string,
) {
  return checks.find((c) => c.id === id);
}

describe("validateUrl", () => {
  it("accepts a normal HTTPS URL", () => {
    const result = validateUrl("https://example.com");
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.normalized.hostname).toBe("example.com");
      expect(result.normalized.protocol).toBe("https:");
    }
  });

  it("accepts HTTP URLs", () => {
    const result = validateUrl("http://example.com");
    expect(result.ok).toBe(true);
  });

  it("rejects malformed URLs", () => {
    const result = validateUrl("https://");
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(["malformed", "unsupported_scheme"]).toContain(result.code);
    }
  });

  it("rejects unsupported schemes", () => {
    for (const url of [
      "javascript:alert(1)",
      "data:text/html,hi",
      "file:///etc/passwd",
      "ftp://example.com/file",
      "blob:https://example.com/uuid",
    ]) {
      const result = validateUrl(url);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("unsupported_scheme");
      }
    }
  });

  it("rejects empty input", () => {
    const result = validateUrl("   ");
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe("empty");
  });

  it("rejects overly long URLs", () => {
    const result = validateUrl(`https://example.com/${"a".repeat(3000)}`);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe("too_long");
  });
});

describe("static analysis and risk scoring", () => {
  it("scores a normal HTTPS site as low-risk", () => {
    const { result, checks } = analyze("https://example.com");
    expect(result).not.toBeNull();
    expect(result!.score).toBeLessThanOrEqual(24);
    expect(result!.classification).toBe("low-risk");
    expect(findCheck(checks!, "https")?.status).toBe("pass");
    expect(result!.recommendation.toLowerCase()).toContain("no obvious");
    expect(result!.recommendation.toLowerCase()).not.toMatch(
      /\b(this url is safe|url is safe)\b/,
    );
  });

  it("flags HTTP as a warning", () => {
    const { checks, result } = analyze("http://example.com");
    expect(findCheck(checks!, "https")?.status).toBe("warn");
    expect(result!.score).toBeGreaterThan(0);
  });

  it("treats embedded credentials as high impact", () => {
    const { checks, result } = analyze("https://admin:password@example.com");
    const creds = findCheck(checks!, "embedded-credentials");
    expect(creds?.status).toBe("danger");
    expect(creds!.scoreImpact).toBeGreaterThanOrEqual(35);
    expect(result!.score).toBeGreaterThanOrEqual(35);
    expect(["suspicious", "high-risk", "caution"]).toContain(result!.classification);
  });

  it("flags punycode without calling it automatically malicious", () => {
    const { validation, checks, result } = analyze(
      "https://xn--bcher-kva.example",
    );
    expect(validation.ok).toBe(true);
    const puny = findCheck(checks!, "punycode");
    expect(puny?.status).toBe("info");
    expect(puny?.explanation.toLowerCase()).toContain("internationalized");
    // Should not alone push to high-risk
    expect(result!.classification).not.toBe("high-risk");
  });

  it("flags long deceptive subdomain chains", () => {
    const { checks } = analyze(
      "https://login.security.account.microsoft.example.com",
    );
    const nested = findCheck(checks!, "excessive-subdomains");
    expect(nested?.status).toBe("warn");
  });

  it("flags excessive encoding / obfuscation", () => {
    const encoded =
      "https://example.com/a%2Fb%2Fc%2Fd%2Fe%2Ff%2Fg%2Fh%2Fi%25%32%66x";
    const { checks } = analyze(encoded);
    const encoding = findCheck(checks!, "encoding");
    expect(encoding?.status).toBe("warn");
  });

  it("flags URL shorteners as needing inspection", () => {
    const { checks } = analyze("https://bit.ly/abc123");
    const shortener = findCheck(checks!, "url-shortener");
    expect(shortener?.status).toBe("warn");
    expect(shortener?.explanation.toLowerCase()).toContain("additional inspection");
  });

  it("classifies score bands correctly", () => {
    expect(classifyScore(0)).toBe("low-risk");
    expect(classifyScore(24)).toBe("low-risk");
    expect(classifyScore(25)).toBe("caution");
    expect(classifyScore(49)).toBe("caution");
    expect(classifyScore(50)).toBe("suspicious");
    expect(classifyScore(74)).toBe("suspicious");
    expect(classifyScore(75)).toBe("high-risk");
    expect(classifyScore(100)).toBe("high-risk");
  });
});

describe("SSRF / internal target detection", () => {
  it("detects localhost", () => {
    const { checks, result } = analyze("http://localhost:3000");
    expect(assessSsrfTarget("localhost").isDangerous).toBe(true);
    expect(findCheck(checks!, "internal-target")?.status).toBe("danger");
    expect(result!.score).toBeGreaterThanOrEqual(40);
  });

  it("detects IPv4 loopback", () => {
    const { checks } = analyze("http://127.0.0.1");
    expect(assessSsrfTarget("127.0.0.1").isDangerous).toBe(true);
    expect(findCheck(checks!, "internal-target")?.status).toBe("danger");
  });

  it("detects IPv6 loopback", () => {
    const { checks } = analyze("http://[::1]");
    expect(assessSsrfTarget("::1").isDangerous).toBe(true);
    expect(findCheck(checks!, "internal-target")?.status).toBe("danger");
  });

  it("detects private network addresses", () => {
    const { checks } = analyze("http://192.168.1.20");
    expect(assessSsrfTarget("192.168.1.20").isDangerous).toBe(true);
    expect(findCheck(checks!, "internal-target")?.status).toBe("danger");
  });

  it("detects cloud metadata endpoints", () => {
    const { checks } = analyze("http://169.254.169.254");
    expect(assessSsrfTarget("169.254.169.254").isDangerous).toBe(true);
    expect(findCheck(checks!, "internal-target")?.status).toBe("danger");
  });

  it("does not mark public hostnames as internal", () => {
    expect(assessSsrfTarget("example.com").isDangerous).toBe(false);
  });
});

describe("url redaction", () => {
  it("redacts tokens and credentials from log output", () => {
    const redacted = redactUrlForLogging(
      "https://user:secret@example.com/reset?token=SECRET&ref=home",
    );
    expect(redacted).not.toContain("SECRET");
    expect(redacted.toLowerCase()).not.toContain("secret@");
    expect(redacted).toContain("REDACTED");
  });

  it("does not echo unparseable raw input", () => {
    expect(redactUrlForLogging("not a url !!!")).toBe("[unparseable-url]");
  });

  it("does not log javascript: or data: payloads", () => {
    expect(redactUrlForLogging("javascript:alert(1)")).toBe(
      "[unsupported-scheme:javascript:]",
    );
    expect(redactUrlForLogging("data:text/html,secret")).toBe(
      "[unsupported-scheme:data:]",
    );
  });
});
