/**
 * Deterministic static URL analysis (Phase 1).
 *
 * SECURITY BOUNDARY:
 * This module analyzes URL string properties only.
 * It must never fetch, resolve DNS for the purpose of retrieval,
 * or open the submitted URL. See ssrf-guard.ts for fetch-target gates
 * used by future isolated scanning services.
 */

import {
  STANDARD_PORTS,
  SUSPICIOUS_PORTS,
  THRESHOLDS,
  URL_SHORTENERS,
} from "@/config/security";
import { assessSsrfTarget } from "@/lib/security/ssrf-guard";
import type {
  NormalizedUrlParts,
  SecurityCheckResult,
  UrlScanner,
} from "@/lib/security/types";

function checkHttps(url: NormalizedUrlParts): SecurityCheckResult {
  if (url.protocol === "https:") {
    return {
      id: "https",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "HTTPS used",
      explanation:
        "The URL uses HTTPS, which encrypts traffic in transit when the site is opened.",
    };
  }

  return {
    id: "https",
    status: "warn",
    severity: "medium",
    scoreImpact: 15,
    title: "Not using HTTPS",
    explanation:
      "The URL uses plain HTTP. Credentials and session data sent to this address would not be encrypted.",
  };
}

function checkIpAddress(url: NormalizedUrlParts): SecurityCheckResult {
  if (!url.isIpAddress) {
    return {
      id: "ip-address",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "Hostname is not an IP address",
      explanation: "The URL uses a domain name rather than a raw IP address.",
    };
  }

  return {
    id: "ip-address",
    status: "warn",
    severity: "medium",
    scoreImpact: 20,
    title: "URL uses an IP address",
    explanation:
      "Legitimate sites usually use domain names. IP-based URLs are sometimes used to evade reputation checks.",
  };
}

function checkUrlLength(url: NormalizedUrlParts): SecurityCheckResult {
  const length = url.href.length;
  if (length < THRESHOLDS.longUrlLength) {
    return {
      id: "url-length",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "URL length is typical",
      explanation: "The URL length does not appear unusually long.",
    };
  }

  const impact = length > 300 ? 20 : 10;
  return {
    id: "url-length",
    status: "warn",
    severity: length > 300 ? "medium" : "low",
    scoreImpact: impact,
    title: "URL unusually long",
    explanation: `This URL is ${length} characters long. Extremely long URLs can hide phishing payloads or tracking parameters.`,
  };
}

function countSubdomainLabels(hostname: string): number {
  const bare =
    hostname.startsWith("[") && hostname.endsWith("]")
      ? hostname.slice(1, -1)
      : hostname;
  if (bare.includes(":")) return 0; // IP
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bare)) return 0;

  const labels = bare.split(".").filter(Boolean);
  // labels include registrable domain; excess nesting = labels beyond 3
  // (e.g. a.b.example.com => 4 labels). Threshold compares label count.
  return labels.length;
}

function checkExcessiveSubdomains(url: NormalizedUrlParts): SecurityCheckResult {
  if (url.isIpAddress) {
    return {
      id: "excessive-subdomains",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "Subdomain nesting not applicable",
      explanation: "IP-address hosts do not use DNS subdomain nesting.",
    };
  }

  const labelCount = countSubdomainLabels(url.hostname);
  // e.g. login.security.account.microsoft.example.com => 6 labels
  if (labelCount <= THRESHOLDS.excessiveSubdomainLabels) {
    return {
      id: "excessive-subdomains",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "Subdomain nesting looks normal",
      explanation: "The hostname does not show excessive nesting.",
    };
  }

  return {
    id: "excessive-subdomains",
    status: "warn",
    severity: "medium",
    scoreImpact: 18,
    title: "URL uses multiple subdomains",
    explanation: `The hostname has ${labelCount} labels (e.g. deep nesting like login.security.account.example.attacker.com), which is a common phishing tactic to look legitimate.`,
  };
}

function checkSuspiciousCharacters(url: NormalizedUrlParts): SecurityCheckResult {
  const host = url.hostname;
  const findings: string[] = [];

  if (host.includes("..")) findings.push("consecutive dots");
  if (/[\u200B-\u200D\uFEFF]/.test(url.href)) findings.push("zero-width characters");
  // Homoglyph-ish: mixed fullwidth or non-ascii in host without punycode form
  if (/[^\x00-\x7F]/.test(host) && !host.includes("xn--")) {
    findings.push("non-ASCII hostname characters");
  }
  // Hyphen runs / underscore in host
  if (host.includes("_")) findings.push("underscore in hostname");
  if (/--/.test(host) && !host.includes("xn--")) {
    findings.push("consecutive hyphens in hostname");
  }

  // Path with many special separators often used in deception
  if ((url.pathname.match(/\/\//g) || []).length >= 1) {
    findings.push("empty path segments");
  }

  if (findings.length === 0) {
    return {
      id: "suspicious-characters",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "No suspicious character patterns",
      explanation: "No obvious deceptive character patterns were detected in the URL.",
    };
  }

  return {
    id: "suspicious-characters",
    status: "warn",
    severity: "medium",
    scoreImpact: 12,
    title: "Suspicious URL characters",
    explanation: `Potentially deceptive structures detected: ${findings.join(", ")}.`,
  };
}

function checkPunycode(url: NormalizedUrlParts): SecurityCheckResult {
  const hasPunycode =
    url.hostname.includes("xn--") ||
    url.hostname.split(".").some((label) => label.startsWith("xn--"));

  if (!hasPunycode) {
    return {
      id: "punycode",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "No punycode domain labels",
      explanation: "The hostname does not use punycode (xn--) encoding.",
    };
  }

  return {
    id: "punycode",
    status: "info",
    severity: "low",
    scoreImpact: 8,
    title: "Internationalized (punycode) domain",
    explanation:
      "This hostname contains punycode (xn--) labels. Internationalized domains are legitimate in many regions, but they can also be used for lookalike / impersonation attacks. Additional verification is recommended.",
  };
}

function checkEmbeddedCredentials(url: NormalizedUrlParts): SecurityCheckResult {
  if (!url.username && !url.password) {
    return {
      id: "embedded-credentials",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "No credentials embedded in URL",
      explanation: "The URL does not embed a username or password.",
    };
  }

  return {
    id: "embedded-credentials",
    status: "danger",
    severity: "high",
    scoreImpact: 35,
    title: "Credentials embedded in URL",
    explanation:
      "The URL includes a username and/or password (user:pass@host). This is rarely legitimate today and is frequently used in phishing to obscure the real destination.",
  };
}

function checkSuspiciousPort(url: NormalizedUrlParts): SecurityCheckResult {
  if (!url.port) {
    return {
      id: "suspicious-port",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "No unusual explicit port",
      explanation: "The URL does not specify an unusual port.",
    };
  }

  const port = Number(url.port);
  if (STANDARD_PORTS.has(port)) {
    return {
      id: "suspicious-port",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "Standard port",
      explanation: `Port ${port} is a standard web port.`,
    };
  }

  if (SUSPICIOUS_PORTS.has(port)) {
    return {
      id: "suspicious-port",
      status: "warn",
      severity: "medium",
      scoreImpact: 15,
      title: "Suspicious explicit port",
      explanation: `The URL explicitly uses port ${port}, which is commonly associated with non-web or administrative services.`,
    };
  }

  return {
    id: "suspicious-port",
    status: "info",
    severity: "low",
    scoreImpact: 5,
    title: "Non-standard port",
    explanation: `The URL uses non-default port ${port}. Confirm this is expected for the service.`,
  };
}

function checkUrlShortener(url: NormalizedUrlParts): SecurityCheckResult {
  const host = url.hostname.replace(/^www\./, "");
  const isShortener = (URL_SHORTENERS as readonly string[]).some(
    (s) => host === s || host.endsWith(`.${s}`),
  );

  if (!isShortener) {
    return {
      id: "url-shortener",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "Not a known URL shortener",
      explanation: "The hostname is not in the configured list of common URL shorteners.",
    };
  }

  return {
    id: "url-shortener",
    status: "warn",
    severity: "medium",
    scoreImpact: 20,
    title: "URL shortener detected",
    explanation:
      "This hostname matches a known URL-shortening service. Shortened links hide the final destination and need additional inspection before opening.",
  };
}

function checkAtDeception(rawHref: string, url: NormalizedUrlParts): SecurityCheckResult {
  // userinfo @ is already covered by credentials; also catch path/query @ tricks
  // and display deception where @ appears outside userinfo.
  const withoutScheme = rawHref.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
  const hasAt = withoutScheme.includes("@");

  if (!hasAt) {
    return {
      id: "at-deception",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "No @ deception pattern",
      explanation: "No misleading @ patterns were detected in the URL.",
    };
  }

  // If only credentials form, credentials check covers severity; still flag deception.
  if (url.username || url.password) {
    return {
      id: "at-deception",
      status: "danger",
      severity: "high",
      scoreImpact: 10,
      title: "@ used in URL (credential/deception pattern)",
      explanation:
        "The @ character in URLs can trick readers into misidentifying the real host (everything before @ is userinfo, not the destination).",
    };
  }

  return {
    id: "at-deception",
    status: "warn",
    severity: "medium",
    scoreImpact: 18,
    title: "Misleading @ pattern",
    explanation:
      "An @ appears in the URL in a way that can confuse humans about the true destination host.",
  };
}

function checkEncoding(url: NormalizedUrlParts): SecurityCheckResult {
  const target = `${url.pathname}${url.search}${url.hash}`;
  const matches = target.match(/%[0-9a-fA-F]{2}/g) || [];
  const count = matches.length;

  // Double-encoding indicator
  const doubleEncoded = /%25[0-9a-fA-F]{2}/i.test(target);

  if (count === 0 && !doubleEncoded) {
    return {
      id: "encoding",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "No excessive percent-encoding",
      explanation: "The URL does not show heavy percent-encoding or double-encoding.",
    };
  }

  const ratio = target.length > 0 ? (count * 3) / target.length : 0;
  const excessive =
    doubleEncoded ||
    count >= THRESHOLDS.excessiveEncodingCount ||
    ratio >= THRESHOLDS.excessiveEncodingRatio;

  if (!excessive) {
    return {
      id: "encoding",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "Normal percent-encoding",
      explanation: "Some percent-encoding is present at a normal level for web URLs.",
    };
  }

  return {
    id: "encoding",
    status: "warn",
    severity: "medium",
    scoreImpact: 16,
    title: "Excessive or obfuscated encoding",
    explanation: doubleEncoded
      ? "Double percent-encoding was detected, which is a common obfuscation technique."
      : `The URL contains ${count} percent-encoded sequences, which can obscure the real destination or payload.`,
  };
}

function checkSsrfIndicators(url: NormalizedUrlParts): SecurityCheckResult {
  const assessment = assessSsrfTarget(url.hostname);

  if (!assessment.isDangerous) {
    return {
      id: "internal-target",
      status: "pass",
      severity: "none",
      scoreImpact: 0,
      title: "Hostname does not look internal",
      explanation:
        "No localhost, private-network, link-local, or cloud-metadata patterns were detected in the hostname.",
    };
  }

  return {
    id: "internal-target",
    status: "danger",
    severity: "critical",
    scoreImpact: 40,
    title: "Internal or non-routable target",
    explanation: `This hostname matches patterns associated with internal or SSRF-sensitive targets (${assessment.reasons.join("; ")}). LinkGuard never fetches submitted URLs; treat this as high risk if someone asked you to open it.`,
  };
}

/**
 * Run all Phase 1 static checks against a normalized URL.
 */
export function analyzeUrl(url: NormalizedUrlParts): SecurityCheckResult[] {
  return [
    checkHttps(url),
    checkIpAddress(url),
    checkUrlLength(url),
    checkExcessiveSubdomains(url),
    checkSuspiciousCharacters(url),
    checkPunycode(url),
    checkEmbeddedCredentials(url),
    checkSuspiciousPort(url),
    checkUrlShortener(url),
    checkAtDeception(url.href, url),
    checkEncoding(url),
    checkSsrfIndicators(url),
  ];
}

/** Scanner adapter for the future multi-scanner pipeline. */
export const staticUrlScanner: UrlScanner = {
  id: "static-url",
  name: "Static URL Analysis",
  analyze: analyzeUrl,
};
