/**
 * URL normalization helpers for consistent static analysis.
 */

import type { NormalizedUrlParts } from "@/lib/security/types";

function isIpHostname(hostname: string): boolean {
  const bare =
    hostname.startsWith("[") && hostname.endsWith("]")
      ? hostname.slice(1, -1)
      : hostname;

  // IPv4
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bare)) {
    return true;
  }

  // IPv6 (contains colon)
  if (bare.includes(":")) {
    return true;
  }

  return false;
}

/**
 * Produce a stable, analysis-ready representation of a parsed URL.
 * Lowercases scheme/host; preserves path/query/hash structure.
 */
export function normalizeUrl(parsed: URL): NormalizedUrlParts {
  const url = new URL(parsed.href);

  url.protocol = url.protocol.toLowerCase();
  // Hostname is already lowercased by the URL API for ASCII hosts.
  url.hostname = url.hostname.toLowerCase();

  // Drop default ports from the normalized href for stable comparison.
  if (
    (url.protocol === "http:" && url.port === "80") ||
    (url.protocol === "https:" && url.port === "443")
  ) {
    url.port = "";
  }

  const hostname = url.hostname;

  return {
    href: url.href,
    protocol: url.protocol,
    hostname,
    port: url.port,
    pathname: url.pathname,
    search: url.search,
    hash: url.hash,
    username: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
    isIpAddress: isIpHostname(hostname),
  };
}
