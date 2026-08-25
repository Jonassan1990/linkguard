/**
 * SSRF target detection for user-submitted URLs.
 *
 * SECURITY BOUNDARY (CRITICAL):
 * LinkGuard Phase 1 NEVER fetches or opens the submitted URL.
 * Static analysis inspects the URL string only.
 *
 * This module detects dangerous / internal targets so that:
 * 1. Phase 1 can surface them as high-risk in static analysis.
 * 2. Future dedicated scanning services can reuse the same checks
 *    before any network request is made.
 *
 * NEVER implement fetch(userProvidedUrl) inside the Vercel application.
 * Remote retrieval must occur only in an isolated scanning service
 * with its own egress controls, DNS pinning, and allowlists.
 */

import { INTERNAL_HOSTNAMES, METADATA_HOSTNAMES } from "@/config/security";

export interface SsrfAssessment {
  isDangerous: boolean;
  reasons: string[];
}

function parseIpv4(hostname: string): number[] | null {
  const parts = hostname.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    // Reject leading-zero ambiguity (e.g. 0177.0.0.1) except bare 0.
    if (part.length > 1 && part.startsWith("0")) return null;
    octets.push(n);
  }
  return octets;
}

function isIpv4PrivateOrReserved(octets: number[]): string | null {
  const [a, b] = octets;

  // 0.0.0.0/8 — "this network"
  if (a === 0) return "IPv4 this-network range (0.0.0.0/8)";

  // 127.0.0.0/8 — loopback
  if (a === 127) return "IPv4 loopback (127.0.0.0/8)";

  // 10.0.0.0/8 — private
  if (a === 10) return "private IPv4 range (10.0.0.0/8)";

  // 172.16.0.0/12 — private
  if (a === 172 && b >= 16 && b <= 31) {
    return "private IPv4 range (172.16.0.0/12)";
  }

  // 192.168.0.0/16 — private
  if (a === 192 && b === 168) return "private IPv4 range (192.168.0.0/16)";

  // 169.254.0.0/16 — link-local (includes cloud metadata 169.254.169.254)
  if (a === 169 && b === 254) return "link-local IPv4 (169.254.0.0/16)";

  // 100.64.0.0/10 — carrier-grade NAT / shared address space
  if (a === 100 && b >= 64 && b <= 127) {
    return "shared address space (100.64.0.0/10)";
  }

  // 192.0.0.0/24 — IETF protocol assignments
  if (a === 192 && b === 0 && octets[2] === 0) {
    return "IETF special-purpose IPv4 (192.0.0.0/24)";
  }

  // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 — documentation
  if (
    (a === 192 && b === 0 && octets[2] === 2) ||
    (a === 198 && b === 51 && octets[2] === 100) ||
    (a === 203 && b === 0 && octets[2] === 113)
  ) {
    return "documentation IPv4 range";
  }

  // 198.18.0.0/15 — benchmarking
  if (a === 198 && (b === 18 || b === 19)) {
    return "benchmarking IPv4 range (198.18.0.0/15)";
  }

  // 224.0.0.0/4 — multicast
  if (a >= 224 && a <= 239) return "multicast IPv4 range";

  // 240.0.0.0/4 — reserved / broadcast class
  if (a >= 240) return "reserved IPv4 range";

  return null;
}

function normalizeIpv6(hostname: string): string {
  let host = hostname.toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  // Strip zone id (fe80::1%eth0)
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }
  return host;
}

function expandIpv6(addr: string): number[] | null {
  const lower = addr.toLowerCase();
  // IPv4-mapped IPv6: ::ffff:192.0.2.1
  const v4Mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Mapped) {
    const octets = parseIpv4(v4Mapped[1]);
    if (!octets) return null;
    return [0, 0, 0, 0, 0, 0xffff, (octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
  }

  if (!lower.includes(":")) return null;

  const sides = lower.split("::");
  if (sides.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (side === "") return [];
    const parts = side.split(":");
    const out: number[] = [];
    for (const p of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
      out.push(parseInt(p, 16));
    }
    return out;
  };

  if (sides.length === 1) {
    const groups = parseSide(sides[0]);
    if (!groups || groups.length !== 8) return null;
    return groups;
  }

  const left = parseSide(sides[0]);
  const right = parseSide(sides[1]);
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;
  return [...left, ...Array(missing).fill(0), ...right];
}

function isIpv6LocalOrPrivate(groups: number[]): string | null {
  // ::1 — loopback
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 1
  ) {
    return "IPv6 loopback (::1)";
  }

  // :: — unspecified
  if (groups.every((g) => g === 0)) {
    return "IPv6 unspecified address (::)";
  }

  // IPv4-mapped — re-check embedded IPv4
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const a = (groups[6] >> 8) & 0xff;
    const b = groups[6] & 0xff;
    const c = (groups[7] >> 8) & 0xff;
    const d = groups[7] & 0xff;
    const reason = isIpv4PrivateOrReserved([a, b, c, d]);
    if (reason) return `IPv4-mapped address: ${reason}`;
  }

  // fc00::/7 — unique local
  if ((groups[0] & 0xfe00) === 0xfc00) {
    return "IPv6 unique-local (fc00::/7)";
  }

  // fe80::/10 — link-local
  if ((groups[0] & 0xffc0) === 0xfe80) {
    return "IPv6 link-local (fe80::/10)";
  }

  return null;
}

function looksLikeIpv6(hostname: string): boolean {
  const h = normalizeIpv6(hostname);
  return h.includes(":");
}

/**
 * Assess whether a hostname would be an unsafe fetch target.
 * Used for static risk scoring and as a gate for any future fetch service.
 */
export function assessSsrfTarget(hostname: string): SsrfAssessment {
  const reasons: string[] = [];
  const host = hostname.trim().toLowerCase().replace(/\.$/, "");

  if (!host) {
    return { isDangerous: true, reasons: ["empty hostname"] };
  }

  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;

  if (METADATA_HOSTNAMES.some((m) => bare === m || host === m)) {
    reasons.push("cloud metadata / SSRF honeypot target");
  }

  if (
    INTERNAL_HOSTNAMES.some(
      (n) => bare === n || bare.endsWith(`.${n}`),
    )
  ) {
    reasons.push("obvious internal hostname");
  }

  // Decimal / hex / octal IP tricks are rare via URL API but hostname may be raw.
  const ipv4 = parseIpv4(bare);
  if (ipv4) {
    const reason = isIpv4PrivateOrReserved(ipv4);
    if (reason) reasons.push(reason);
  } else if (looksLikeIpv6(host)) {
    const groups = expandIpv6(normalizeIpv6(host));
    if (groups) {
      const reason = isIpv6LocalOrPrivate(groups);
      if (reason) reasons.push(reason);
    }
  }

  // .local / .internal / .localhost TLDs
  if (
    bare.endsWith(".local") ||
    bare.endsWith(".internal") ||
    bare.endsWith(".localhost") ||
    bare.endsWith(".lan") ||
    bare.endsWith(".home") ||
    bare.endsWith(".corp") ||
    bare.endsWith(".intranet")
  ) {
    reasons.push("non-public special-use domain");
  }

  return {
    isDangerous: reasons.length > 0,
    reasons,
  };
}
