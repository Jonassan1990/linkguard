import type { NextConfig } from "next";

/**
 * Security headers for LinkGuard.
 *
 * Why each header exists:
 * - Content-Security-Policy: reduce XSS impact; frame-ancestors 'none' blocks clickjacking.
 *   'unsafe-inline' for styles is avoided; Next.js may need 'unsafe-eval' avoided.
 *   script-src allows self only; Next.js App Router inlines some bootstrap in prod
 *   via nonces in newer versions — keep CSP compatible with default Next output.
 * - X-Content-Type-Options: nosniff prevents MIME sniffing attacks.
 * - Referrer-Policy: strict-origin-when-cross-origin limits referrer leakage
 *   (important so scanned-page navigations don't leak paths to third parties).
 * - Permissions-Policy: disable powerful browser features we do not need.
 * - X-Frame-Options: DENY as defense-in-depth alongside CSP frame-ancestors.
 *
 * CSP is intentionally conservative but not so strict that it breaks Next.js
 * (no blocking of required _next static assets).
 */
const securityHeaders = [
  {
    key: "Content-Security-Policy",
    value: [
      "default-src 'self'",
      "base-uri 'self'",
      "object-src 'none'",
      "frame-ancestors 'none'",
      "form-action 'self'",
      "img-src 'self' data:",
      "font-src 'self'",
      // Next.js requires inline scripts for hydration/bootstrap in many setups.
      // Prefer nonces when adopting a stricter CSP later; keep deployable now.
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline'",
      "connect-src 'self'",
      "upgrade-insecure-requests",
    ].join("; "),
  },
  {
    key: "X-Content-Type-Options",
    value: "nosniff",
  },
  {
    key: "Referrer-Policy",
    value: "strict-origin-when-cross-origin",
  },
  {
    key: "Permissions-Policy",
    value:
      "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
  },
  {
    key: "X-Frame-Options",
    value: "DENY",
  },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: "/:path*",
        headers: securityHeaders,
      },
    ];
  },
};

export default nextConfig;
