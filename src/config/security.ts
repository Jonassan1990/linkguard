/**
 * LinkGuard security configuration.
 *
 * SECURITY BOUNDARY:
 * Phase 1 performs static analysis of the URL string only.
 * The Vercel application MUST NEVER fetch or open a user-submitted URL.
 * Future remote fetching belongs exclusively in a dedicated, isolated
 * scanning service — never via fetch(userProvidedUrl) in this app.
 */

/** Maximum accepted URL length (characters). */
export const MAX_URL_LENGTH = 2048;

/** Maximum request body size for POST /api/scan (bytes). */
export const MAX_SCAN_BODY_BYTES = 8_192;

/** Allowed URL schemes for static analysis. */
export const ALLOWED_SCHEMES = ["http:", "https:"] as const;

/** Schemes that are always rejected. */
export const REJECTED_SCHEMES = [
  "file:",
  "ftp:",
  "javascript:",
  "data:",
  "blob:",
  "vbscript:",
  "about:",
] as const;

/**
 * Common URL shorteners. Shortened links are scored as needing
 * additional inspection — not automatically malicious.
 */
export const URL_SHORTENERS = [
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "adf.ly",
  "bit.do",
  "shorturl.at",
  "rebrand.ly",
  "cutt.ly",
  "tiny.cc",
  "rb.gy",
  "v.gd",
  "clck.ru",
  "s.id",
  "trib.al",
  "lnkd.in",
  "bl.ink",
] as const;

/** Hostnames treated as obviously internal / non-public. */
export const INTERNAL_HOSTNAMES = [
  "localhost",
  "localhost.localdomain",
  "local",
  "internal",
  "intranet",
  "corp",
  "private",
  "lan",
  "home",
  "localdomain",
  "kubernetes.default",
  "kubernetes.default.svc",
  "metadata.google.internal",
] as const;

/** Well-known cloud metadata / SSRF targets. */
export const METADATA_HOSTNAMES = [
  "169.254.169.254",
  "metadata.google.internal",
  "metadata",
  "instance-data",
] as const;

/** Ports commonly used for admin/dev that warrant a warning when explicit. */
export const SUSPICIOUS_PORTS = new Set([
  21, 22, 23, 25, 69, 110, 135, 139, 143, 445, 993, 995, 1433, 1521, 3306,
  3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017,
]);

/** Standard ports that are not flagged when explicit. */
export const STANDARD_PORTS = new Set([80, 443]);

/** Thresholds for static heuristics. */
export const THRESHOLDS = {
  /** URL length above which we flag "unusually long". */
  longUrlLength: 150,
  /** Hostname labels beyond this count (excluding TLD chain) are excessive. */
  excessiveSubdomainLabels: 4,
  /** Percent-encoded sequences above this ratio of path+query are excessive. */
  excessiveEncodingRatio: 0.25,
  /** Absolute count of %XX sequences that alone is suspicious. */
  excessiveEncodingCount: 8,
} as const;

/** Default timeout for VirusTotal API lookups (milliseconds). */
export const VIRUSTOTAL_TIMEOUT_MS = Number(
  process.env.VIRUSTOTAL_TIMEOUT_MS ?? 8_000,
);

/** Default timeout for Google Web Risk API lookups (milliseconds). */
export const GOOGLE_WEB_RISK_TIMEOUT_MS = Number(
  process.env.GOOGLE_WEB_RISK_TIMEOUT_MS ?? 8_000,
);

/** Risk score classification bands (inclusive). */
export const RISK_BANDS = {
  low: { min: 0, max: 24, label: "low-risk" as const },
  caution: { min: 25, max: 49, label: "caution" as const },
  suspicious: { min: 50, max: 74, label: "suspicious" as const },
  high: { min: 75, max: 100, label: "high-risk" as const },
} as const;

/**
 * Hook point for future rate limiting.
 * Phase 1 documents the interface; no external store is wired yet.
 */
export interface RateLimitContext {
  /** Client identifier (e.g. IP hash). Never store raw PII without policy review. */
  clientKey: string;
  /** Endpoint being limited. */
  endpoint: string;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining?: number;
  retryAfterSeconds?: number;
}

/**
 * Placeholder rate-limit check — always allows in Phase 1.
 * Replace with Redis / Upstash / edge middleware in a later phase.
 */
export async function checkRateLimit(
  ctx: RateLimitContext,
): Promise<RateLimitResult> {
  void ctx;
  return { allowed: true };
}
