/**
 * Redacts secrets from URLs before any logging or analytics.
 *
 * Phase 1 does not store scanned URLs. This helper exists so future
 * logging never accidentally persists tokens, passwords, or query secrets.
 */

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "auth",
  "authorization",
  "api_key",
  "apikey",
  "key",
  "secret",
  "password",
  "passwd",
  "pwd",
  "session",
  "sessionid",
  "sid",
  "code",
  "otp",
  "signature",
  "sig",
  "jwt",
  "bearer",
]);

/** Token chosen to survive URL serialization without percent-encoding brackets. */
const REDACTED = "REDACTED";

/**
 * Returns a log-safe representation of a URL string.
 * On parse failure or non-http(s) schemes, returns a generic placeholder
 * (never the raw input — scripts/data URLs must not be logged).
 */
export function redactUrlForLogging(raw: string): string {
  if (!raw || typeof raw !== "string") {
    return "[invalid-url]";
  }

  try {
    const url = new URL(raw.trim());

    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return `[unsupported-scheme:${url.protocol}]`;
    }

    if (url.username || url.password) {
      url.username = url.username ? REDACTED : "";
      url.password = url.password ? REDACTED : "";
    }

    if (url.search) {
      const params = new URLSearchParams(url.search);
      const next = new URLSearchParams();
      for (const [key, value] of params.entries()) {
        const lower = key.toLowerCase();
        if (
          SENSITIVE_QUERY_KEYS.has(lower) ||
          lower.includes("token") ||
          lower.includes("secret") ||
          lower.includes("password") ||
          lower.includes("key")
        ) {
          next.set(key, REDACTED);
        } else {
          // Still avoid logging full query values — keep key presence only.
          next.set(key, value.length > 0 ? "omitted" : "");
        }
      }
      const serialized = next.toString();
      url.search = serialized ? `?${serialized}` : "";
    }

    return url.toString();
  } catch {
    return "[unparseable-url]";
  }
}
