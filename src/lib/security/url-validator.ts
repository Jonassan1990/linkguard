/**
 * Strict URL validation before any analysis.
 * Only http: and https: schemes are accepted.
 */

import {
  ALLOWED_SCHEMES,
  MAX_URL_LENGTH,
  REJECTED_SCHEMES,
} from "@/config/security";
import { normalizeUrl } from "@/lib/security/url-normalizer";
import type { UrlValidationResult } from "@/lib/security/types";

function detectScheme(raw: string): string | null {
  const match = raw.trim().match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  return match ? `${match[1].toLowerCase()}:` : null;
}

/**
 * Validate and normalize a user-submitted URL string.
 * Does not perform any network I/O.
 */
export function validateUrl(input: unknown): UrlValidationResult {
  if (typeof input !== "string") {
    return {
      ok: false,
      code: "malformed",
      message: "URL must be a string.",
    };
  }

  const trimmed = input.trim();

  if (!trimmed) {
    return {
      ok: false,
      code: "empty",
      message: "URL is required.",
    };
  }

  if (trimmed.length > MAX_URL_LENGTH) {
    return {
      ok: false,
      code: "too_long",
      message: `URL exceeds maximum length of ${MAX_URL_LENGTH} characters.`,
    };
  }

  // Reject whitespace / control characters that often indicate injection.
  if (/[\u0000-\u001F\u007F\s]/.test(trimmed)) {
    return {
      ok: false,
      code: "malformed",
      message: "URL contains invalid whitespace or control characters.",
    };
  }

  const scheme = detectScheme(trimmed);
  if (!scheme) {
    return {
      ok: false,
      code: "malformed",
      message: "URL must include an http:// or https:// scheme.",
    };
  }

  if ((REJECTED_SCHEMES as readonly string[]).includes(scheme)) {
    return {
      ok: false,
      code: "unsupported_scheme",
      message: `Scheme "${scheme}" is not allowed. Only http and https URLs can be analyzed.`,
    };
  }

  if (!(ALLOWED_SCHEMES as readonly string[]).includes(scheme)) {
    return {
      ok: false,
      code: "unsupported_scheme",
      message: `Scheme "${scheme}" is not allowed. Only http and https URLs can be analyzed.`,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      ok: false,
      code: "malformed",
      message: "URL is malformed and could not be parsed.",
    };
  }

  // URL constructor can normalize odd inputs; re-check scheme.
  if (!(ALLOWED_SCHEMES as readonly string[]).includes(parsed.protocol)) {
    return {
      ok: false,
      code: "unsupported_scheme",
      message: `Scheme "${parsed.protocol}" is not allowed.`,
    };
  }

  if (!parsed.hostname) {
    return {
      ok: false,
      code: "malformed",
      message: "URL is missing a hostname.",
    };
  }

  // Reject credentials-only weirdness already handled; reject empty host edge cases.
  if (parsed.hostname === "." || parsed.hostname.includes(" ")) {
    return {
      ok: false,
      code: "malformed",
      message: "URL hostname is invalid.",
    };
  }

  const normalized = normalizeUrl(parsed);

  return {
    ok: true,
    parsed,
    normalized,
  };
}
