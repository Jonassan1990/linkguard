/**
 * Request-body validation for POST /api/scan.
 * Designed so rate limiting and size limits can wrap this cleanly.
 */

import { MAX_SCAN_BODY_BYTES, MAX_URL_LENGTH } from "@/config/security";

export interface ScanRequestSuccess {
  ok: true;
  url: string;
}

export interface ScanRequestFailure {
  ok: false;
  status: number;
  code: string;
  message: string;
}

export type ScanRequestResult = ScanRequestSuccess | ScanRequestFailure;

export function validateContentLengthHeader(
  contentLength: string | null,
): ScanRequestFailure | null {
  if (contentLength === null) return null;
  const length = Number(contentLength);
  if (!Number.isFinite(length) || length < 0) {
    return {
      ok: false,
      status: 400,
      code: "invalid_content_length",
      message: "Invalid Content-Length header.",
    };
  }
  if (length > MAX_SCAN_BODY_BYTES) {
    return {
      ok: false,
      status: 413,
      code: "payload_too_large",
      message: `Request body must not exceed ${MAX_SCAN_BODY_BYTES} bytes.`,
    };
  }
  return null;
}

/**
 * Parse and validate the JSON body for a scan request.
 * Does not log the URL (privacy).
 */
export function parseScanRequestBody(rawText: string): ScanRequestResult {
  if (rawText.length > MAX_SCAN_BODY_BYTES) {
    return {
      ok: false,
      status: 413,
      code: "payload_too_large",
      message: `Request body must not exceed ${MAX_SCAN_BODY_BYTES} bytes.`,
    };
  }

  let body: unknown;
  try {
    body = JSON.parse(rawText) as unknown;
  } catch {
    return {
      ok: false,
      status: 400,
      code: "invalid_json",
      message: "Request body must be valid JSON.",
    };
  }

  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return {
      ok: false,
      status: 400,
      code: "invalid_body",
      message: 'Request body must be an object with a string "url" field.',
    };
  }

  const record = body as Record<string, unknown>;

  if (!("url" in record)) {
    return {
      ok: false,
      status: 400,
      code: "missing_url",
      message: 'Missing required field "url".',
    };
  }

  if (typeof record.url !== "string") {
    return {
      ok: false,
      status: 400,
      code: "invalid_url_type",
      message: 'Field "url" must be a string.',
    };
  }

  if (record.url.length > MAX_URL_LENGTH) {
    return {
      ok: false,
      status: 400,
      code: "url_too_long",
      message: `URL exceeds maximum length of ${MAX_URL_LENGTH} characters.`,
    };
  }

  // Reject unexpected top-level keys later phases may extend carefully.
  const allowedKeys = new Set(["url"]);
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      return {
        ok: false,
        status: 400,
        code: "unexpected_field",
        message: `Unexpected field "${key}".`,
      };
    }
  }

  return { ok: true, url: record.url };
}
