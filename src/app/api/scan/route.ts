/**
 * POST /api/scan — Phase 1 static URL analysis.
 *
 * SECURITY BOUNDARY:
 * This route never fetches, opens, or resolves the submitted URL for retrieval.
 * Analysis is string-level only. Future remote scanning must go through a
 * dedicated protected service — never fetch(userProvidedUrl) here.
 */

import { checkRateLimit } from "@/config/security";
import { evaluateRisk } from "@/lib/security/risk-engine";
import { createPhase1Registry } from "@/lib/security/scanner-registry";
import type { ScanApiErrorBody, ScanApiSuccessBody } from "@/lib/security/types";
import { redactUrlForLogging } from "@/lib/security/url-redaction";
import { validateUrl } from "@/lib/security/url-validator";
import {
  parseScanRequestBody,
  validateContentLengthHeader,
} from "@/lib/validation/scan-request";

export const runtime = "nodejs";

function errorResponse(
  status: number,
  code: string,
  message: string,
): Response {
  const body: ScanApiErrorBody = { error: { code, message } };
  return Response.json(body, { status });
}

export async function POST(request: Request): Promise<Response> {
  try {
    const lengthError = validateContentLengthHeader(
      request.headers.get("content-length"),
    );
    if (lengthError) {
      return errorResponse(lengthError.status, lengthError.code, lengthError.message);
    }

    // Rate-limit hook (Phase 1 always allows). Use a coarse key only —
    // do not log full IPs alongside URLs.
    const forwarded = request.headers.get("x-forwarded-for");
    const clientKey = forwarded?.split(",")[0]?.trim() || "anonymous";
    const rate = await checkRateLimit({
      clientKey,
      endpoint: "/api/scan",
    });
    if (!rate.allowed) {
      return errorResponse(
        429,
        "rate_limited",
        "Too many scan requests. Please try again later.",
      );
    }

    let rawText: string;
    try {
      rawText = await request.text();
    } catch {
      return errorResponse(400, "unreadable_body", "Unable to read request body.");
    }

    const parsed = parseScanRequestBody(rawText);
    if (!parsed.ok) {
      return errorResponse(parsed.status, parsed.code, parsed.message);
    }

    const validation = validateUrl(parsed.url);
    if (!validation.ok) {
      // Safe to log redacted form only — never query params / secrets.
      console.info(
        JSON.stringify({
          event: "scan_validation_failed",
          code: validation.code,
          url: redactUrlForLogging(parsed.url),
        }),
      );
      return errorResponse(400, validation.code, validation.message);
    }

    const registry = createPhase1Registry();
    const checkBatches = await Promise.all(
      registry.local.map((scanner) =>
        Promise.resolve(scanner.analyze(validation.normalized)),
      ),
    );
    const checks = checkBatches.flat();

    const result: ScanApiSuccessBody = evaluateRisk(
      validation.normalized.href,
      validation.normalized.hostname,
      checks,
    );

    console.info(
      JSON.stringify({
        event: "scan_completed",
        classification: result.classification,
        score: result.score,
        // Hostname only — never full URL with query string in logs.
        hostname: result.hostname,
      }),
    );

    return Response.json(result, { status: 200 });
  } catch {
    // Never expose stack traces or internal exception messages.
    return errorResponse(
      500,
      "internal_error",
      "An unexpected error occurred while analyzing the URL.",
    );
  }
}

export async function GET(): Promise<Response> {
  return errorResponse(405, "method_not_allowed", "Use POST with a JSON body.");
}
