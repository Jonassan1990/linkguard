/**
 * POST /api/scan — static URL analysis + threat intelligence (Phase 2A).
 *
 * SECURITY BOUNDARY:
 * This route never fetches, opens, or resolves the submitted URL for retrieval.
 * Static analysis is string-level only. Threat intelligence queries official
 * provider APIs (VirusTotal, Google Web Risk) — never fetch(userProvidedUrl).
 */

import { checkRateLimit } from "@/config/security";
import { lookupThreatIntelligence } from "@/lib/threat-intelligence";
import { evaluateRisk } from "@/lib/security/risk-engine";
import { createStaticAnalysisRegistry } from "@/lib/security/scanner-registry";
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
      console.info(
        JSON.stringify({
          event: "scan_validation_failed",
          code: validation.code,
          url: redactUrlForLogging(parsed.url),
        }),
      );
      return errorResponse(400, validation.code, validation.message);
    }

    const registry = createStaticAnalysisRegistry();
    const [checkBatches, threatIntelligence] = await Promise.all([
      Promise.all(
        registry.local.map((scanner) =>
          Promise.resolve(scanner.analyze(validation.normalized)),
        ),
      ),
      lookupThreatIntelligence(validation.normalized.href),
    ]);
    const checks = checkBatches.flat();

    const result: ScanApiSuccessBody = evaluateRisk(
      validation.normalized.href,
      validation.normalized.hostname,
      checks,
      threatIntelligence,
    );

    console.info(
      JSON.stringify({
        event: "scan_completed",
        classification: result.classification,
        score: result.score,
        hostname: result.hostname,
        threatIntelligenceStatus: result.threatIntelligence.map((entry) => ({
          provider: entry.provider,
          status: entry.status,
        })),
      }),
    );

    return Response.json(result, { status: 200 });
  } catch {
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
