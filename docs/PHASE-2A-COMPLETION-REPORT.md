# LinkGuard — Phase 2A Completion Report (For ChatGPT)

**Project:** LinkGuard  
**Repository:** `github.com/Jonassan1990/linkguard`  
**Branch:** `cursor/phase-2a-virustotal-93f3`  
**PR:** https://github.com/Jonassan1990/linkguard/pull/1 (Draft)  
**Base branch:** `cursor/linkguard-phase1-9b77`  
**Date:** 2026-08-25  
**Status:** Phase 2A complete — awaiting approval before Phase 2B

---

## Context for ChatGPT

LinkGuard is a URL safety scanner. Phase 1 (static URL analysis) was already complete, tested, and deployed to Vercel. Phase 2A adds **VirusTotal threat intelligence only**. Phase 1 was not rebuilt or redesigned.

**Critical security rule:** LinkGuard must NEVER `fetch(userProvidedUrl)` or connect to the submitted host. The only new outbound HTTP in Phase 2A is LinkGuard server → official VirusTotal API v3.

---

## 1. Files Created

| File | Purpose |
|------|---------|
| `src/lib/threat-intelligence/types.ts` | Normalized `ThreatIntelligenceResult` types and status enum |
| `src/lib/threat-intelligence/provider.ts` | `ThreatIntelligenceProvider` interface for future providers |
| `src/lib/threat-intelligence/virustotal.ts` | VirusTotal API v3 report lookup (read-only, no URL submission) |
| `src/lib/threat-intelligence/index.ts` | Provider orchestration, exports, `lookupThreatIntelligence()` |
| `src/lib/threat-intelligence/threat-intelligence-scoring.ts` | Centralized deterministic TI scoring rules |
| `src/lib/threat-intelligence/__tests__/virustotal.test.ts` | 16 unit tests for provider + scoring (mocked fetch) |
| `src/lib/security/__tests__/risk-engine-threat-intelligence.test.ts` | 8 integration tests for risk engine + TI |
| `src/components/scanner/ThreatIntelligence.tsx` | UI section for threat intelligence results |

---

## 2. Files Modified

| File | Change |
|------|--------|
| `src/app/api/scan/route.ts` | Runs static analysis + TI lookup in parallel; extends response |
| `src/lib/security/types.ts` | Added `threatIntelligence: ThreatIntelligenceResult[]` to `ScanAnalysisResult` |
| `src/lib/security/risk-engine.ts` | Extended: `staticScore + tiScore`; updated recommendations |
| `src/lib/security/scanner-registry.ts` | Added `createStaticAnalysisRegistry()` alias |
| `src/config/security.ts` | Added `VIRUSTOTAL_TIMEOUT_MS` (default 8000ms) |
| `src/components/scanner/ScanResult.tsx` | Split into "Static Analysis" + "Threat Intelligence" sections |
| `src/components/scanner/UrlScanner.tsx` | Added `if (loading) return` guard against double-submit |
| `.env.example` | Documented `VIRUSTOTAL_API_KEY` and `VIRUSTOTAL_TIMEOUT_MS` |
| `README.md` | Phase 2A docs, privacy disclosure, Vercel setup instructions |

---

## 3. Architecture Changes

### Before (Phase 1)

```
Browser → POST /api/scan → Static Analyzer → Risk Engine → Response
```

### After (Phase 2A)

```
Browser
   │
   v
POST /api/scan
   │
   ├── Static Analyzer (Phase 1, unchanged)
   │       └── string-level URL checks only
   │
   └── lookupThreatIntelligence()
           └── VirusTotalProvider
                   └── GET https://www.virustotal.com/api/v3/urls/{base64url-id}
```

### Design decisions

- Provider abstraction via `ThreatIntelligenceProvider` interface — ready for Google Web Risk etc.
- TI logic NOT inside `route.ts` — clean separation
- Static scanners and TI run in parallel via `Promise.all`
- Provider failures captured per-provider; never throw to route handler
- Phase 1 `checks[]` array remains static-only; TI in separate `threatIntelligence[]` field

---

## 4. VirusTotal Integration Behavior

| Aspect | Implementation |
|--------|----------------|
| API version | VirusTotal API v3 |
| Operation | **Report lookup only** — `GET /api/v3/urls/{id}` |
| URL submission | **NOT implemented** — no POST to request new scans |
| URL identifier | URL-safe Base64 encoding without `=` padding |
| Timeout | 8 seconds default (`VIRUSTOTAL_TIMEOUT_MS`), via `AbortController` |
| Retries | None — one request per scan; no retry loops on 429 |
| Missing API key | Returns `not-configured`; scan still succeeds |
| Raw response | Never sent to client — normalized to internal model |

### Status handling

| HTTP / condition | Status returned |
|------------------|-----------------|
| 200 + valid stats | `available` |
| 404 | `not-found` |
| 429 | `rate-limited` |
| 401 / 403 | `error` (invalid API key) |
| 500 / 503 | `unavailable` |
| Timeout (AbortError) | `unavailable` |
| Malformed JSON/body | `error` |
| No `VIRUSTOTAL_API_KEY` | `not-configured` |

---

## 5. Risk Scoring Changes

Phase 1 static scoring is **preserved**. TI scoring is **additive** and centralized in `threat-intelligence-scoring.ts`.

| Evidence | Score impact |
|----------|-------------|
| Each malicious engine (status=`available`) | +7 (cap 56 total from malicious) |
| Each suspicious engine (status=`available`) | +4 (cap 20 total from suspicious) |
| No VT report (status=`not-found`) | +8 (unknown reputation — NOT safe) |
| Clean report (malicious=0, suspicious=0) | +0 (does NOT mean safe) |
| Unavailable / rate-limited / error / not-configured | +0 |

**Formula:** `finalScore = clamp(staticScore + tiScore, 0, 100)`  
**TI max contribution:** 70 points  
**Classification bands unchanged:** 0–24 low-risk, 25–49 caution, 50–74 suspicious, 75–100 high-risk

### Example scores

- `https://example.com` + clean VT report → score ~0, classification `low-risk`
- `https://example.com` + 8 malicious, 2 suspicious → score ≥56, classification `suspicious` or `high-risk`
- `https://example.com` + 3 suspicious only → score +12
- `https://example.com` + not-found → score +8 vs baseline

---

## 6. Privacy / Security Controls

| Control | Status |
|---------|--------|
| Never `fetch(userProvidedUrl)` | ✅ Preserved |
| Only outbound: VirusTotal API | ✅ |
| API key server-side only | ✅ No `NEXT_PUBLIC_*` |
| API key never logged | ✅ |
| API key never in API response | ✅ |
| Full submitted URL never logged | ✅ Uses `redactUrlForLogging()` on validation failures |
| Scan success logs: hostname + TI status only | ✅ |
| No fake "0 malicious" when provider unchecked | ✅ UI shows Unavailable/Not Configured instead |
| SSRF protections from Phase 1 | ✅ Unchanged |
| URLs sent to VirusTotal when key configured | ⚠️ Disclosed in README — third-party privacy policy applies |

---

## 7. New Tests

### `src/lib/threat-intelligence/__tests__/virustotal.test.ts` (16 tests)

- URL-safe Base64 encoding
- Missing API key → `not-configured`
- Clean report (0 malicious, 0 suspicious) → `available`, not treated as safe
- Malicious report (8 malicious, 2 suspicious)
- Suspicious-only (3 suspicious)
- HTTP 404 → `not-found`
- HTTP 429 → `rate-limited`
- HTTP 500/503 → `unavailable`
- HTTP 401/403 → `error`, no secret leakage
- Timeout → `unavailable`
- Malformed response → `error` (fail-safe)
- Scoring: clean, malicious, suspicious, not-found, unavailable

### `src/lib/security/__tests__/risk-engine-threat-intelligence.test.ts` (8 tests)

- Clean VT report does not claim URL is safe
- Malicious report substantially increases risk
- Suspicious-only moderately increases risk
- Not-found not treated as safe
- Unavailable: Phase 1 still succeeds
- Rate-limited: Phase 1 still succeeds
- Missing API key: Phase 1 still succeeds
- `threatIntelligence[]` included in payload

---

## 8. Total Tests Passing

**47 / 47** across 3 test files:

- 23 existing Phase 1 tests (unchanged, all passing)
- 24 new Phase 2A tests

---

## 9. `npm run lint`

**Result:** ✅ Pass — no errors

---

## 10. `npm test`

**Result:** ✅ Pass

```
Test Files  3 passed (3)
Tests       47 passed (47)
```

---

## 11. `npm run build`

**Result:** ✅ Pass

```
Next.js 16.3.2 (Turbopack)
✓ Compiled successfully
Route (app)
┌ ○ /
├ ○ /_not-found
└ ƒ /api/scan
```

---

## 12. Environment Variables

| Variable | Required | Default | Notes |
|----------|----------|---------|-------|
| `VIRUSTOTAL_API_KEY` | No | — | Without it: TI returns `not-configured`, Phase 1 works |
| `VIRUSTOTAL_TIMEOUT_MS` | No | `8000` | VirusTotal HTTP timeout in ms |

App builds and runs without any env vars defined.

---

## 13. Technical Debt

1. Rate limiting still a stub (Phase 1 carryover — always allows)
2. Only VirusTotal implemented; Google Web Risk interface ready but not wired
3. VT report lookup only — no fresh URL submission (by design for 2A)
4. `lastAnalysisDate` uses UTC date slice — possible day-boundary edge cases
5. No API route integration tests — only unit tests with mocked fetch
6. Shortener list incomplete (Phase 1 carryover)

---

## 14. Vercel Configuration (Manual Steps)

1. Open [Vercel Dashboard](https://vercel.com) → LinkGuard project
2. Go to **Settings → Environment Variables**
3. Add:
   - **Name:** `VIRUSTOTAL_API_KEY`
   - **Value:** VirusTotal API v3 key from https://www.virustotal.com/gui/join-us
   - **Environments:** Production (and Preview/Development if desired)
4. Optional: `VIRUSTOTAL_TIMEOUT_MS` = `8000`
5. **Redeploy** the project

Without the key: Phase 1 works normally; UI shows VirusTotal **Not Configured**.

---

## API Response Contract (Phase 2A)

```json
{
  "normalizedUrl": "https://example.com/path",
  "hostname": "example.com",
  "score": 0,
  "classification": "low-risk",
  "checks": [
    {
      "id": "https",
      "status": "pass",
      "severity": "none",
      "scoreImpact": 0,
      "title": "...",
      "explanation": "..."
    }
  ],
  "threatIntelligence": [
    {
      "provider": "virustotal",
      "status": "available",
      "malicious": 0,
      "suspicious": 0,
      "harmless": 63,
      "undetected": 11,
      "reputation": 0,
      "lastAnalysisDate": "2024-09-10"
    }
  ],
  "recommendation": "..."
}
```

### `threatIntelligence[].status` values

`available` | `not-found` | `unavailable` | `rate-limited` | `error` | `not-configured`

---

## What Was NOT Implemented (By Design)

- Google Web Risk / Safe Browsing
- AI analysis
- DNS / domain-age intelligence
- WHOIS / RDAP
- Browser sandbox
- Redirect following
- Authentication
- Database / scan history
- Automatic VT URL submission
- Retry loops on rate limits

---

## Tech Stack (Unchanged)

- Next.js 16 App Router
- React 19
- TypeScript strict
- Tailwind CSS 4
- Vitest
- Vercel deployment
- GitHub

---

## Next Steps (Blocked — Awaiting Approval)

Do NOT proceed to Phase 2B until explicitly approved. Potential next phases:

- Phase 2B: Google Web Risk
- Rate limiting (Upstash Redis)
- Domain intelligence
- Brand impersonation
- AI explanations
- Isolated browser scanner (separate service)

---

## Git Summary

```
Branch:  cursor/phase-2a-virustotal-93f3
Commit:  feat: Phase 2A VirusTotal threat intelligence integration
PR:      #1 (draft)
Files:   17 changed, +1188 / -60 lines
```

---

*Copy this file into ChatGPT for full project context on Phase 2A.*
