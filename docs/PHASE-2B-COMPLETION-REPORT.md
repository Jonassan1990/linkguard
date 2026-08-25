# LinkGuard — Phase 2B Completion Report (For ChatGPT)

**Project:** LinkGuard  
**Repository:** `github.com/Jonassan1990/linkguard`  
**Branch:** `cursor/phase-2b-google-web-risk-93f3`  
**Base branch:** `cursor/phase-2a-virustotal-93f3`  
**Date:** 2026-08-25  
**Status:** Phase 2B complete — awaiting approval before next phase

---

## Context for ChatGPT

LinkGuard is a URL safety scanner on Next.js 16 / React 19 / TypeScript / Vercel.

- **Phase 1:** Static URL analysis (complete)
- **Phase 2A:** VirusTotal threat intelligence (complete)
- **Phase 2B:** Google Web Risk threat intelligence (this phase)

**Critical security rule:** LinkGuard must NEVER `fetch(userProvidedUrl)`. Only approved threat-intelligence APIs are contacted.

---

## 1. Files Created

| File | Purpose |
|------|---------|
| `src/lib/threat-intelligence/google-web-risk.ts` | Google Web Risk Lookup API provider |
| `src/lib/threat-intelligence/__tests__/google-web-risk.test.ts` | 24 unit/integration tests for GWR + multi-provider |

---

## 2. Files Modified

| File | Change |
|------|--------|
| `src/lib/threat-intelligence/types.ts` | Added `google-web-risk` provider + `threats[]` field |
| `src/lib/threat-intelligence/threat-intelligence-scoring.ts` | GWR scoring, cross-provider malware dedup, cap raised to 80 |
| `src/lib/threat-intelligence/index.ts` | Registers both providers; improved fallback on throw |
| `src/lib/security/risk-engine.ts` | Recommendations for Google Web Risk threat matches |
| `src/config/security.ts` | Added `GOOGLE_WEB_RISK_TIMEOUT_MS` (default 8000) |
| `src/components/scanner/ThreatIntelligence.tsx` | Multi-provider UI with human-readable GWR labels |
| `src/app/api/scan/route.ts` | Comment updated for both providers |
| `.env.example` | Documented `GOOGLE_WEB_RISK_API_KEY` + timeout |
| `README.md` | Phase 2B docs, privacy disclosure, Vercel/Google Cloud setup |

**Not modified:** VirusTotal provider logic (`virustotal.ts`), Phase 1 static analyzer, overall page design.

---

## 3. Google Web Risk Architecture

```
Static Analysis
       |
       +-----------------------+
       |                       |
       v                       v
 VirusTotal             Google Web Risk
 (Phase 2A)              (Phase 2B)
       |                       |
       +-----------+-----------+
                   |
                   v
        threat-intelligence-scoring.ts
                   |
                   v
              Risk Engine
```

Both providers implement `ThreatIntelligenceProvider` and run in parallel via `lookupThreatIntelligence()`. One provider failing does not affect the other.

---

## 4. Exact Google API Endpoint / Method

| Field | Value |
|-------|-------|
| **API** | Google Web Risk API v1 |
| **Method** | `GET` |
| **Endpoint** | `https://webrisk.googleapis.com/v1/uris:search` |
| **Query params** | `uri`, `threatTypes` (×3), `key` |
| **Auth** | API key via `key=` query parameter (server-side only) |
| **Body** | Empty (GET request) |

Example (conceptual):

```
GET https://webrisk.googleapis.com/v1/uris:search
  ?uri=https%3A%2F%2Fexample.com
  &threatTypes=MALWARE
  &threatTypes=SOCIAL_ENGINEERING
  &threatTypes=UNWANTED_SOFTWARE
  &key=API_KEY
```

Empty JSON `{}` response = no known threat match (status `available`, `threats: []`).

---

## 5. Threat Categories Supported

Official Google Web Risk `ThreatType` values queried and normalized:

| Google enum | LinkGuard normalized | UI label |
|-------------|---------------------|----------|
| `MALWARE` | `MALWARE` | Malware |
| `SOCIAL_ENGINEERING` | `SOCIAL_ENGINEERING` | Social engineering / phishing |
| `UNWANTED_SOFTWARE` | `UNWANTED_SOFTWARE` | Unwanted software |
| `SOCIAL_ENGINEERING_EXTENDED_COVERAGE` | mapped to `SOCIAL_ENGINEERING` | Social engineering / phishing |

No invented categories.

---

## 6. Normalized Response Model Changes

Extended existing `ThreatIntelligenceResult` (no parallel model):

```typescript
type ThreatIntelligenceProviderName = "virustotal" | "google-web-risk";

type GoogleWebRiskThreatType =
  | "MALWARE"
  | "SOCIAL_ENGINEERING"
  | "UNWANTED_SOFTWARE";

interface ThreatIntelligenceResult {
  provider: ThreatIntelligenceProviderName;
  status: ThreatIntelligenceStatus;
  malicious: number;      // VirusTotal only
  suspicious: number;     // VirusTotal only
  harmless: number;       // VirusTotal only
  undetected: number;     // VirusTotal only
  reputation?: number;    // VirusTotal only
  lastAnalysisDate?: string;
  threats?: GoogleWebRiskThreatType[];  // Google Web Risk only
  message?: string;
}
```

Google Web Risk uses existing status vocabulary:

| Condition | Status |
|-----------|--------|
| API key missing | `not-configured` |
| No threat match (`{}`) | `available` (threats `[]`) |
| Threat match | `available` (threats populated) |
| HTTP 429 | `rate-limited` |
| HTTP 401/403/400 | `error` |
| HTTP 500/503 / timeout / network | `unavailable` |

**Semantic rule:** Google no-match → `available` with empty threats, score +0, UI says "No known threats reported" — never "safe".

---

## 7. Risk Scoring Changes

Centralized in `threat-intelligence-scoring.ts`:

| Evidence | Score |
|----------|-------|
| VirusTotal malicious engines | +7 each (cap 56) — unchanged |
| VirusTotal suspicious engines | +4 each (cap 20) — unchanged |
| VirusTotal not-found | +8 — unchanged (technical debt noted) |
| Google Web Risk MALWARE | +50 |
| Google Web Risk SOCIAL_ENGINEERING | +50 |
| Google Web Risk UNWANTED_SOFTWARE | +35 |
| Google Web Risk no match | +0 |
| Provider unavailable / error / not-configured | +0 |

**Cross-provider deduplication:** malware-class evidence uses `max(VT malicious score, GWR MALWARE score)` — not summed.

**Caps:**
- GWR multi-category sum capped at 75 per provider before combining
- Total TI contribution capped at **80** (`THREAT_INTELLIGENCE_MAX_SCORE`)
- Final score clamped 0–100 in risk engine

**Examples on clean static URL (score 0):**
- GWR MALWARE alone → 50 (Suspicious band)
- GWR MALWARE + SOCIAL_ENGINEERING → 75+ (High Risk band)
- GWR no match → 0 (no increase)

---

## 8. Multi-Provider Orchestration Behavior

`createThreatIntelligenceProviders()` returns `[VirusTotal, GoogleWebRisk]`.

`lookupThreatIntelligence()` runs both via `Promise.all`. Each provider:
- Has independent timeout (8s default)
- Catches its own errors → returns `unavailable` fallback
- Never throws to `/api/scan`

| Scenario | Result |
|----------|--------|
| VT unavailable + GWR available | Scan succeeds; both results returned |
| GWR rate-limited + VT available | Scan succeeds; both results returned |
| Both unavailable | Static analysis succeeds; TI shows unavailable |
| Neither key configured | Both return `not-configured`; Phase 1 works |
| Only one key configured | Configured provider checks; other `not-configured` |

---

## 9. Privacy / Security Controls

| Control | Status |
|---------|--------|
| Never `fetch(userProvidedUrl)` | ✅ Verified |
| Only approved TI API destinations | ✅ |
| Google API key server-side only | ✅ |
| API keys never logged or returned | ✅ |
| Submitted URLs never logged | ✅ |
| Google request URLs never logged | ✅ |
| No fake zero-threat UI when unchecked | ✅ |
| Privacy disclosure in README | ✅ URLs sent to Google when key configured |
| SSRF protections unchanged | ✅ |

---

## 10. Every outbound `fetch()` Destination in Repository

| Location | Destination | Purpose | Contacts user URL? |
|----------|-------------|---------|-------------------|
| `src/components/scanner/UrlScanner.tsx` | `/api/scan` (same origin) | Client → LinkGuard API | No |
| `src/lib/threat-intelligence/virustotal.ts` | `https://www.virustotal.com/api/v3/urls/{id}` | VT report lookup | No |
| `src/lib/threat-intelligence/google-web-risk.ts` | `https://webrisk.googleapis.com/v1/uris:search?...` | GWR threat lookup | No |

**Security regression check:** No code fetches the submitted host directly. ✅

---

## 11. New Tests Added

**24 new tests** in `google-web-risk.test.ts`:

1. Missing API key → `not-configured`
2. No threat match → `available`, score +0, not "safe"
3. Malware match → strong score increase
4. Social engineering match → strong score increase
5. Unwanted software match → significant score increase
6. Multiple categories → deterministic, capped
7. HTTP 429 → `rate-limited`
8. HTTP 401/403 → `error`, no key leakage
9. HTTP 500/503 → `unavailable`
10. Timeout → `unavailable`
11. Malformed response → fail safely
12. VT failure + GWR success → scan succeeds
13. GWR failure + VT success → scan succeeds
14. Both unavailable → static succeeds
15. Both configured → both results returned
16. Combined scoring → score ≤ 100, deduplicated
17. Extended SE coverage normalization
18. Factory export test
19–24. Scoring unit tests (embedded in above file)

All **47 existing tests preserved** — no weakening.

---

## 12. Total Tests Passing

**71 / 71** across 4 test files

---

## 13. `npm run lint`

**Result:** ✅ Pass

---

## 14. `npm test`

**Result:** ✅ Pass — 71 tests

---

## 15. `npm run build`

**Result:** ✅ Pass — Next.js 16.3.2

---

## 16. Required Environment Variables

| Variable | Required | Default |
|----------|----------|---------|
| `VIRUSTOTAL_API_KEY` | No | — |
| `VIRUSTOTAL_TIMEOUT_MS` | No | `8000` |
| `GOOGLE_WEB_RISK_API_KEY` | No | — |
| `GOOGLE_WEB_RISK_TIMEOUT_MS` | No | `8000` |

Build succeeds with zero, one, or both keys.

---

## 17. Technical Debt

1. **Risk vs Confidence/Coverage not separated** — VT `not-found` still adds +8 risk. Future version should reduce confidence instead of increasing risk for unknown coverage.
2. Rate limiting still a stub (Phase 1 carryover)
3. No API route integration tests — unit tests with mocked fetch only
4. `SOCIAL_ENGINEERING_EXTENDED_COVERAGE` normalized to `SOCIAL_ENGINEERING` (acceptable mapping)
5. Google Web Risk API key in query string (Google's required pattern — never logged)

---

## 18. Exact Manual Steps — Google Cloud

1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create or select a project
3. Enable **Web Risk API**:
   - APIs & Services → Library → search "Web Risk API" → Enable
4. Create an API key:
   - APIs & Services → Credentials → Create Credentials → API key
5. Restrict the key (recommended):
   - Application restrictions: none needed for server-side (or restrict by IP if known)
   - API restrictions: restrict to **Web Risk API** only
6. Copy the API key → use as `GOOGLE_WEB_RISK_API_KEY`

Test URL (Google documented malware sample):

```
http://testsafebrowsing.appspot.com/s/malware.html
```

---

## 19. Exact Manual Steps — Vercel

1. Open [Vercel Dashboard](https://vercel.com) → LinkGuard project
2. **Settings → Environment Variables**
3. Add (if not already present):
   - `VIRUSTOTAL_API_KEY` = your VirusTotal key (optional)
   - `GOOGLE_WEB_RISK_API_KEY` = your Google Web Risk key (optional)
   - `VIRUSTOTAL_TIMEOUT_MS` = `8000` (optional)
   - `GOOGLE_WEB_RISK_TIMEOUT_MS` = `8000` (optional)
4. Select environments: Production (+ Preview/Development if desired)
5. **Redeploy** the project

App works without any keys — providers show "Not Configured".

---

## 20. Git Branch and Commit

```
Branch:  cursor/phase-2b-google-web-risk-93f3
Commit:  (pending push) feat: Phase 2B Google Web Risk threat intelligence
PR:      (to be created)
Files:   ~12 changed
Tests:   47 → 71
```

---

## What Was NOT Implemented (By Design)

- Phase 2C, AI, browser sandbox, DNS/WHOIS, domain age
- Authentication, database, scan history
- UI redesign, VirusTotal rewrite
- Retry loops, URL fetching, redirect following

---

*Copy this file into ChatGPT for full Phase 2B context.*
