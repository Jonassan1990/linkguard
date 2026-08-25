# LinkGuard

**Check a suspicious link before you open it.**

LinkGuard is a security application that analyzes whether a pasted URL may be phishing, malicious, deceptive, or unsafe — **without requiring you to open the website**.

> **LinkGuard does not directly visit submitted URLs.** Static analysis inspects the URL string only. When configured, threat-intelligence lookups query third-party provider APIs (VirusTotal, Google Web Risk) — not the destination host.

A low risk score is **not** proof that a URL is safe. Language in the UI reflects that boundary.

---

## What this phase includes

### Phase 1 — Static URL Analysis

- Next.js (App Router) + TypeScript + Tailwind CSS
- `POST /api/scan` static analysis endpoint
- Deterministic URL validation, normalization, and risk scoring
- SSRF-oriented hostname checks (no network fetch of submitted URLs)
- Professional scanner UI
- Security headers
- Unit tests for security-critical logic

### Phase 2A — VirusTotal Threat Intelligence

- VirusTotal API v3 **report lookup only** (no URL submission for new scans)
- Extensible threat-intelligence provider architecture
- Normalized threat-intelligence results in the scan API response
- Risk engine extended to combine static + threat-intelligence evidence
- Threat Intelligence section in the UI

### Phase 2B — Google Web Risk Threat Intelligence

- Google Web Risk Lookup API (`uris:search`) for known unsafe URLs
- Reuses the Phase 2A `ThreatIntelligenceProvider` abstraction
- Multi-provider orchestration (VirusTotal + Google Web Risk in parallel)
- Centralized scoring with cross-provider malware deduplication
- Multi-provider Threat Intelligence UI

**Not included yet:** AI analysis, browser sandboxing, DNS/domain-age intelligence, WHOIS/RDAP, authentication, database, or scan history.

---

## Architecture

```
Browser
   │
   v
LinkGuard /api/scan
   │
   ├── Phase 1 Static Analyzer        ← string analysis only
   │
   ├── VirusTotal Provider
   │       └── GET VirusTotal API v3 /urls/{id}
   │
   └── Google Web Risk Provider
           └── GET Google Web Risk API /v1/uris:search
```

```
LinkGuard
   │
   ├── Static URL Analysis              ← Phase 1
   │
   ├── Threat Intelligence              ← Phase 2A / 2B
   │     ├── VirusTotal
   │     └── Google Web Risk
   │
   ├── Domain Intelligence              ← future
   ├── Brand Impersonation Detection    ← future
   ├── AI Explanation                   ← future
   └── Isolated Browser Scanner         ← future (NOT inside Vercel)
```

### Code layout

```
src/
  app/
    api/scan/route.ts      # HTTP API (never fetch(userUrl))
    page.tsx               # Home UI
    layout.tsx
  components/scanner/      # Client UI
  lib/
    security/              # Validation, static analysis, risk engine, SSRF guards
    threat-intelligence/   # Provider abstraction + VirusTotal + Google Web Risk
    validation/            # Request body validation
  config/security.ts       # Thresholds, shortener list, timeouts, rate-limit hook
```

Separation of concerns:

| Layer | Responsibility |
| --- | --- |
| UI | Present static checks and threat-intelligence results; never score |
| API | Validate request; orchestrate static analysis + threat intelligence |
| validation | Body size / shape |
| static analysis | Deterministic URL checks |
| threat intelligence | Provider lookups (VirusTotal + Google Web Risk APIs only) |
| risk engine | Single place for static + TI score + classification |
| configuration | Thresholds, allow/deny lists, provider timeouts |

---

## Security model

### Critical boundary

**LinkGuard must never `fetch(userProvidedUrl)` or otherwise connect to the submitted host.**

Phase 1 inspects the URL **string only**. Phase 2A/2B add outbound calls to **official threat-intelligence APIs** — not to the user’s destination website.

Approved outbound destinations in the threat-intelligence layer:

| Destination | Purpose |
| --- | --- |
| `https://www.virustotal.com/api/v3/urls/{id}` | VirusTotal report lookup |
| `https://webrisk.googleapis.com/v1/uris:search` | Google Web Risk lookup |

Reusable SSRF detection (`ssrf-guard.ts`) flags localhost, loopback, private ranges, link-local, metadata IPs, and obvious internal hostnames so a **future isolated scanning service** can refuse unsafe targets before any network request.

### Controls

- Scheme allowlist (`http` / `https` only)
- Maximum URL length and request body size
- Deterministic static heuristics (HTTPS, IP hosts, credentials, punycode, shorteners, encoding, `@` deception, ports, subdomain nesting)
- Provider lookups with strict timeouts (default 8s each)
- Provider failures never fail the entire scan — static analysis always returns
- One request per provider per scan — no retry loops
- Centralized risk engine (0–100 + classification bands)
- URL redaction helper for logging (no secrets / query values)
- No persistence of scanned URLs
- Security headers (CSP, nosniff, Referrer-Policy, Permissions-Policy, frame-ancestors / X-Frame-Options)
- Rate-limit hook ready for Redis/Upstash (always allows in Phase 1)

### Privacy

- Scanned URLs are not stored
- Logs intentionally avoid full URLs with query strings
- Use `redactUrlForLogging()` for any logging that might include user input
- **When `VIRUSTOTAL_API_KEY` is configured, submitted URLs are sent to VirusTotal** for reputation lookup. VirusTotal is a third-party service with its own privacy policy.
- **When `GOOGLE_WEB_RISK_API_KEY` is configured, submitted URLs are sent to Google Web Risk** for threat lookup. Google is a third-party service with its own privacy policy.
- API keys are server-side only — never exposed via `NEXT_PUBLIC_*` or API responses
- Provider request URLs containing user input are never logged

### Risk interpretation

| Result | Meaning |
| --- | --- |
| VirusTotal zero detections | No engines reported malicious/suspicious — **not proof of safety** |
| VirusTotal not-found | No report exists — scored as unknown coverage (+8), not as safe |
| Google Web Risk no match | No known threats reported — **not proof of safety** (+0 score) |
| Provider unavailable | Static analysis still returned; no fake zero-threat counts shown |

**Technical debt:** future versions should separate **Risk** from **Confidence/Coverage** so unknown or unavailable intelligence reduces confidence without increasing malicious-risk score. VirusTotal `not-found` (+8) remains unchanged in Phase 2B.

---

## Local development

Requirements: Node.js 20+ and npm.

```bash
git clone <your-repo-url> linkguard
cd linkguard
cp .env.example .env.local
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

Phase 1 works without any secrets. To enable providers locally, add keys to `.env.local`:

```bash
VIRUSTOTAL_API_KEY=your_vt_key_here
GOOGLE_WEB_RISK_API_KEY=your_google_key_here
```

### Scripts

| Command | Purpose |
| --- | --- |
| `npm run dev` | Development server |
| `npm run lint` | ESLint |
| `npm test` | Unit tests (Vitest) |
| `npm run build` | Production build |
| `npm start` | Run production build locally |

### Example API call

```bash
curl -s -X POST http://localhost:3000/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/login"}'
```

Example response excerpt:

```json
{
  "normalizedUrl": "https://example.com/login",
  "hostname": "example.com",
  "score": 0,
  "classification": "low-risk",
  "checks": [ "...static analysis checks..." ],
  "threatIntelligence": [
    {
      "provider": "virustotal",
      "status": "not-configured",
      "malicious": 0,
      "suspicious": 0,
      "harmless": 0,
      "undetected": 0
    },
    {
      "provider": "google-web-risk",
      "status": "not-configured",
      "malicious": 0,
      "suspicious": 0,
      "harmless": 0,
      "undetected": 0,
      "threats": []
    }
  ],
  "recommendation": "..."
}
```

---

## Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | No | VirusTotal API v3 key (server-side only). Without it, VirusTotal returns `not-configured`. |
| `VIRUSTOTAL_TIMEOUT_MS` | No | Timeout for VirusTotal HTTP requests in ms (default: `8000`). |
| `GOOGLE_WEB_RISK_API_KEY` | No | Google Web Risk API key (server-side only). Without it, Google Web Risk returns `not-configured`. |
| `GOOGLE_WEB_RISK_TIMEOUT_MS` | No | Timeout for Google Web Risk HTTP requests in ms (default: `8000`). |

Never commit `.env`, `.env.local`, API keys, or Vercel credentials.

The application builds successfully with none, one, or both provider keys configured.

---

## Vercel deployment

The app is a standard Next.js App Router project:

1. Push this repository to GitHub.
2. Import the repo in [Vercel](https://vercel.com).
3. Framework preset: **Next.js** (default).
4. Build command: `npm run build`
5. Output: Next.js defaults (no Docker, no persistent disk, no long-running workers).
6. Deploy. Phase 1 works without environment variables.

### Enable threat intelligence on Vercel

1. Open your project in the [Vercel Dashboard](https://vercel.com).
2. Go to **Settings → Environment Variables**.
3. Add provider keys as needed:
   - **Name:** `VIRUSTOTAL_API_KEY` — your VirusTotal API key
   - **Name:** `GOOGLE_WEB_RISK_API_KEY` — your Google Web Risk API key
   - **Environments:** Production (and Preview/Development if desired)
4. Optional timeouts:
   - `VIRUSTOTAL_TIMEOUT_MS=8000`
   - `GOOGLE_WEB_RISK_TIMEOUT_MS=8000`
5. Redeploy the project for variables to take effect.

Do not add serverless functions that fetch user-submitted URLs from this deployment.

---

## Current limitations

- Static URL analysis only — no page content, certificates, or redirects
- VirusTotal report lookup only — URLs are not submitted for fresh scans
- Google Web Risk lookup only — checks against Google's threat lists, not live page analysis
- No authentication or scan history
- Rate limiting is a stub (always allows)
- Shortener list is best-effort and incomplete
- Punycode is informational, not automatic malice
- Heuristics can produce false positives and false negatives
- Absence of provider matches or zero detections is **not** proof a URL is safe

---

## Future roadmap

1. Wire edge/API rate limiting (e.g. Upstash Redis)
2. Separate Risk from Confidence/Coverage in scoring model
3. Domain intelligence (WHOIS / DNS age signals via a controlled resolver)
4. Brand impersonation heuristics
5. AI-assisted explanations grounded in check evidence
6. Isolated browser / sandbox scanner in a separate service with strict egress

---

## License

Private / unlicensed unless you add a license file.
