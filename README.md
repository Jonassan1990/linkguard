# LinkGuard

**Check a suspicious link before you open it.**

LinkGuard is a security application that analyzes whether a pasted URL may be phishing, malicious, deceptive, or unsafe — **without requiring you to open the website**.

> **LinkGuard does not directly visit submitted URLs.** Static analysis inspects the URL string only. When configured, threat-intelligence lookups query third-party provider APIs (VirusTotal) — not the destination host.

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
- Comprehensive mocked unit tests

**Not included yet:** Google Web Risk, AI analysis, browser sandboxing, authentication, database, or scan history.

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
   └── VirusTotal Provider
           │
           v
     VirusTotal API                   ← official provider API only
```

```
LinkGuard
   │
   ├── Static URL Analysis              ← Phase 1
   │
   ├── Threat Intelligence              ← Phase 2A
   │     └── VirusTotal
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
    threat-intelligence/   # Provider abstraction + VirusTotal adapter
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
| threat intelligence | Provider lookups (VirusTotal API only) |
| risk engine | Single place for static + TI score + classification |
| configuration | Thresholds, allow/deny lists, provider timeouts |

---

## Security model

### Critical boundary

**LinkGuard must never `fetch(userProvidedUrl)` or otherwise connect to the submitted host.**

Phase 1 inspects the URL **string only**. Phase 2A adds outbound calls to the **official VirusTotal API** for reputation lookup — not to the user’s destination website.

Reusable SSRF detection (`ssrf-guard.ts`) flags localhost, loopback, private ranges, link-local, metadata IPs, and obvious internal hostnames so a **future isolated scanning service** can refuse unsafe targets before any network request.

### Controls

- Scheme allowlist (`http` / `https` only)
- Maximum URL length and request body size
- Deterministic static heuristics (HTTPS, IP hosts, credentials, punycode, shorteners, encoding, `@` deception, ports, subdomain nesting)
- VirusTotal report lookup with strict timeout (default 8s)
- Provider failures never fail the entire scan — static analysis always returns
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
- VirusTotal API keys are server-side only — never exposed via `NEXT_PUBLIC_*` or API responses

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

Phase 1 works without any secrets. To enable VirusTotal locally, add your key to `.env.local`:

```bash
VIRUSTOTAL_API_KEY=your_key_here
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

Example response excerpt (Phase 2A):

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
      "undetected": 0,
      "message": "VirusTotal is not configured. Static analysis results are still available."
    }
  ],
  "recommendation": "..."
}
```

---

## Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | No | VirusTotal API v3 key (server-side only). Without it, Phase 1 still works; threat intelligence returns `not-configured`. |
| `VIRUSTOTAL_TIMEOUT_MS` | No | Timeout for VirusTotal HTTP requests in ms (default: `8000`). |

Never commit `.env`, `.env.local`, API keys, or Vercel credentials.

See `.env.example` for the full list including future reserved names.

---

## Vercel deployment

The app is a standard Next.js App Router project:

1. Push this repository to GitHub.
2. Import the repo in [Vercel](https://vercel.com).
3. Framework preset: **Next.js** (default).
4. Build command: `npm run build`
5. Output: Next.js defaults (no Docker, no persistent disk, no long-running workers).
6. Deploy. Phase 1 works without environment variables.

### Enable VirusTotal on Vercel

1. Open your project in the [Vercel Dashboard](https://vercel.com).
2. Go to **Settings → Environment Variables**.
3. Add:
   - **Name:** `VIRUSTOTAL_API_KEY`
   - **Value:** your VirusTotal API key
   - **Environments:** Production (and Preview/Development if desired)
4. Redeploy the project for the variable to take effect.

Optional: set `VIRUSTOTAL_TIMEOUT_MS` if you need a different timeout.

Do not add serverless functions that fetch user-submitted URLs from this deployment.

---

## Current limitations

- Static URL analysis only — no page content, certificates, or redirects
- VirusTotal report lookup only — URLs are not submitted for fresh scans
- No Google Web Risk or other threat-intel providers yet
- No authentication or scan history
- Rate limiting is a stub (always allows)
- Shortener list is best-effort and incomplete
- Punycode is informational, not automatic malice
- Heuristics can produce false positives and false negatives
- Absence of a VirusTotal report or zero detections is **not** proof a URL is safe

---

## Future roadmap

1. Wire edge/API rate limiting (e.g. Upstash Redis)
2. Google Web Risk threat-intelligence adapter
3. Domain intelligence (WHOIS / DNS age signals via a controlled resolver)
4. Brand impersonation heuristics
5. AI-assisted explanations grounded in check evidence
6. Isolated browser / sandbox scanner in a separate service with strict egress

---

## License

Private / unlicensed unless you add a license file.
