# LinkGuard

**Check a suspicious link before you open it.**

LinkGuard is a security application that analyzes whether a pasted URL may be phishing, malicious, deceptive, or unsafe — **without requiring you to open the website**.

> **LinkGuard v0.1 performs URL-level static analysis only. It does not visit or execute the submitted website.**

A low risk score is **not** proof that a URL is safe. Language in the UI reflects that boundary.

---

## What this phase includes

Phase 1 foundation:

- Next.js (App Router) + TypeScript + Tailwind CSS
- `POST /api/scan` static analysis endpoint
- Deterministic URL validation, normalization, and risk scoring
- SSRF-oriented hostname checks (no network fetch)
- Professional scanner UI
- Security headers
- Unit tests for security-critical logic

**Not included yet:** VirusTotal, Google Web Risk, AI analysis, browser sandboxing, authentication, or a database.

---

## Architecture

```
LinkGuard
   │
   ├── Static URL Analysis          ← Phase 1 (this repo / Vercel app)
   │
   ├── Domain Intelligence          ← future
   │
   ├── Threat Intelligence          ← future
   │     ├── VirusTotal
   │     └── Google Web Risk
   │
   ├── Brand Impersonation Detection ← future
   │
   ├── AI Explanation               ← future
   │
   └── Isolated Browser Scanner     ← future (NOT inside Vercel)
```

### Code layout

```
src/
  app/
    api/scan/route.ts      # HTTP API (never fetches user URLs)
    page.tsx               # Home UI
    layout.tsx
  components/scanner/      # Client UI
  lib/
    security/              # Validation, analysis, risk engine, SSRF guards
    validation/            # Request body validation
  config/security.ts       # Thresholds, shortener list, rate-limit hook
```

Separation of concerns:

| Layer | Responsibility |
| --- | --- |
| UI | Present results; never score |
| API | Validate request; orchestrate scanners |
| validation | Body size / shape |
| security analysis | Deterministic URL checks |
| risk engine | Single place for score + classification |
| configuration | Thresholds and allow/deny lists |

---

## Security model

### Critical boundary

**The Vercel application must never `fetch(userProvidedUrl)`.**

Phase 1 inspects the URL **string only**. Reusable SSRF detection (`ssrf-guard.ts`) flags localhost, loopback, private ranges, link-local, metadata IPs, and obvious internal hostnames so a **future isolated scanning service** can refuse unsafe targets before any network request.

### Controls in Phase 1

- Scheme allowlist (`http` / `https` only)
- Maximum URL length and request body size
- Deterministic static heuristics (HTTPS, IP hosts, credentials, punycode, shorteners, encoding, `@` deception, ports, subdomain nesting)
- Centralized risk engine (0–100 + classification bands)
- URL redaction helper for any future logging (no secrets / query values)
- No persistence of scanned URLs
- Security headers (CSP, nosniff, Referrer-Policy, Permissions-Policy, frame-ancestors / X-Frame-Options)
- Rate-limit hook ready for Redis/Upstash (always allows in Phase 1)

### Privacy

- Scanned URLs are not stored
- Logs intentionally avoid full URLs with query strings
- Use `redactUrlForLogging()` if you add logging later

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

---

## Environment variables

Phase 1 requires **no secrets**.

See `.env.example` for reserved names for future integrations (`VIRUSTOTAL_API_KEY`, `GOOGLE_WEB_RISK_API_KEY`, `SCAN_SERVICE_URL`, `RATE_LIMIT_REDIS_URL`).

Never commit `.env`, `.env.local`, API keys, or Vercel credentials.

---

## Vercel deployment

The app is a standard Next.js App Router project:

1. Push this repository to GitHub.
2. Import the repo in [Vercel](https://vercel.com).
3. Framework preset: **Next.js** (default).
4. Build command: `npm run build`
5. Output: Next.js defaults (no Docker, no persistent disk, no long-running workers).
6. Deploy. No environment variables are required for Phase 1.

Do not add serverless functions that fetch user-submitted URLs from this deployment.

---

## Current limitations

- Static URL analysis only — no page content, certificates, or redirects
- No threat-intel reputation lookups
- No authentication or scan history
- Rate limiting is a stub (always allows)
- Shortener list is best-effort and incomplete
- Punycode is informational, not automatic malice
- Heuristics can produce false positives and false negatives

---

## Future roadmap

1. Wire edge/API rate limiting (e.g. Upstash Redis)
2. Domain intelligence (WHOIS / DNS age signals via a controlled resolver)
3. Threat intelligence adapters (VirusTotal, Google Web Risk)
4. Brand impersonation heuristics
5. AI-assisted explanations grounded in check evidence
6. Isolated browser / sandbox scanner in a separate service with strict egress

---

## License

Private / unlicensed unless you add a license file.
