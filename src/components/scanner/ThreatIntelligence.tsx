"use client";

import type {
  GoogleWebRiskThreatType,
  ThreatIntelligenceResult,
} from "@/lib/threat-intelligence/types";

interface ThreatIntelligenceProps {
  results: ThreatIntelligenceResult[];
}

function providerDisplayName(
  provider: ThreatIntelligenceResult["provider"],
): string {
  switch (provider) {
    case "virustotal":
      return "VirusTotal";
    case "google-web-risk":
      return "Google Web Risk";
    default:
      return provider;
  }
}

function statusLabel(status: ThreatIntelligenceResult["status"]): string {
  switch (status) {
    case "available":
      return "Checked";
    case "not-found":
      return "Not Found";
    case "not-configured":
      return "Not Configured";
    case "rate-limited":
      return "Rate Limited";
    case "unavailable":
      return "Unavailable";
    case "error":
      return "Unavailable";
    default:
      return "Unavailable";
  }
}

function statusClass(status: ThreatIntelligenceResult["status"]): string {
  switch (status) {
    case "available":
      return "text-teal-800 bg-teal-50 border-teal-200";
    case "not-found":
      return "text-amber-900 bg-amber-50 border-amber-200";
    case "not-configured":
      return "text-slate-700 bg-slate-50 border-slate-200";
    default:
      return "text-slate-700 bg-slate-50 border-slate-200";
  }
}

function threatDetectedClass(): string {
  return "text-rose-800 bg-rose-50 border-rose-200";
}

function googleThreatLabel(threat: GoogleWebRiskThreatType): string {
  switch (threat) {
    case "MALWARE":
      return "Malware";
    case "SOCIAL_ENGINEERING":
      return "Social engineering / phishing";
    case "UNWANTED_SOFTWARE":
      return "Unwanted software";
    default:
      return threat;
  }
}

function VirusTotalResult({ result }: { result: ThreatIntelligenceResult }) {
  return (
    <li
      className={`rounded-sm border px-3 py-3 sm:px-4 ${statusClass(result.status)}`}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="font-medium">{providerDisplayName(result.provider)}</p>
        <span className="font-mono text-xs uppercase tracking-[0.12em] opacity-80">
          {statusLabel(result.status)}
        </span>
      </div>
      <ul className="mt-3 space-y-2 text-sm leading-relaxed">
        {result.malicious > 0 ? (
          <li className="flex gap-2">
            <span aria-hidden="true">✕</span>
            <span>
              {result.malicious} engine
              {result.malicious === 1 ? "" : "s"} reported malicious
            </span>
          </li>
        ) : null}
        {result.suspicious > 0 ? (
          <li className="flex gap-2">
            <span aria-hidden="true">⚠</span>
            <span>
              {result.suspicious} engine
              {result.suspicious === 1 ? "" : "s"} reported suspicious
            </span>
          </li>
        ) : null}
        {result.harmless + result.undetected > 0 ? (
          <li className="flex gap-2">
            <span aria-hidden="true">✓</span>
            <span>
              {result.harmless + result.undetected} engine
              {result.harmless + result.undetected === 1 ? "" : "s"} reported
              no detection
            </span>
          </li>
        ) : null}
        {result.malicious === 0 && result.suspicious === 0 ? (
          <li className="mt-1 text-xs opacity-90">
            No engines reported malicious or suspicious detections. This does
            not mean the URL is safe.
          </li>
        ) : null}
      </ul>
      {result.lastAnalysisDate ? (
        <p className="mt-3 font-mono text-xs uppercase tracking-[0.12em] opacity-80">
          Last analysis: {result.lastAnalysisDate}
        </p>
      ) : null}
    </li>
  );
}

function GoogleWebRiskResult({ result }: { result: ThreatIntelligenceResult }) {
  const threats = result.threats ?? [];
  const hasThreats = threats.length > 0;

  return (
    <li
      className={`rounded-sm border px-3 py-3 sm:px-4 ${
        hasThreats ? threatDetectedClass() : statusClass(result.status)
      }`}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="font-medium">{providerDisplayName(result.provider)}</p>
        <span className="font-mono text-xs uppercase tracking-[0.12em] opacity-80">
          {hasThreats ? "Threat Detected" : statusLabel(result.status)}
        </span>
      </div>
      {hasThreats ? (
        <ul className="mt-3 space-y-2 text-sm leading-relaxed">
          {threats.map((threat) => (
            <li key={threat} className="flex gap-2">
              <span aria-hidden="true">✕</span>
              <span>{googleThreatLabel(threat)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <ul className="mt-3 space-y-2 text-sm leading-relaxed">
          <li className="flex gap-2">
            <span aria-hidden="true">✓</span>
            <span>No known threats reported by Google Web Risk.</span>
          </li>
          <li className="text-xs opacity-90">
            This does not mean the URL is safe.
          </li>
        </ul>
      )}
    </li>
  );
}

function ProviderResult({ result }: { result: ThreatIntelligenceResult }) {
  if (result.provider === "google-web-risk" && result.status === "available") {
    return <GoogleWebRiskResult result={result} />;
  }

  if (result.provider === "virustotal" && result.status === "available") {
    return <VirusTotalResult result={result} />;
  }

  return (
    <li
      className={`rounded-sm border px-3 py-3 sm:px-4 ${statusClass(result.status)}`}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="font-medium">{providerDisplayName(result.provider)}</p>
        <span className="font-mono text-xs uppercase tracking-[0.12em] opacity-80">
          {statusLabel(result.status)}
        </span>
      </div>
      <p className="mt-2 text-sm leading-relaxed opacity-90">
        {result.message ??
          "Threat intelligence could not be checked. Static analysis results are still available."}
      </p>
    </li>
  );
}

export function ThreatIntelligenceSection({ results }: ThreatIntelligenceProps) {
  if (results.length === 0) return null;

  return (
    <div>
      <h2 className="font-mono text-xs uppercase tracking-[0.2em] text-slate-500">
        Threat Intelligence
      </h2>
      <ul className="mt-3 space-y-2">
        {results.map((result) => (
          <ProviderResult key={result.provider} result={result} />
        ))}
      </ul>
    </div>
  );
}
