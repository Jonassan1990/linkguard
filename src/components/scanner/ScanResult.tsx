"use client";

import { RiskScore } from "@/components/scanner/RiskScore";
import { SecurityCheck } from "@/components/scanner/SecurityCheck";
import { ThreatIntelligenceSection } from "@/components/scanner/ThreatIntelligence";
import type { ScanAnalysisResult } from "@/lib/security/types";

interface ScanResultProps {
  result: ScanAnalysisResult;
}

export function ScanResult({ result }: ScanResultProps) {
  return (
    <section
      className="animate-result-in space-y-8 border-t border-slate-200/80 pt-8"
      aria-live="polite"
    >
      <RiskScore score={result.score} classification={result.classification} />

      <dl className="grid gap-4 sm:grid-cols-2">
        <div>
          <dt className="font-mono text-xs uppercase tracking-[0.16em] text-slate-500">
            Hostname
          </dt>
          <dd className="mt-1 break-all font-mono text-sm text-slate-900">
            {result.hostname}
          </dd>
        </div>
        <div className="sm:col-span-2">
          <dt className="font-mono text-xs uppercase tracking-[0.16em] text-slate-500">
            Normalized URL
          </dt>
          <dd className="mt-1 break-all font-mono text-sm text-slate-800">
            {result.normalizedUrl}
          </dd>
        </div>
      </dl>

      <div>
        <h2 className="font-mono text-xs uppercase tracking-[0.2em] text-slate-500">
          Static Analysis
        </h2>
        <ul className="mt-3 space-y-2">
          {result.checks.map((check) => (
            <SecurityCheck
              key={check.id}
              status={check.status}
              severity={check.severity}
              title={check.title}
              explanation={check.explanation}
            />
          ))}
        </ul>
      </div>

      <ThreatIntelligenceSection results={result.threatIntelligence} />

      <div className="border-l-2 border-cyan-700/60 pl-4">
        <h2 className="font-mono text-xs uppercase tracking-[0.2em] text-slate-500">
          Recommendation
        </h2>
        <p className="mt-2 max-w-2xl text-base leading-relaxed text-slate-800">
          {result.recommendation}
        </p>
      </div>
    </section>
  );
}
