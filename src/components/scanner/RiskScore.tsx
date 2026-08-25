"use client";

import type { RiskClassification } from "@/lib/security/types";

interface RiskScoreProps {
  score: number;
  classification: RiskClassification;
}

function classificationStyles(classification: RiskClassification): {
  label: string;
  ring: string;
  text: string;
  bar: string;
} {
  switch (classification) {
    case "low-risk":
      return {
        label: "Low Risk",
        ring: "ring-teal-600/30",
        text: "text-teal-800",
        bar: "bg-teal-600",
      };
    case "caution":
      return {
        label: "Caution",
        ring: "ring-amber-500/40",
        text: "text-amber-900",
        bar: "bg-amber-500",
      };
    case "suspicious":
      return {
        label: "Suspicious",
        ring: "ring-orange-600/40",
        text: "text-orange-900",
        bar: "bg-orange-600",
      };
    case "high-risk":
      return {
        label: "High Risk",
        ring: "ring-rose-600/40",
        text: "text-rose-900",
        bar: "bg-rose-700",
      };
    default: {
      const _exhaustive: never = classification;
      return _exhaustive;
    }
  }
}

export function RiskScore({ score, classification }: RiskScoreProps) {
  const styles = classificationStyles(classification);
  const clamped = Math.max(0, Math.min(100, score));

  return (
    <div className="flex flex-col gap-5 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <p className="font-mono text-xs uppercase tracking-[0.2em] text-slate-500">
          Risk Score
        </p>
        <p className="mt-2 font-display text-5xl font-semibold tracking-tight text-slate-900 sm:text-6xl">
          {clamped}
          <span className="ml-2 text-2xl font-normal text-slate-400 sm:text-3xl">
            / 100
          </span>
        </p>
        <p
          className={`mt-3 font-mono text-sm font-semibold uppercase tracking-[0.18em] ${styles.text}`}
        >
          {styles.label}
        </p>
      </div>

      <div className="w-full max-w-xs">
        <div
          className={`h-2 overflow-hidden rounded-full bg-slate-200 ring-1 ${styles.ring}`}
          role="meter"
          aria-valuenow={clamped}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={`Risk score ${clamped} out of 100`}
        >
          <div
            className={`h-full ${styles.bar} transition-[width] duration-700 ease-out`}
            style={{ width: `${clamped}%` }}
          />
        </div>
        <p className="mt-2 text-xs leading-relaxed text-slate-500">
          A low score is not proof a URL is safe — only that no obvious
          URL-level threats were found.
        </p>
      </div>
    </div>
  );
}
