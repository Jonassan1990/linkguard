"use client";

import type { CheckSeverity, CheckStatus } from "@/lib/security/types";

interface SecurityCheckProps {
  status: CheckStatus;
  severity: CheckSeverity;
  title: string;
  explanation: string;
}

function statusGlyph(status: CheckStatus): string {
  switch (status) {
    case "pass":
      return "✓";
    case "info":
      return "ℹ";
    case "warn":
      return "⚠";
    case "danger":
      return "✕";
    default:
      return "•";
  }
}

function statusClass(status: CheckStatus): string {
  switch (status) {
    case "pass":
      return "text-teal-700 bg-teal-50 border-teal-200";
    case "info":
      return "text-sky-800 bg-sky-50 border-sky-200";
    case "warn":
      return "text-amber-900 bg-amber-50 border-amber-200";
    case "danger":
      return "text-rose-800 bg-rose-50 border-rose-200";
    default:
      return "text-slate-700 bg-slate-50 border-slate-200";
  }
}

export function SecurityCheck({
  status,
  title,
  explanation,
}: SecurityCheckProps) {
  return (
    <li
      className={`flex gap-3 rounded-sm border px-3 py-3 sm:px-4 ${statusClass(status)}`}
    >
      <span
        className="mt-0.5 font-mono text-base leading-none"
        aria-hidden="true"
      >
        {statusGlyph(status)}
      </span>
      <div className="min-w-0 flex-1">
        <p className="font-medium leading-snug text-current">{title}</p>
        <p className="mt-1 text-sm leading-relaxed opacity-90">{explanation}</p>
      </div>
    </li>
  );
}
