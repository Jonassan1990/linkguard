"use client";

import { useState, type FormEvent } from "react";
import { ScanResult } from "@/components/scanner/ScanResult";
import type { ScanAnalysisResult } from "@/lib/security/types";

interface ApiError {
  error?: {
    code?: string;
    message?: string;
  };
}

export function UrlScanner() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanAnalysisResult | null>(null);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (loading) return;

    setError(null);
    setResult(null);
    setLoading(true);

    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });

      const data = (await response.json()) as ScanAnalysisResult | ApiError;

      if (!response.ok) {
        const message =
          "error" in data && data.error?.message
            ? data.error.message
            : "Unable to analyze this URL.";
        setError(message);
        return;
      }

      setResult(data as ScanAnalysisResult);
    } catch {
      setError("Network error. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="w-full">
      <form onSubmit={onSubmit} className="space-y-4">
        <label htmlFor="url-input" className="sr-only">
          Suspicious URL
        </label>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-stretch">
          <input
            id="url-input"
            name="url"
            type="text"
            inputMode="url"
            autoComplete="off"
            autoCorrect="off"
            spellCheck={false}
            placeholder="https://example.com/..."
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={loading}
            className="min-h-14 flex-1 border border-slate-300 bg-white/80 px-4 font-mono text-base text-slate-900 shadow-[inset_0_1px_0_rgba(255,255,255,0.6)] outline-none backdrop-blur-sm transition-[border-color,box-shadow] placeholder:text-slate-400 focus:border-cyan-700 focus:shadow-[0_0_0_3px_rgba(14,116,144,0.15)] disabled:opacity-60"
          />
          <button
            type="submit"
            disabled={loading || url.trim().length === 0}
            className="min-h-14 shrink-0 bg-slate-900 px-8 font-medium tracking-wide text-cyan-50 transition-[transform,background-color,opacity] duration-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-700 active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? "Scanning…" : "Scan Link"}
          </button>
        </div>
      </form>

      {error ? (
        <p
          role="alert"
          className="mt-4 border-l-2 border-rose-600 pl-3 text-sm text-rose-800"
        >
          {error}
        </p>
      ) : null}

      {result ? (
        <div className="mt-10">
          <ScanResult result={result} />
        </div>
      ) : null}
    </div>
  );
}
