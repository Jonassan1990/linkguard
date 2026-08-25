import { UrlScanner } from "@/components/scanner/UrlScanner";

export default function Home() {
  return (
    <div className="relative flex min-h-full flex-1 flex-col">
      <header className="relative overflow-hidden px-5 pb-6 pt-10 sm:px-8 sm:pt-14">
        <div className="scan-sweep pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="relative mx-auto w-full max-w-3xl">
          <p className="animate-brand-in font-display text-4xl font-semibold tracking-[0.08em] text-slate-950 sm:text-5xl md:text-6xl">
            LinkGuard
          </p>
          <h1 className="mt-5 max-w-xl text-xl font-medium leading-snug text-slate-800 sm:text-2xl">
            Check a suspicious link before you open it.
          </h1>
          <p className="mt-4 max-w-lg text-base leading-relaxed text-slate-600">
            LinkGuard analyzes the URL without requiring you to open the
            website.
          </p>
        </div>
      </header>

      <main className="relative mx-auto w-full max-w-3xl flex-1 px-5 pb-16 sm:px-8">
        <UrlScanner />

        <aside className="mt-14 max-w-xl space-y-3 text-sm leading-relaxed text-slate-600">
          <p>
            LinkGuard v0.1 performs URL-level static analysis only. It does not
            visit or execute the submitted website, and it does not guarantee
            that a link is safe.
          </p>
          <p>
            Never enter passwords or open a link solely because a scanner
            returned a low score.
          </p>
        </aside>
      </main>

      <footer className="border-t border-slate-200/70 px-5 py-6 text-center font-mono text-xs tracking-wide text-slate-500 sm:px-8">
        LinkGuard · Phase 1 · Static analysis
      </footer>
    </div>
  );
}
