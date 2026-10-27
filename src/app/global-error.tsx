// @part W07 Design system, landing, scope gate, shell | author: writer-07
"use client";
import "./globals.css";
import "../styles/app.css";

/**
 * Last-resort boundary for failures in the root layout itself (error.tsx cannot catch those). It replaces the whole
 * document, so it renders its own html/body and avoids anything that depends on providers or the layout.
 */
export default function GlobalError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <html lang="en">
      <body className="min-h-dvh">
        <main id="main" className="mx-auto grid min-h-dvh w-full max-w-xl place-items-center px-4">
          <div role="alert" className="flex flex-col items-start gap-5">
            <h1 className="text-2xl font-bold tracking-tight">ApODeaD Osint hit a critical error</h1>
            <p className="text-muted">The application shell failed to load. Reloading usually fixes it.</p>
            {error.digest ? <p className="font-mono text-xs text-faint">Reference: {error.digest}</p> : null}
            <button
              type="button"
              onClick={reset}
              className="h-12 rounded-md bg-primary px-6 text-base font-semibold text-primary-fg hover:bg-[var(--primary-pressed)]"
            >
              Reload
            </button>
          </div>
        </main>
      </body>
    </html>
  );
}
