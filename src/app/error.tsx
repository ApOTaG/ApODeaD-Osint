// @part W07 Design system, landing, scope gate, shell | author: writer-07 | integrated: I2
"use client";
import Link from "next/link";
import { RotateCw, TriangleAlert } from "lucide-react";
import { Ambient } from "@/components/brand/Ambient";
import { Button } from "@/components/ui/button";

export default function ErrorPage({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <main id="main" tabIndex={-1} className="mx-auto grid min-h-dvh w-full max-w-xl place-items-center px-4 focus-own">
      <Ambient />
      <div role="alert" className="flex flex-col items-start gap-5">
        <TriangleAlert className="size-10 text-danger" aria-hidden="true" />
        <div className="flex flex-col gap-2">
          <h1 className="text-2xl font-bold tracking-tight">Something went wrong</h1>
          <p className="text-muted">An unexpected error interrupted this page. Your investigations are not affected.</p>
          {error.digest ? <p className="font-mono text-xs text-faint">Reference: {error.digest}</p> : null}
        </div>
        <div className="flex flex-wrap gap-3">
          <Button onClick={reset}>
            <RotateCw aria-hidden="true" />
            Try again
          </Button>
          <Button asChild variant="outline">
            <Link href="/">Back to start</Link>
          </Button>
        </div>
      </div>
    </main>
  );
}
