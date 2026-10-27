// @part W07 Design system, landing, scope gate, shell | author: writer-07 | integrated: I2
import type { Metadata } from "next";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { Ambient } from "@/components/brand/Ambient";
import { Logo } from "@/components/brand/Logo";
import { Button } from "@/components/ui/button";

export const metadata: Metadata = { title: "Not found" };

export default function NotFound() {
  return (
    <main id="main" tabIndex={-1} className="mx-auto grid min-h-dvh w-full max-w-xl place-items-center px-4 focus-own">
      <Ambient />
      <div className="rise flex flex-col items-start gap-6">
        <Logo size={36} />
        <p className="font-mono text-7xl font-extrabold tracking-tight text-primary-hover sm:text-8xl">404</p>
        <div className="flex flex-col gap-2">
          <h1 className="text-2xl font-bold tracking-tight">This page is off the map</h1>
          <p className="text-muted">The address does not exist, or the investigation it pointed to is gone.</p>
        </div>
        <Button asChild size="lg">
          <Link href="/">
            <ArrowLeft aria-hidden="true" />
            Back to start
          </Link>
        </Button>
      </div>
    </main>
  );
}
