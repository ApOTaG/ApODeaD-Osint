// @part Q1 fixes | author: fixer-01
import type { Metadata } from "next";
import Link from "next/link";
import { ArrowLeft, ShieldCheck } from "lucide-react";
import { Ambient } from "@/components/brand/Ambient";
import { Logo } from "@/components/brand/Logo";
import { Badge } from "@/components/ui/badge";
import { PeopleComingSoon } from "@/components/people/PeopleComingSoon";

// @fix U-6 | author: fixer-01
export const metadata: Metadata = { title: "People", robots: { index: false, follow: false } };

export default function PeoplePage() {
  return (
    <div className="mx-auto flex min-h-dvh w-full max-w-3xl flex-col px-4 sm:px-8">
      <Ambient />
      <header className="flex items-center justify-between py-5 sm:py-7">
        <Link href="/" aria-label="Back to start" className="rounded-md focus-visible:ring-2 focus-visible:ring-primary-hover">
          <Logo size={36} />
        </Link>
        <Badge variant="outline" className="font-mono">
          <ShieldCheck aria-hidden="true" className="size-3.5" />
          Planned
        </Badge>
      </header>
      <main id="main" tabIndex={-1} className="flex flex-1 flex-col gap-8 pb-14 pt-6 focus-own sm:pt-12">
        <PeopleComingSoon />
        <Link href="/" className="inline-flex min-h-11 w-fit items-center gap-2 text-sm text-muted hover:text-fg">
          <ArrowLeft aria-hidden="true" className="size-4" />
          Back to start
        </Link>
      </main>
    </div>
  );
}
