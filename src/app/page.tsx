// @part W07 Design system, landing, scope gate, shell | author: writer-07 | integrated: I2
import Link from "next/link";
import { FileCheck2, Network, ShieldCheck } from "lucide-react";
import { Attribution } from "@/components/attribution/Attribution";
import { Ambient } from "@/components/brand/Ambient";
import { Logo } from "@/components/brand/Logo";
import { Landing } from "@/components/landing/Landing";
import { RecentInvestigations } from "@/components/landing/RecentInvestigations";
import { Badge } from "@/components/ui/badge";

const PRINCIPLES = [
  { icon: ShieldCheck, title: "Passive only", body: "Public third-party datasets. No scans, no probes, no contact with the target." },
  { icon: Network, title: "Infrastructure, not people", body: "Organizations and networks only. Individuals are out of scope." },
  { icon: FileCheck2, title: "Audit logged", body: "Your scope declaration is recorded before any lookup starts." },
] as const;

export default function Home() {
  return (
    <div className="mx-auto flex min-h-dvh w-full max-w-5xl flex-col px-4 sm:px-8">
      <Ambient />
      <header className="flex items-center justify-between py-5 sm:py-7">
        <Logo size={36} animated />
        <nav aria-label="Main" className="flex items-center gap-4">
          {/* @fix U-6 | author: fixer-01 */}
          <Link href="/people" className="text-sm text-muted transition-colors hover:text-fg">
            People
          </Link>
        <Badge variant="ok" className="font-mono">
          <span aria-hidden="true" className="size-1.5 rounded-full bg-ok" />
          Passive mode
        </Badge>
        </nav>
      </header>

      <main id="main" tabIndex={-1} className="flex flex-1 flex-col gap-12 pb-14 pt-6 focus-own sm:gap-14 sm:pt-12">
        <section aria-labelledby="hero-title" className="flex flex-col gap-6">
          <div className="rise flex flex-col gap-4">
            <p className="font-mono text-xs font-semibold uppercase tracking-[0.28em] text-primary-hover">
              Passive infrastructure mapping
            </p>
            <h1 id="hero-title" className="hero-title max-w-3xl text-[2.25rem] leading-[1.04] sm:text-6xl">
              See the whole attack surface. <span className="hero-accent">Touch none of it.</span>
            </h1>
            <p className="rise-1 max-w-2xl text-base leading-relaxed text-muted sm:text-lg">
              Enter a domain, IP, CIDR, ASN or organization. ApODeaD Osint builds a live dependency graph from public
              third-party datasets, so the target is never contacted.
            </p>
          </div>
          <Landing />
        </section>

        <ul className="grid gap-px overflow-hidden rounded-lg border border-border bg-border sm:grid-cols-3">
          {PRINCIPLES.map(({ icon: Icon, title, body }) => (
            <li key={title} className="flex flex-col gap-2 bg-surface/90 p-4">
              <div className="flex items-center gap-2">
                <Icon className="size-4 text-primary-hover" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-fg">{title}</h2>
              </div>
              <p className="text-sm leading-relaxed text-muted">{body}</p>
            </li>
          ))}
        </ul>

        <RecentInvestigations />
      </main>

      <footer className="flex flex-col gap-6 border-t border-border py-8">
        <Attribution />
        <p className="text-xs leading-relaxed text-faint">
          Results are observations from public records and can be incomplete or stale. Verify before acting. Use ApODeaD Osint
          only on assets you are authorized to assess.
        </p>
      </footer>
    </div>
  );
}
