// @part W10 export/report/diff/security headers | author: writer-10 | integrated: I2
import type { Metadata } from "next";
import Link from "next/link";
import { headers } from "next/headers";
import { notFound } from "next/navigation";
import { ArrowLeft } from "lucide-react";
import { assertOwned } from "@/app/api/_lib/request";
import { DiffView } from "@/components/diff/DiffView";
import { getService } from "@/server/engine/service";
import { InvestigationIdSchema } from "@/server/export/download";

export const runtime = "nodejs";
// Needs per-request rendering anyway: the CSP nonce from middleware only applies to dynamically rendered pages.
export const dynamic = "force-dynamic";

export const metadata: Metadata = { title: "Compare runs", robots: { index: false, follow: false } };

export default async function DiffPage({ params }: { params: Promise<{ id: string }> }) {
  const parsed = InvestigationIdSchema.safeParse((await params).id);
  if (!parsed.success) notFound();
  // @fix U-1 | author: fixer-01 Someone else's investigation is a 404 here too.
  await assertOwned(parsed.data, await headers()).catch(() => notFound());
  const found = await getService().get(parsed.data);
  if (!found) notFound();
  const { investigation } = found;

  return (
    <main id="main" tabIndex={-1} className="mx-auto w-full max-w-6xl px-4 py-8 focus-own sm:px-6">
      <Link
        href={`/investigations/${encodeURIComponent(investigation.id)}`}
        className="mb-6 inline-flex min-h-11 items-center gap-2 rounded-md text-sm text-muted hover:text-fg focus-visible:ring-2 focus-visible:ring-primary-hover"
      >
        <ArrowLeft aria-hidden="true" className="size-4" />
        Back to investigation
      </Link>
      <header className="mb-6">
        <h1 className="text-2xl font-semibold text-fg">Compare runs</h1>
        <p className="mt-1 break-all text-sm text-muted">
          Latest run of <span className="font-mono text-fg">{investigation.seed}</span>: what appeared, disappeared or changed since an earlier run.
        </p>
      </header>
      <DiffView investigationId={investigation.id} seed={investigation.seed} />
    </main>
  );
}
