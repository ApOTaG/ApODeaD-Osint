// @part W08 Graph view | author: writer-08 | integrated: I2
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { InvestigationView } from "@/components/investigation/InvestigationView";
import { ID_PATTERN } from "@/server/core/ids";

type PageProps = { params: Promise<{ id: string }> };

/** The id is validated, so it is safe to show; the view replaces it with the seed once the run is loaded. */
export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { id } = await params;
  return {
    // The root layout title template appends the brand.
    title: ID_PATTERN.test(id) ? `Investigation ${id}` : "Investigation",
    robots: { index: false, follow: false },
  };
}

export default async function InvestigationPage({ params }: PageProps) {
  const { id } = await params;
  if (!ID_PATTERN.test(id)) notFound();
  return <InvestigationView investigationId={id} />;
}
