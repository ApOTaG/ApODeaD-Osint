// @part W10 export/report/diff/security headers | author: writer-10
"use client";

import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { CircleAlert, CircleCheck, Download, Minus, Pencil, Plus, type LucideIcon } from "lucide-react";
import { z } from "zod";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import {
  ApiErrorSchema,
  InvestigationRecordSchema,
  type GraphEdge,
  type GraphNode,
  type InvestigationRecord,
} from "@/server/core/types";
import { parseGraphDiff } from "./diffSchema";
import { describeChange, edgeEnds, groupByType, labelsFromDiff, totalChanges } from "./diffModel";
import type { GraphDiff } from "@/shared/graph/diff";

const RunsSchema = z.object({ items: z.array(InvestigationRecordSchema) });
const GROUP_PAGE = 50;

async function fetchJson(url: string, signal: AbortSignal): Promise<unknown> {
  const res = await fetch(url, { signal, headers: { Accept: "application/json" } });
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const parsed = ApiErrorSchema.safeParse(body);
    throw new Error(parsed.success ? parsed.data.error.message : `Request failed (${res.status}).`);
  }
  return body;
}

const dateFmt = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
const formatRun = (r: InvestigationRecord): string =>
  `${dateFmt.format(new Date(r.createdAt))} UTC · ${r.status} · ${r.nodeCount} nodes, ${r.edgeCount} edges`;

// ---- presentational pieces ----
type Tone = "ok" | "danger" | "warn";
const TONE: Record<Tone, string> = {
  ok: "border-ok/50 text-ok",
  danger: "border-danger/60 text-danger",
  warn: "border-warn/60 text-warn",
};
const TONE_TEXT: Record<Tone, string> = { ok: "text-ok", danger: "text-danger", warn: "text-warn" };

function Stat({ icon: Icon, tone, count, label }: { icon: LucideIcon; tone: Tone; count: number; label: string }) {
  return (
    <li className={cn("flex items-center gap-3 rounded-lg border bg-surface-2 p-4", TONE[tone])}>
      <Icon aria-hidden="true" className="size-5 shrink-0" />
      <div className="min-w-0">
        <p className="text-2xl font-semibold leading-none tabular-nums text-fg">{count}</p>
        <p className="mt-1 text-sm text-muted">{label}</p>
      </div>
    </li>
  );
}

function TypeDot({ type }: { type: string }) {
  return <span aria-hidden="true" className="inline-block size-2.5 rounded-full" style={{ backgroundColor: `var(--n-${type}, var(--fg-muted))` }} />;
}

function Group({ title, tone, icon: Icon, count, children }: { title: string; tone: Tone; icon: LucideIcon; count: number; children: React.ReactNode }) {
  const id = React.useId();
  return (
    <section aria-labelledby={id} className="rounded-lg border border-border bg-surface p-4">
      <h2 id={id} className={cn("flex items-center gap-2 text-base font-semibold", TONE_TEXT[tone])}>
        <Icon aria-hidden="true" className="size-4" />
        <span className="text-fg">{title}</span>
        <span className="rounded-full bg-surface-3 px-2 py-0.5 text-xs tabular-nums text-muted">{count}</span>
      </h2>
      <div className="mt-3 space-y-4">{children}</div>
    </section>
  );
}

function TypeList<T extends { type: string; id: string }>({ items, render }: { items: readonly T[]; render: (item: T) => React.ReactNode }) {
  const [expanded, setExpanded] = React.useState<Record<string, boolean>>({});
  return (
    <>
      {groupByType(items).map(([type, group]) => {
        const all = expanded[type] === true;
        const visible = all ? group : group.slice(0, GROUP_PAGE);
        return (
          <div key={type}>
            <h3 className="mb-1.5 flex items-center gap-2 text-sm font-medium text-fg">
              <TypeDot type={type} />
              {type.replace(/_/g, " ")}
              <span className="text-xs tabular-nums text-muted">({group.length})</span>
            </h3>
            <ul className="divide-y divide-border rounded-md border border-border">
              {visible.map((item) => (
                <li key={item.id} className="px-3 py-2 text-sm">{render(item)}</li>
              ))}
            </ul>
            {group.length > visible.length && (
              <button
                type="button"
                className="mt-2 rounded-md px-2 py-1 text-sm text-primary-hover underline-offset-4 hover:underline focus-visible:ring-2 focus-visible:ring-primary-hover"
                onClick={() => setExpanded((e) => ({ ...e, [type]: true }))}
              >
                Show {group.length - visible.length} more
              </button>
            )}
          </div>
        );
      })}
    </>
  );
}

const NodeRow = ({ node }: { node: GraphNode }) => (
  <span className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
    <span className="break-all font-medium text-fg">{node.label || node.value}</span>
    {node.label && node.label !== node.value && <span className="break-all font-mono text-xs text-muted">{node.value}</span>}
    <span className="ml-auto text-xs tabular-nums text-muted">{Math.round(node.confidence * 100)}% confidence</span>
  </span>
);

const EdgeRow = ({ edge, labels }: { edge: GraphEdge; labels: ReadonlyMap<string, string> }) => {
  const { from, to } = edgeEnds(edge, labels);
  return (
    <span className="break-all">
      <span className="text-fg">{from}</span> <span aria-label="to" className="text-muted">{"→"}</span> <span className="text-fg">{to}</span>
    </span>
  );
};

function DiffSkeleton() {
  return (
    <div aria-hidden="true" className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {Array.from({ length: 5 }, (_, i) => <Skeleton key={i} className="h-[84px]" />)}
      </div>
      <Skeleton className="h-40" />
      <Skeleton className="h-40" />
    </div>
  );
}

function ErrorBox({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div role="alert" className="flex items-start gap-3 rounded-lg border border-danger/60 bg-surface-2 p-4 text-sm">
      <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-danger" />
      <p className="min-w-0 flex-1 text-fg">{message}</p>
      <button type="button" onClick={onRetry} className="rounded-md border border-border-strong px-3 py-1 text-fg hover:bg-primary/15 focus-visible:ring-2 focus-visible:ring-primary-hover">
        Retry
      </button>
    </div>
  );
}

function Empty({ icon: Icon, title, body }: { icon: LucideIcon; title: string; body: string }) {
  return (
    <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed border-border-strong bg-surface p-10 text-center">
      <Icon aria-hidden="true" className="size-8 text-muted" />
      <p className="text-base font-medium text-fg">{title}</p>
      <p className="max-w-md text-sm text-muted">{body}</p>
    </div>
  );
}

// ---- main ----
export function DiffView({ investigationId, seed }: { investigationId: string; seed: string }) {
  const id = encodeURIComponent(investigationId);
  const selectId = React.useId();
  const [choice, setChoice] = React.useState<string | null>(null);

  const runs = useQuery({
    queryKey: ["diff-runs", investigationId],
    queryFn: async ({ signal }) => RunsSchema.parse(await fetchJson(`/api/investigations/${id}/diff`, signal)).items,
  });
  const selected = choice ?? runs.data?.[0]?.id ?? null;

  const diff = useQuery({
    queryKey: ["diff", investigationId, selected],
    enabled: selected !== null,
    queryFn: async ({ signal }) =>
      parseGraphDiff(await fetchJson(`/api/investigations/${id}/diff?against=${encodeURIComponent(selected ?? "")}`, signal)),
  });

  const labels = React.useMemo(() => (diff.data ? labelsFromDiff(diff.data) : new Map<string, string>()), [diff.data]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end gap-4">
        <div className="min-w-0 flex-1 basis-80">
          <label htmlFor={selectId} className="mb-1.5 block text-sm font-medium text-fg">
            Compare with an earlier run of {seed}
          </label>
          <select
            id={selectId}
            value={selected ?? ""}
            disabled={!runs.data?.length}
            onChange={(e) => setChoice(e.target.value || null)}
            className="h-11 w-full rounded-md border border-border-strong bg-surface-2 px-3 text-sm text-fg focus-visible:ring-2 focus-visible:ring-primary-hover disabled:opacity-60"
          >
            {!runs.data?.length && <option value="">{runs.isPending ? "Loading runs..." : "No earlier runs"}</option>}
            {runs.data?.map((r) => <option key={r.id} value={r.id}>{formatRun(r)}</option>)}
          </select>
        </div>
        {selected && diff.data && (
          <a
            href={`/api/investigations/${id}/diff?against=${encodeURIComponent(selected)}&format=md`}
            download
            className="inline-flex h-11 items-center gap-2 rounded-md border border-border-strong px-4 text-sm font-medium text-fg hover:bg-primary/15 focus-visible:ring-2 focus-visible:ring-primary-hover"
          >
            <Download aria-hidden="true" className="size-4" />
            Summary (Markdown)
          </a>
        )}
      </div>

      <p role="status" className="sr-only">
        {runs.isPending || diff.isFetching
          ? "Loading comparison"
          : diff.data
            ? `${totalChanges(diff.data.summary)} changes found`
            : ""}
      </p>
      <div aria-busy={runs.isPending || diff.isFetching}>
        {runs.isPending && <DiffSkeleton />}
        {runs.isError && <ErrorBox message={runs.error.message} onRetry={() => void runs.refetch()} />}
        {runs.data?.length === 0 && (
          <Empty icon={CircleCheck} title="No earlier runs to compare" body={`Run ${seed} again later, then come back to see which assets appeared, disappeared or changed.`} />
        )}
        {selected && diff.isPending && <DiffSkeleton />}
        {diff.isError && <ErrorBox message={diff.error.message} onRetry={() => void diff.refetch()} />}
        {diff.data && <DiffResult diff={diff.data} labels={labels} />}
      </div>
    </div>
  );
}

function DiffResult({ diff, labels }: { diff: GraphDiff; labels: ReadonlyMap<string, string> }) {
  const s = diff.summary;
  if (totalChanges(s) === 0) {
    return <Empty icon={CircleCheck} title="No changes" body="Both runs found the same assets and relationships." />;
  }
  return (
    <div className="space-y-5">
      <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5" aria-label="Change summary">
        <Stat icon={Plus} tone="ok" count={s.addedNodes} label="Nodes added" />
        <Stat icon={Minus} tone="danger" count={s.removedNodes} label="Nodes removed" />
        <Stat icon={Pencil} tone="warn" count={s.changedNodes} label="Nodes changed" />
        <Stat icon={Plus} tone="ok" count={s.addedEdges} label="Edges added" />
        <Stat icon={Minus} tone="danger" count={s.removedEdges} label="Edges removed" />
      </ul>

      {diff.addedNodes.length > 0 && (
        <Group title="Added nodes" tone="ok" icon={Plus} count={diff.addedNodes.length}>
          <TypeList items={diff.addedNodes} render={(n) => <NodeRow node={n} />} />
        </Group>
      )}
      {diff.removedNodes.length > 0 && (
        <Group title="Removed nodes" tone="danger" icon={Minus} count={diff.removedNodes.length}>
          <TypeList items={diff.removedNodes} render={(n) => <NodeRow node={n} />} />
        </Group>
      )}
      {diff.changedNodes.length > 0 && (
        <Group title="Changed nodes" tone="warn" icon={Pencil} count={diff.changedNodes.length}>
          <TypeList
            items={diff.changedNodes.map((c) => ({ ...c, id: c.after.id, type: c.after.type }))}
            render={(c) => (
              <span className="block">
                <span className="break-all font-medium text-fg">{c.after.label || c.after.value}</span>
                <ul className="mt-1 space-y-0.5 text-xs text-muted">
                  {c.fields.map((f) => (
                    <li key={f}><span className="font-medium text-fg">{f}</span>: <span className="break-all font-mono">{describeChange(c.before, c.after, f)}</span></li>
                  ))}
                </ul>
              </span>
            )}
          />
        </Group>
      )}
      {diff.addedEdges.length > 0 && (
        <Group title="Added edges" tone="ok" icon={Plus} count={diff.addedEdges.length}>
          <TypeList items={diff.addedEdges} render={(e) => <EdgeRow edge={e} labels={labels} />} />
        </Group>
      )}
      {diff.removedEdges.length > 0 && (
        <Group title="Removed edges" tone="danger" icon={Minus} count={diff.removedEdges.length}>
          <TypeList items={diff.removedEdges} render={(e) => <EdgeRow edge={e} labels={labels} />} />
        </Group>
      )}
    </div>
  );
}
