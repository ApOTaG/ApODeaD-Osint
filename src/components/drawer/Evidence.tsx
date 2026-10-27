// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
"use client";

import { memo, useState } from "react";
import { ExternalLink } from "lucide-react";
import type { EvidenceRecord } from "@/server/core/types";
import { absoluteTime, relativeTime, safeHttpUrl } from "./format";
import { useNow } from "./ticker";

const INITIAL_VISIBLE = 5;

function EvidenceItem({ record, now }: { record: EvidenceRecord; now: number }) {
  const href = record.apiUrl ? safeHttpUrl(record.apiUrl) : null;
  return (
    <li className="rounded-md border border-border bg-surface-2 p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 text-xs">
        <span className="font-semibold text-fg">{record.source}</span>
        <time dateTime={record.observedAt} title={absoluteTime(record.observedAt)} className="text-muted">
          {relativeTime(record.observedAt, now)}
        </time>
      </div>
      {/* React escapes the snippet; it is rendered strictly as text. */}
      <pre
        tabIndex={0}
        role="group"
        aria-label={`Raw snippet from ${record.source}`}
        className="mt-1.5 max-h-32 overflow-auto whitespace-pre-wrap break-words rounded bg-bg p-2 font-mono text-xs leading-4 text-muted"
      >
        {record.snippet}
      </pre>
      {record.apiUrl ? (
        <p className="mt-1.5 break-all font-mono text-xs text-muted">
          {href ? (
            <a
              href={href}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-info underline-offset-2 hover:underline"
            >
              <ExternalLink size={12} aria-hidden />
              <span>{record.apiUrl}</span>
              <span className="sr-only">(opens in a new tab)</span>
            </a>
          ) : (
            record.apiUrl
          )}
        </p>
      ) : null}
    </li>
  );
}

export const Evidence = memo(function Evidence({ records }: { records: readonly EvidenceRecord[] }) {
  const [expanded, setExpanded] = useState(false);
  const now = useNow();
  if (records.length === 0) {
    return <p className="text-xs text-muted">No evidence recorded for this item.</p>;
  }
  const shown = expanded ? records : records.slice(0, INITIAL_VISIBLE);
  return (
    <div>
      <ul className="m-0 flex list-none flex-col gap-2 p-0">
        {shown.map((r) => (
          <EvidenceItem key={r.id} record={r} now={now} />
        ))}
      </ul>
      {records.length > INITIAL_VISIBLE ? (
        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => setExpanded((v) => !v)}
          className="mt-2 rounded px-1 py-1 text-xs font-medium text-primary-hover hover:underline"
        >
          {expanded ? "Show fewer" : `Show all ${records.length}`}
        </button>
      ) : null}
    </div>
  );
});
