// @part W08 Graph view | author: writer-08 | integrated: I2
"use client";
import { useId, useMemo, useState } from "react";
import { useGraphStore } from "@/lib/stores/graph-store";
import { useSettled } from "@/lib/use-settled";
import { describeNodeList, listNodes } from "./nodeListLogic";

const MAX_ROWS = 200;
/** Typing must pause this long before the screen-reader region is updated. */
const ANNOUNCE_DELAY_MS = 700;

/**
 * Text alternative used when WebGL is unavailable: the nodes as a searchable table sorted by type and
 * label (selecting a row opens the same details drawer as clicking a node would).
 */
export function NodeListFallback() {
  const nodes = useGraphStore((s) => s.nodes);
  const select = useGraphStore((s) => s.select);
  const [query, setQuery] = useState("");
  const searchId = useId();
  const result = useMemo(() => listNodes(nodes, query, MAX_ROWS), [nodes, query]);
  const { rows, total } = result;
  const summary = describeNodeList(result);
  const announced = useSettled(summary, ANNOUNCE_DELAY_MS);

  if (total === 0) return <p className="mt-4 text-sm text-muted">No nodes have been found yet.</p>;

  return (
    <div className="mt-4 flex min-h-0 flex-1 flex-col gap-2 text-left">
      <div>
        <label htmlFor={searchId} className="sr-only">
          Search nodes
        </label>
        <input
          id={searchId}
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search by name, value or type"
          autoComplete="off"
          className="h-9 w-full rounded-md border border-border-strong bg-surface-2 px-3 text-sm text-fg placeholder:text-faint focus-visible:border-primary-hover"
        />
      </div>
      <p className="text-xs text-muted">{summary}</p>
      <p role="status" className="sr-only">
        {announced}
      </p>
      <div className="scroll-themed min-h-0 flex-1 overflow-auto rounded-lg border border-border">
        <table className="w-full border-collapse text-xs">
          <caption className="sr-only">Nodes found so far, sorted by type and name</caption>
          <thead className="sticky top-0 bg-surface-2 text-muted">
            <tr>
              <th scope="col" className="px-3 py-2 text-left font-medium">
                Type
              </th>
              <th scope="col" className="px-3 py-2 text-left font-medium">
                Name
              </th>
              <th scope="col" className="px-3 py-2 text-right font-medium">
                Confidence
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((n) => (
              <tr key={n.id} className="border-t border-border">
                <td className="px-3 py-1.5 text-muted">{n.type}</td>
                <td className="px-3 py-1.5">
                  <button
                    type="button"
                    title={n.label}
                    onClick={() => select(n.id)}
                    className="max-w-[16rem] truncate text-left font-mono text-fg hover:text-primary-hover"
                  >
                    {n.label}
                  </button>
                </td>
                <td className="px-3 py-1.5 text-right tabular-nums text-muted">
                  {Math.round(n.confidence * 100)}%
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
