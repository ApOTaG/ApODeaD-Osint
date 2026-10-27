// @part I2 frontend integration | author: integrator-02
"use client";
import { useCallback, useEffect, useState } from "react";
import { ensureNodeEvidence, needsNodeEvidence } from "@/lib/stores/graph-store";

export type EvidenceLoadStatus = "loading" | "ready" | "error";

/**
 * Loads the evidence of the node the drawer shows (lazily, per node) and reports where that stands. Refetches
 * when the node's `evidenceCount` grows (a later wave found more) and offers `retry` after a failure.
 */
export function useNodeEvidence(nodeId: string, evidenceCount: number): { status: EvidenceLoadStatus; retry: () => void } {
  const [attempt, setAttempt] = useState(0);
  const key = `${nodeId}:${evidenceCount}:${attempt}`;
  const [result, setResult] = useState<{ key: string; ok: boolean } | null>(null);

  useEffect(() => {
    if (!needsNodeEvidence(nodeId)) return;
    let cancelled = false;
    void ensureNodeEvidence(nodeId).then((ok) => {
      if (!cancelled) setResult({ key, ok });
    });
    return () => {
      cancelled = true;
    };
  }, [nodeId, key]);

  const retry = useCallback(() => setAttempt((n) => n + 1), []);

  let status: EvidenceLoadStatus = "ready";
  if (result?.key === key) status = result.ok ? "ready" : "error";
  else if (needsNodeEvidence(nodeId)) status = "loading";
  return { status, retry };
}
