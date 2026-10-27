// @part W10 export/report/diff/security headers | author: writer-10
// Client-side validation of the diff API payload. Lives with the client component (no server imports) so the
// Markdown renderer in server/export never reaches the browser bundle.
import { z } from "zod";
import { GraphEdgeSchema, GraphNodeSchema } from "@/server/core/types";
import type { GraphDiff } from "@/shared/graph/diff";

/** Runtime schema for the diff API payload (used by the client to validate the response). */
export const GraphDiffSchema = z.object({
  addedNodes: z.array(GraphNodeSchema),
  removedNodes: z.array(GraphNodeSchema),
  changedNodes: z.array(z.object({ before: GraphNodeSchema, after: GraphNodeSchema, fields: z.array(z.string()) })),
  addedEdges: z.array(GraphEdgeSchema),
  removedEdges: z.array(GraphEdgeSchema),
  summary: z.object({
    addedNodes: z.number().int().min(0),
    removedNodes: z.number().int().min(0),
    changedNodes: z.number().int().min(0),
    addedEdges: z.number().int().min(0),
    removedEdges: z.number().int().min(0),
  }),
});

export function parseGraphDiff(raw: unknown): GraphDiff {
  return GraphDiffSchema.parse(raw);
}
