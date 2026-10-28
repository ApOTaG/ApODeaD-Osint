// @part W10 export/report/diff/security headers | author: writer-10 | integrated: I1
import { z } from "zod";
import { getService } from "@/server/engine/service";
import { buildNodeLabels, diffToMarkdown, selectComparableRuns } from "@/server/export/diffReport";
import {
  apiError,
  describeIssues,
  errorToResponse,
  downloadResponse,
  InvestigationIdSchema,
  jsonResponse,
  safeFilename,
} from "@/server/export/download";
import { diffSnapshots } from "@/shared/graph/diff";
import { assertOwned, listScope } from "@/app/api/_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const QuerySchema = z.object({
  against: InvestigationIdSchema.optional(),
  format: z.enum(["json", "md"]).default("json"),
});
const MAX_RUNS = 200;

/**
 * Without `against`: `{ items }` of earlier runs with the same seed (for the diff picker).
 * Comparing runs of different seeds is intentionally allowed by the API (single-tenant tool; the UI picker only
 * offers same-seed runs). Each call loads two full snapshots, which the per-client rate limit bounds.
 * With `against=<otherId>`: GraphDiff (other = older, this = newer) as JSON, or Markdown with `format=md`.
 */
export async function GET(request: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  const params = z.object({ id: InvestigationIdSchema }).safeParse(await ctx.params);
  const search = new URL(request.url).searchParams;
  const query = QuerySchema.safeParse({
    against: search.get("against") ?? undefined,
    format: search.get("format") ?? undefined,
  });
  if (!params.success) return apiError(400, "invalid_request", describeIssues(params.error));
  if (!query.success) return apiError(400, "invalid_request", describeIssues(query.error));
  const { id } = params.data;
  const { against, format } = query.data;
  if (against === id) return apiError(400, "invalid_request", "Cannot compare an investigation with itself.");

  try {
    await assertOwned(id, request.headers); // @fix U-1 | author: fixer-01
    if (against) await assertOwned(against, request.headers);
    const service = getService();
    const current = await service.get(id);
    if (!current) return apiError(404, "not_found", "Investigation not found.");

    if (!against) {
      const all = await service.list(MAX_RUNS, listScope(request.headers));
      return jsonResponse({ items: selectComparableRuns(current.investigation, all) });
    }

    const other = await service.get(against);
    if (!other) return apiError(404, "not_found", "Comparison investigation not found.");
    const diff = diffSnapshots(other.snapshot, current.snapshot);
    if (format === "md") {
      const markdown = diffToMarkdown(diff, {
        baseLabel: `${other.investigation.seed} (${other.investigation.createdAt})`,
        targetLabel: `${current.investigation.seed} (${current.investigation.createdAt})`,
        nodeLabels: buildNodeLabels(other.snapshot, current.snapshot),
      });
      return downloadResponse(markdown, "text/markdown; charset=utf-8", safeFilename(`${current.investigation.seed}-diff`, "md", new Date()));
    }
    return jsonResponse(diff);
  } catch (error) {
    return errorToResponse(error);
  }
}
