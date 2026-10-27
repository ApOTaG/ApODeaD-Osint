// @part W10 export/report/diff/security headers | author: writer-10
import { z } from "zod";
import { getService } from "@/server/engine/service";
import { apiError, describeIssues, downloadResponse, InvestigationIdSchema, safeFilename } from "@/server/export/download";
import { buildReport } from "@/server/export/report";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const QuerySchema = z.object({ format: z.enum(["md", "html"]).default("md") });

export async function GET(request: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  const params = z.object({ id: InvestigationIdSchema }).safeParse(await ctx.params);
  const query = QuerySchema.safeParse({ format: new URL(request.url).searchParams.get("format") ?? undefined });
  if (!params.success) return apiError(400, "invalid_request", describeIssues(params.error));
  if (!query.success) return apiError(400, "invalid_request", describeIssues(query.error));

  try {
    const found = await getService().get(params.data.id);
    if (!found) return apiError(404, "not_found", "Investigation not found.");
    const now = new Date();
    const report = buildReport(found.investigation, found.snapshot, now);
    const filename = (ext: string) => safeFilename(`${found.investigation.seed}-report`, ext, now);
    return query.data.format === "html"
      ? downloadResponse(report.html, "text/html; charset=utf-8", filename("html"))
      : downloadResponse(report.markdown, "text/markdown; charset=utf-8", filename("md"));
  } catch {
    return apiError(500, "internal_error", "Report generation failed.");
  }
}
