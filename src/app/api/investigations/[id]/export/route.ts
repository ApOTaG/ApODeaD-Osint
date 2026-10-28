// @part W10 export/report/diff/security headers | author: writer-10 | integrated: I1
import { z } from "zod";
import { getService } from "@/server/engine/service";
import { edgesToCsv, nodesToCsv } from "@/server/export/csv";
import { apiError, describeIssues, downloadResponse, errorToResponse, InvestigationIdSchema, safeFilename } from "@/server/export/download";
import { toGraphML } from "@/server/export/graphml";
import { toJson } from "@/server/export/json";
import { assertOwned } from "@/app/api/_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const QuerySchema = z.object({
  format: z.enum(["json", "nodes.csv", "edges.csv", "graphml"]).default("json"),
  /** `pretty=1` indents the JSON export (compact by default to keep large graphs small). */
  pretty: z.enum(["0", "1"]).default("0"),
});

const FORMATS = {
  json: { type: "application/json; charset=utf-8", ext: "json" },
  "nodes.csv": { type: "text/csv; charset=utf-8", ext: "nodes.csv" },
  "edges.csv": { type: "text/csv; charset=utf-8", ext: "edges.csv" },
  graphml: { type: "application/graphml+xml; charset=utf-8", ext: "graphml" },
} as const;

export async function GET(request: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  const params = z.object({ id: InvestigationIdSchema }).safeParse(await ctx.params);
  const search = new URL(request.url).searchParams;
  const query = QuerySchema.safeParse({ format: search.get("format") ?? undefined, pretty: search.get("pretty") ?? undefined });
  if (!params.success) return apiError(400, "invalid_request", describeIssues(params.error));
  if (!query.success) return apiError(400, "invalid_request", describeIssues(query.error));

  try {
    await assertOwned(params.data.id, request.headers); // @fix U-1 | author: fixer-01
    const found = await getService().get(params.data.id);
    if (!found) return apiError(404, "not_found", "Investigation not found.");
    const { investigation, snapshot } = found;
    const { format } = query.data;
    const body =
      format === "json"
        ? toJson(investigation, snapshot, new Date(), { pretty: query.data.pretty === "1" })
        : format === "nodes.csv"
          ? nodesToCsv(snapshot)
          : format === "edges.csv"
            ? edgesToCsv(snapshot)
            : toGraphML(snapshot);
    return downloadResponse(body, FORMATS[format].type, safeFilename(investigation.seed, FORMATS[format].ext, new Date()));
  } catch (error) {
    return errorToResponse(error);
  }
}
