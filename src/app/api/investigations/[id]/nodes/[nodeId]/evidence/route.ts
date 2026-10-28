// @part I1 Server integration | author: integrator-01
import { z } from "zod";
import { getService } from "@/server/engine/service";
import { assertOwned, errorResponse, IdSchema, json, parseWith } from "../../../../../_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ParamsSchema = z.object({ id: IdSchema, nodeId: IdSchema });

/**
 * Lightweight evidence read for the drawer: `{ items: EvidenceRecord[] }` for ONE node id or edge id, so the client
 * does not have to re-download and parse the whole snapshot after every wave. 404 ApiError when the investigation
 * or the node/edge is unknown. Evidence holds public API URLs and short excerpts only (never keys).
 */
export async function GET(request: Request, ctx: { params: Promise<{ id: string; nodeId: string }> }): Promise<Response> {
  try {
    const { id, nodeId } = parseWith(ParamsSchema, await ctx.params);
    await assertOwned(id, request.headers); // @fix U-1 | author: fixer-01
    return json({ items: await getService().evidenceFor(id, nodeId) });
  } catch (error) {
    return errorResponse(error);
  }
}
