// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { z } from "zod";
import { getService } from "@/server/engine/service";
import { assertOwned, clientFromRequest, errorResponse, IdSchema, json, parseWith, readJson } from "../../../_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ParamsSchema = z.object({ id: IdSchema });
const BodySchema = z.object({ nodeId: z.string().min(1).max(128) });

export async function POST(request: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  try {
    const { id } = parseWith(ParamsSchema, await ctx.params);
    const { nodeId } = await readJson(request, BodySchema);
    await assertOwned(id, request.headers); // @fix U-1 | author: fixer-01
    // @fix U-12 | author: fixer-01 202 always means "heard you"; the body says whether a run started and, if not, why.
    const outcome = await getService().expand(id, nodeId, clientFromRequest(request));
    return json({ accepted: true, ...outcome }, 202);
  } catch (error) {
    return errorResponse(error);
  }
}
