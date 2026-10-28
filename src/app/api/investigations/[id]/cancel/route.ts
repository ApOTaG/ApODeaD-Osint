// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { z } from "zod";
import { getService } from "@/server/engine/service";
import { accepted, assertOwned, assertSameOrigin, clientFromRequest, errorResponse, IdSchema, parseWith } from "../../../_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ParamsSchema = z.object({ id: IdSchema });

export async function POST(request: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  try {
    assertSameOrigin(request);
    const { id } = parseWith(ParamsSchema, await ctx.params);
    await assertOwned(id, request.headers); // @fix U-1 | author: fixer-01
    await getService().cancel(id, clientFromRequest(request));
    return accepted();
  } catch (error) {
    return errorResponse(error);
  }
}
