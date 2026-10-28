// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { z } from "zod";
import { AppError } from "@/server/core/errors";
import { getService } from "@/server/engine/service";
import { assertOwned, errorResponse, IdSchema, json, parseWith } from "../../_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ParamsSchema = z.object({ id: IdSchema });

export async function GET(request: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  try {
    const { id } = parseWith(ParamsSchema, await ctx.params);
    await assertOwned(id, request.headers); // @fix U-1 | author: fixer-01
    const found = await getService().get(id);
    if (!found) throw new AppError("not_found", "Investigation not found.", 404);
    return json(found);
  } catch (error) {
    return errorResponse(error);
  }
}
