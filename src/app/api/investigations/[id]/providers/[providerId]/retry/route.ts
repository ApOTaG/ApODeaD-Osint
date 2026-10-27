// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { z } from "zod";
import { getService } from "@/server/engine/service";
import { accepted, assertSameOrigin, clientFromRequest, errorResponse, IdSchema, parseWith } from "../../../../../_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ParamsSchema = z.object({ id: IdSchema, providerId: z.string().regex(/^[a-z0-9_-]{1,64}$/, "Invalid provider id") });

export async function POST(
  request: Request,
  ctx: { params: Promise<{ id: string; providerId: string }> },
): Promise<Response> {
  try {
    assertSameOrigin(request);
    const { id, providerId } = parseWith(ParamsSchema, await ctx.params);
    await getService().retryProvider(id, providerId, clientFromRequest(request));
    return accepted();
  } catch (error) {
    return errorResponse(error);
  }
}
