// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { z } from "zod";
import { AppError } from "@/server/core/errors";
import { getService } from "@/server/engine/service";
import { clientFromRequest, errorResponse, json, parseWith, readJson } from "../_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ListQuerySchema = z.object({ limit: z.coerce.number().int().min(1).max(200).default(50) });
// Shape check only; the service owns field validation so that every rejection is audited.
const BodySchema = z.record(z.string(), z.unknown());

export async function GET(request: Request): Promise<Response> {
  try {
    const { limit } = parseWith(ListQuerySchema, {
      limit: new URL(request.url).searchParams.get("limit") ?? undefined,
    });
    return json({ items: await getService().list(limit) });
  } catch (error) {
    return errorResponse(error);
  }
}

export async function POST(request: Request): Promise<Response> {
  try {
    const client = clientFromRequest(request);
    const service = getService();
    let body: z.infer<typeof BodySchema>;
    try {
      body = await readJson(request, BodySchema);
    } catch (error) {
      // Malformed or oversized bodies never reach create(); they are still recorded.
      if (error instanceof AppError && error.status !== 403) service.recordRejection(client, `create: ${error.code}`);
      throw error;
    }
    return json(await service.create(body, client), 201);
  } catch (error) {
    return errorResponse(error);
  }
}
