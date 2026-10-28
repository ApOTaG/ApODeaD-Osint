// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { z } from "zod";
import { AppError } from "@/server/core/errors";
import { getService } from "@/server/engine/service";
import { getCreateBudget } from "@/server/security/createBudget";
import { clientFromRequest, errorResponse, json, listScope, parseWith, readJson } from "../_lib/request";
import { getEnv } from "@/server/core/env";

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
    // @fix U-1 | author: fixer-01 Visitors only see their own investigations (PUBLIC_HISTORY=1 restores the shared list).
    return json({ items: await getService().list(limit, listScope(request.headers)) });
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
    // @fix F1-3 | author: fixer-01 Only accepted creations use the 5/min budget; refusals and typos never do.
    // @fix U-1 | author: fixer-01 Without a verified session cookie nothing could be owned, so none can be started.
    if (!getEnv().publicHistory && client.owner === null) {
      throw new AppError("session_required", "A session cookie is required to start an investigation. Reload the page and try again.", 403);
    }
    const budget = getCreateBudget();
    const allowance = budget.check(client.id);
    if (!allowance.allowed) {
      const response = errorResponse(new AppError("rate_limited", "Too many investigations started. Please retry later.", 429));
      response.headers.set("Retry-After", String(allowance.retryAfterSec));
      return response;
    }
    const record = await service.create(body, client);
    budget.record(client.id);
    return json(record, 201);
  } catch (error) {
    return errorResponse(error);
  }
}
