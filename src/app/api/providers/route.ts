// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { getEnv } from "@/server/core/env";
import { getRegistry } from "@/server/providers/registry";
import { errorResponse, json } from "../_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** Lists data sources and their state. ProviderInfo has no field that could hold a key, only `keyConfigured`. */
export async function GET(): Promise<Response> {
  try {
    const items = await getRegistry().describe({ demo: getEnv().demoMode });
    return json({ items });
  } catch (error) {
    return errorResponse(error);
  }
}
