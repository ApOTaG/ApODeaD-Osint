// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { getEnv } from "@/server/core/env";
import pkg from "../../../../package.json";
import { errorResponse, json } from "../_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const APP_VERSION: string = pkg.version;

export async function GET(): Promise<Response> {
  try {
    return json({ ok: true, demo: getEnv().demoMode, version: APP_VERSION });
  } catch (error) {
    return errorResponse(error);
  }
}
