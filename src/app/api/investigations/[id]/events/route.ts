// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { z } from "zod";
import { AppError } from "@/server/core/errors";
import type { InvestigationEvent } from "@/server/core/types";
import { getService } from "@/server/engine/service";
import { getStreamLimiter } from "@/server/security/streamLimit";
import { assertOwned, clientFromRequest, errorResponse, IdSchema, parseWith } from "../../../_lib/request";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const HEARTBEAT_MS = 15_000;
const RECONNECT_HINT_MS = 3_000;
/** Bytes a client may leave unread before the stream applies backpressure to the replay. */
const HIGH_WATER_BYTES = 64 * 1024;
/** A client that has not read anything for this long while the server waits to send is disconnected. */
const STALL_TIMEOUT_MS = 30_000;

const ParamsSchema = z.object({ id: IdSchema });
const SeqSchema = z.coerce.number().int().min(-1).max(Number.MAX_SAFE_INTEGER);

/**
 * `after` is exclusive: events with seq > after are sent. Sequence numbers start at 1, so 0, -1 and a missing
 * value all mean "from the beginning". Last-Event-ID (set by the browser on reconnect) wins over ?after=, but a
 * malformed header is ignored rather than failing the request, which would stop EventSource from reconnecting.
 */
function resumePoint(request: Request): number {
  const header = request.headers.get("last-event-id")?.trim();
  if (header) {
    const parsed = SeqSchema.safeParse(header);
    if (parsed.success) return Math.max(0, parsed.data);
  }
  const raw = new URL(request.url).searchParams.get("after");
  return raw === null || raw === "" ? 0 : Math.max(0, parseWith(z.object({ seq: SeqSchema }), { seq: raw }).seq);
}

const SSE_HEADERS = {
  "Content-Type": "text/event-stream; charset=utf-8",
  "Cache-Control": "no-cache, no-transform",
  Connection: "keep-alive",
  "X-Accel-Buffering": "no",
  "X-Content-Type-Options": "nosniff",
} as const;

function formatSseEvent(event: InvestigationEvent): string {
  return `id: ${event.seq}\ndata: ${JSON.stringify(event)}\n\n`;
}

export async function GET(request: Request, ctx: { params: Promise<{ id: string }> }): Promise<Response> {
  try {
    const { id } = parseWith(ParamsSchema, await ctx.params);
    const after = resumePoint(request);
    await assertOwned(id, request.headers); // @fix U-1 | author: fixer-01
    const service = getService();
    if (!(await service.getRecord(id))) throw new AppError("not_found", "Investigation not found.", 404);
    if (request.signal.aborted) return new Response(null, { status: 499 });

    // @fix Q1-4 | author: fixer-01 Cap concurrent streams per client and per process.
    const release = getStreamLimiter().acquire(clientFromRequest(request).id);
    if (!release) throw new AppError("too_many_streams", "Too many open event streams. Close one and retry.", 429);

    const encoder = new TextEncoder();
    const stop = new AbortController();
    // Client disconnects abort the request signal; that releases the service listener and the timer.
    request.signal.addEventListener("abort", () => stop.abort(), { once: true });
    let heartbeat: ReturnType<typeof setInterval> | undefined;
    let drained: (() => void) | null = null;
    let stallTimer: ReturnType<typeof setTimeout> | undefined;
    let stalled = false; // @fix Q1-4 | author: fixer-01

    const stream = new ReadableStream<Uint8Array>(
      {
        start(controller) {
          const cleanup = () => {
            if (heartbeat) clearInterval(heartbeat);
            heartbeat = undefined;
            clearTimeout(stallTimer);
            drained?.();
            drained = null;
            release();
          };
          stop.signal.addEventListener("abort", cleanup, { once: true });
          if (stop.signal.aborted) cleanup();
          const enqueue = (chunk: string): boolean => {
            try {
              controller.enqueue(encoder.encode(chunk));
              return true;
            } catch {
              stop.abort(); // controller already closed
              return false;
            }
          };
          /** Writes an event and, when the client is behind, waits until it has read enough to continue. */
          const send = async (chunk: string): Promise<void> => {
            if (!enqueue(chunk)) throw new Error("stream closed");
            if ((controller.desiredSize ?? 1) <= 0 && !stop.signal.aborted) {
              await new Promise<void>((resolve) => {
                drained = resolve;
                // The client stopped reading: free the connection and the replay page held for it. It can
                // reconnect with Last-Event-ID and continue from the database.
                // @fix Q1-4 | author: fixer-01 close() would only end the logical stream and keep the socket until the
                // unread bytes flush; error() makes the server drop the connection and discard the queue.
                stallTimer = setTimeout(() => {
                  stalled = true;
                  try {
                    controller.error(new Error("SSE client stalled"));
                  } catch {
                    // already closed
                  }
                  stop.abort();
                }, STALL_TIMEOUT_MS);
                stallTimer.unref?.();
              });
              clearTimeout(stallTimer);
            }
          };

          enqueue(`retry: ${RECONNECT_HINT_MS}\n: connected\n\n`);
          heartbeat = setInterval(() => {
            // A client that is not reading gets no heartbeats either; it is dropped by the service's queue limit.
            if ((controller.desiredSize ?? 1) > 0) enqueue(": heartbeat\n\n");
          }, HEARTBEAT_MS);

          service
            .subscribe(id, after, (event) => send(formatSseEvent(event)), stop.signal)
            .catch(() => undefined)
            .finally(() => {
              cleanup();
              if (stalled) return;
              try {
                controller.close();
              } catch {
                // already closed by the client
              }
            });
        },
        pull() {
          clearTimeout(stallTimer);
          drained?.();
          drained = null;
        },
        cancel() {
          stop.abort();
        },
      },
      new ByteLengthQueuingStrategy({ highWaterMark: HIGH_WATER_BYTES }),
    );

    return new Response(stream, { status: 200, headers: SSE_HEADERS });
  } catch (error) {
    return errorResponse(error);
  }
}
