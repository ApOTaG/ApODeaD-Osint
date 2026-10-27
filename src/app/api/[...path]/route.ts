// @part Q1 fixes | author: fixer-01
import { AppError } from "@/server/core/errors";
import { errorResponse } from "../_lib/request";

// @fix Q1-13 | author: fixer-01
// Unknown /api/* paths answer with the JSON ApiError shape, never the HTML "off the map" page. Dedicated routes take
// precedence over this catch-all, so their own 405/404 behaviour is unchanged.
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const notFound = (): Response => errorResponse(new AppError("not_found", "No such API endpoint.", 404));

export const GET = notFound;
export const POST = notFound;
export const PUT = notFound;
export const PATCH = notFound;
export const DELETE = notFound;
export const OPTIONS = notFound;
