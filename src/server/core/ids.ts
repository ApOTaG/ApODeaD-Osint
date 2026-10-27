// @part I1 Server integration | author: integrator-01
import { z } from "zod";

/**
 * The one opaque-id pattern for every id that appears in a route (investigation ids, node/edge ids). Ids are
 * UUIDs or short hex hashes; anything else is rejected before it reaches the service or the database.
 */
export const ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

export const IdSchema = z.string().regex(ID_PATTERN, "Invalid id");
