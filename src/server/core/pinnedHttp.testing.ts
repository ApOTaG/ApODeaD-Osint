// @part A2 Net primitives and findings types | author: writer-A2
/**
 * TEST-ONLY hooks for pinnedHttp: an alternative port / CA / `https.request` for the transport, and a checker built around
 * an arbitrary transport. Importing this file from production code is a defect; `pinnedHttp.guard.test.ts` fails when any
 * file other than a `*.test.ts` imports it.
 */
export { buildPinnedHttp as createPinnedHttpWithTransport, createTransport as createTestTransport } from "./pinnedHttp.core";
export type { TransportOptions as TestTransportOptions, PinnedTransport, PinnedTransportRequest, PinnedTransportResponse } from "./pinnedHttp.core";
