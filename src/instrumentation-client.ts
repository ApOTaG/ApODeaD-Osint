// @part I3 glue | author: integrator-03
// Runs in the browser before any application module (Next 15.3+). zod builds a JIT parser per schema when
// `new Function("")` works; under the strict CSP (no unsafe-eval) that probe is reported as a violation even though zod
// catches it. Switching the JIT off here, before the first schema is created, keeps the console and CSP report clean.
// Parsing without JIT is fast enough for the small client payloads.
import { z } from "zod";

z.config({ jitless: true });
