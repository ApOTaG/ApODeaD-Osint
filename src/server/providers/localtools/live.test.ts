// @part Q1 fixes | author: fixer-01
import { writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { resetEnvForTests } from "@/server/core/env";
import { redact } from "@/server/core/redact";
import { InvestigationConfigSchema, type InvestigationEvent } from "@/server/core/types";
import { EventLog } from "@/server/engine/events";
import { ExpansionEngine, LOOKUP_JOB } from "@/server/engine/expand";
import { offlineHttp } from "@/server/engine/fixtures";
import { createProviderContext } from "@/server/engine/providerContext";
import { InProcessQueue } from "@/server/engine/queue/inprocess";
import { GraphStore } from "@/server/graph/merge";
import { classifySharedInfra, detectWildcard } from "@/server/graph/sharedInfra";
import { localbinProvider } from "../localbin";
import { TOOL_MANIFESTS } from "./manifest";

/**
 * @fix U-9 | author: fixer-01
 * Opt-in live check of the real local tools through the app's own provider and engine code (no UI, no HTTP providers):
 *   LIVE_LOCAL_TOOLS=1 LIVE_LOCAL_DOMAIN=example.com npx vitest run src/server/providers/localtools/live.test.ts
 * It needs the binaries / venvs set up by scripts/setup-local-tools.ps1 and outbound HTTPS. Skipped in the normal test run.
 * LIVE_LOCAL_REPORT=<path> writes a JSON report of what each tool returned.
 */
const live = process.env.LIVE_LOCAL_TOOLS === "1";

describe.runIf(live)("live local tools", () => {
  it(
    "runs every installed tool through localbin + the expansion engine and reports per tool",
    async () => {
      const domain = process.env.LIVE_LOCAL_DOMAIN ?? "example.com";
      process.env.ENABLE_LOCAL_BINARIES = "1";
      resetEnvForTests();

      const stored: InvestigationEvent[] = [];
      const log = new EventLog({
        investigationId: "live",
        sink: { appendMany: (_id, batch) => void stored.push(...batch) },
        now: () => new Date(),
        batchSize: 50,
      });
      const queue = new InProcessQueue();
      const graph = new GraphStore();
      const config = InvestigationConfigSchema.parse({ maxDepth: 1, maxNodes: 1000, perWaveBudget: 50 });
      const logs: string[] = [];
      const engine = new ExpansionEngine(
        {
          graph,
          log,
          queue,
          providers: [localbinProvider],
          unavailable: [],
          createContext: (_p, signal, logger) => createProviderContext({ http: offlineHttp, signal, log: logger, now: () => new Date() }),
          classifySharedInfra,
          detectWildcard,
          redact,
          now: () => new Date(),
          lookupTimeoutMs: 15 * 60_000,
          logger: (message, meta) => void logs.push(`${message} ${meta ? JSON.stringify(meta) : ""}`.trim()),
        },
        config,
      );
      queue.process(LOOKUP_JOB, (data, signal) => engine.lookup(data as never, signal));
      const summary = await engine.run({ input: domain, seedType: "domain", entity: { type: "domain", value: domain } }, new AbortController().signal);
      log.flush();

      const seed = graph.nodes().find((n) => n.value === domain);
      const notes = graph.evidenceFor(seed?.id ?? "").map((e) => e.snippet).filter((s) => s.includes("duplicateRatio"));
      const hosts = graph.nodes().filter((n) => n.type === "subdomain");
      const perTool = TOOL_MANIFESTS.map((m) => {
        const mine = hosts.filter((h) => h.attrs["discoveredBy"] === m.id);
        return { tool: m.id, entities: mine.map((h) => h.value), note: notes.find((n) => n.startsWith(`${m.id} `)) ?? null };
      });
      const failed = stored.filter((e) => e.type === "provider.failed").map((e) => (e.type === "provider.failed" ? e.error : ""));
      const lastProgress = [...stored].reverse().find((e) => e.type === "provider.progress" && e.provider === "localbin");
      const toolStates = lastProgress?.type === "provider.progress" ? lastProgress.tools : undefined;
      const providerStatus = stored.filter((e) => e.type === "provider.failed").length === 0 ? "no provider.failed event" : "provider.failed emitted";
      const report = { domain, summary, providerStatus, toolStates, perTool, totalSubdomains: hosts.length, notes, failed, logs };
      if (process.env.LIVE_LOCAL_REPORT) writeFileSync(process.env.LIVE_LOCAL_REPORT, JSON.stringify(report, null, 2));
      console.log(JSON.stringify(report, null, 2));
      expect(summary.status).not.toBe("failed");
    },
    1_200_000,
  );
});
