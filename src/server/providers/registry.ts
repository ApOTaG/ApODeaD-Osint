// @part W06 Engine, queue, DB, API, SSE | author: writer-06
import { getApiKey as readApiKey } from "../core/env";
import { bgpviewProvider } from "./bgpview";
import { certspotterProvider } from "./certspotter";
import { crtshProvider } from "./crtsh";
import { dohProvider } from "./doh";
import { githubProvider } from "./github";
import { internetdbProvider } from "./internetdb";
import { localbinProvider } from "./localbin";
import { otxProvider } from "./otx";
import { rdapProvider } from "./rdap";
import { ripestatProvider } from "./ripestat";
import type { Provider, RateLimitSpec } from "./types";
import { urlscanProvider } from "./urlscan";
import { waybackProvider } from "./wayback";

export type ProviderAvailability = "available" | "needs_key" | "disabled";

/** Public description of a provider. Deliberately has no field that could carry a key value. */
export interface ProviderInfo {
  id: string;
  label: string;
  attribution: { name: string; url: string };
  status: ProviderAvailability;
  keyConfigured: boolean;
  rateLimit: RateLimitSpec;
  ttlMs: number;
}

export interface StatusContext {
  getApiKey(envName: string): string | undefined;
}

const defaultContext: StatusContext = { getApiKey: readApiKey };

/** Optional capability of providers that depend on something outside the process (local binaries). */
function hasAvailabilityProbe(provider: Provider): provider is Provider & { isAvailable(): Promise<boolean> } {
  return "isAvailable" in provider && typeof provider.isAvailable === "function";
}

/** `isAvailable()` probes can touch the file system; remember the answer for a while. */
const PROBE_TTL_MS = 30_000;

export class ProviderRegistry {
  private readonly byId = new Map<string, Provider>();
  private readonly probes = new Map<string, { at: number; available: boolean }>();

  constructor(
    private readonly list: readonly Provider[],
    private readonly now: () => number = Date.now,
  ) {
    for (const provider of list) {
      if (this.byId.has(provider.id)) throw new Error(`Duplicate provider id "${provider.id}"`);
      this.byId.set(provider.id, provider);
    }
  }

  all(): Provider[] {
    return [...this.list];
  }

  get(id: string): Provider | undefined {
    return this.byId.get(id);
  }

  keyConfigured(provider: Provider, ctx: StatusContext = defaultContext): boolean {
    return provider.keyEnv !== undefined && ctx.getApiKey(provider.keyEnv) !== undefined;
  }

  async status(provider: Provider, ctx: StatusContext = defaultContext): Promise<ProviderAvailability> {
    if (hasAvailabilityProbe(provider) && !(await this.probe(provider))) return "disabled";
    if (provider.keyRequired && !this.keyConfigured(provider, ctx)) return "needs_key";
    return "available";
  }

  private async probe(provider: Provider & { isAvailable(): Promise<boolean> }): Promise<boolean> {
    const cached = this.probes.get(provider.id);
    if (cached && this.now() - cached.at < PROBE_TTL_MS) return cached.available;
    const available = await provider.isAvailable();
    this.probes.set(provider.id, { at: this.now(), available });
    return available;
  }

  /**
   * Listing for the API. In demo mode every provider is answered from fixtures, so all report "available".
   */
  async describe(opts: { demo?: boolean; ctx?: StatusContext } = {}): Promise<ProviderInfo[]> {
    const ctx = opts.ctx ?? defaultContext;
    return Promise.all(
      this.list.map(async (provider) => ({
        id: provider.id,
        label: provider.label,
        attribution: { name: provider.attribution.name, url: provider.attribution.url },
        status: opts.demo ? ("available" as const) : await this.status(provider, ctx),
        keyConfigured: this.keyConfigured(provider, ctx),
        rateLimit: { ...provider.rateLimit },
        ttlMs: provider.ttlMs,
      })),
    );
  }
}

const defaultRegistry = new ProviderRegistry([
  dohProvider,
  crtshProvider,
  certspotterProvider,
  rdapProvider,
  ripestatProvider,
  bgpviewProvider,
  internetdbProvider,
  urlscanProvider,
  otxProvider,
  waybackProvider,
  githubProvider,
  localbinProvider,
]);

export function getRegistry(): ProviderRegistry {
  return defaultRegistry;
}

export function getProviders(): Provider[] {
  return defaultRegistry.all();
}

export function getProvider(id: string): Provider | undefined {
  return defaultRegistry.get(id);
}

export function getProviderStatus(provider: Provider, ctx?: StatusContext): Promise<ProviderAvailability> {
  return defaultRegistry.status(provider, ctx);
}
