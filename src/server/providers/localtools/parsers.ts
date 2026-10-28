// @part Q1 fixes | author: fixer-01

/**
 * @fix U-8 | author: fixer-01
 * Output parsers of the local passive tools. Each returns hostnames STRICTLY below the seed domain, deduplicated, with the
 * tool-reported source where there is one. Nothing but hostnames is ever returned: e-mail addresses, people, URLs and IP
 * addresses that a tool prints are discarded here.
 */
export interface Finding {
  host: string;
  /** Source or module that reported the host, when the tool says so. */
  via?: string;
}

const MAX_FINDINGS = 500;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
const SOURCE = /^[A-Za-z0-9_.-]{1,40}$/;

/** Lowercased valid hostname (or null). Wildcards, IPs and anything else that is not a hostname are rejected. */
export function cleanFoundHost(input: string): string | null {
  const d = input.trim().toLowerCase().replace(/\.$/, "");
  if (d.length < 4 || d.length > 253) return null;
  const labels = d.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l))) return null;
  return TLD.test(labels[labels.length - 1] ?? "") ? d : null;
}

class Collector {
  private readonly found = new Map<string, Finding>();
  constructor(private readonly domain: string) {}
  add(raw: unknown, via?: unknown): void {
    if (typeof raw !== "string" || this.found.size >= MAX_FINDINGS) return;
    const host = cleanFoundHost(raw);
    if (!host || !host.endsWith(`.${this.domain}`) || this.found.has(host)) return;
    const source = typeof via === "string" && SOURCE.test(via) ? via : undefined;
    this.found.set(host, source ? { host, via: source } : { host });
  }
  result(): Finding[] {
    return [...this.found.values()];
  }
}

const lines = (stdout: string, truncated: boolean): string[] => {
  const all = stdout.split(/\r?\n/);
  if (truncated) all.pop(); // the last line of a cut capture may be incomplete
  return all;
};

/** subfinder: JSONL `{"host","input","source"}` (-oJ); plain host-per-line output is accepted too. */
export function parseSubfinder(stdout: string, domain: string, truncated: boolean): Finding[] {
  const out = new Collector(domain);
  for (const line of lines(stdout, truncated)) {
    const text = line.trim();
    if (text.startsWith("{")) {
      try {
        const row = JSON.parse(text) as { host?: unknown; source?: unknown };
        out.add(row.host, typeof row.source === "string" ? row.source.split(",")[0]?.trim() : undefined);
      } catch {
        // a truncated or garbled JSON line is dropped
      }
    } else {
      out.add(text.split(/\s+/, 1)[0]);
    }
  }
  return out.result();
}

/**
 * amass: the first token of each line, which covers bare names and the "name (FQDN) --> a_record --> ..." relation lines.
 * Only FQDN-looking first tokens below the domain survive, so the IP/netblock lines are ignored.
 */
export function parseAmass(stdout: string, domain: string, truncated: boolean): Finding[] {
  const out = new Collector(domain);
  for (const line of lines(stdout, truncated)) out.add(line.trim().split(/\s+/, 1)[0]);
  return out.result();
}

/**
 * theHarvester prints several sections. ONLY the "Hosts found" section is read (`host` or `host:ip` lines); the e-mail,
 * people, IP and URL sections are never looked at, so nothing personal can reach the graph.
 */
export function parseTheHarvester(stdout: string, domain: string, truncated: boolean): Finding[] {
  const out = new Collector(domain);
  let inHosts = false;
  for (const raw of lines(stdout, truncated)) {
    const line = raw.trim();
    if (/^\[\*\]\s*Hosts found/i.test(line)) {
      inHosts = true;
      continue;
    }
    if (/^\[\*\]/.test(line)) {
      inHosts = false;
      continue;
    }
    if (!inHosts || line === "" || /^-+$/.test(line)) continue;
    out.add(line.split(/[:\s]/, 1)[0]);
  }
  return out.result();
}

/**
 * SpiderFoot `-o json` prints one JSON object per event, comma separated, and (as of 4.0.0) not always inside a valid array
 * (a run printed `{...},
{...}[]`). Each line is therefore parsed on its own, with trailing commas and brackets stripped, and
 * a well-formed array is accepted too. Only "Internet Name" events below the domain are kept; the module name is the provenance.
 */
export function parseSpiderfoot(stdout: string, domain: string, truncated: boolean): Finding[] {
  const out = new Collector(domain);
  const take = (row: unknown): void => {
    if (typeof row !== "object" || row === null) return;
    const { type, data, module } = row as { type?: unknown; data?: unknown; module?: unknown };
    if (type !== "Internet Name") return;
    out.add(data, typeof module === "string" ? module.replace(/^sfp_/, "") : undefined);
  };
  const start = stdout.indexOf("[");
  const end = stdout.lastIndexOf("]");
  // Only a document that BEGINS with "[" is an array (the real output ends with a stray "[]" after the last event).
  if (!truncated && start >= 0 && end > start && !stdout.slice(0, start).includes("{")) {
    try {
      const rows: unknown = JSON.parse(stdout.slice(start, end + 1));
      if (Array.isArray(rows)) {
        rows.forEach(take);
        return out.result();
      }
    } catch {
      // not a single well-formed array: fall through to the line-by-line reading
    }
  }
  for (const line of lines(stdout, truncated)) {
    const text = line.trim().replace(/^\[/, "").replace(/\[\]\s*$/, "").replace(/\]\s*$/, "").replace(/,\s*$/, "");
    if (!text.startsWith("{")) continue;
    try {
      take(JSON.parse(text));
    } catch {
      // a garbled line is dropped
    }
  }
  return out.result();
}
