<!-- @part I3 glue, docs | author: integrator-03 -->
# ApODeaD Osint

Passive OSINT infrastructure mapping. Enter a domain, IP, CIDR range, ASN or organization and watch a live dependency
graph of the public internet footprint build itself: certificates, DNS, hosting, netblocks, ASNs, technologies,
repositories and archived URLs. Everything comes from public third-party datasets. **The target is never contacted.**

![Landing page](docs/screenshots/landing-desktop.png)

| Live graph with provider rail and timeline | Node drawer with evidence |
|---|---|
| ![Graph](docs/screenshots/graph-desktop.png) | ![Drawer](docs/screenshots/drawer-desktop.png) |

| Scope gate | Command palette | Phone |
|---|---|---|
| ![Scope dialog](docs/screenshots/scope-dialog-desktop.png) | ![Palette](docs/screenshots/palette-desktop.png) | ![Graph on a phone](docs/screenshots/graph-mobile.png) |

More captures (mobile landing, dialog, drawer, palette) are in [`docs/screenshots`](docs/screenshots). They are regenerated with
`E2E_SCREENSHOTS=1 npx playwright test screenshots` against a production build in demo mode.

## Scope and ethics

ApODeaD Osint is built for defenders, asset owners, employers' security teams, bug-bounty hunters working inside a program's
published scope, and engagements with written authorization.

- **Passive only.** Providers only call allowlisted public third-party APIs (certificate transparency, public DNS-over-HTTPS
  resolvers, RDAP registries, routing data, public code search and web archives). No scanning, no probing, no request to the
  target's own infrastructure. The HTTP client refuses any host that is not on the calling provider's allowlist.
- **Organizations and networks, never individuals.** E-mail addresses and person-like names are refused as seeds, in the UI
  and again on the server. The name check is a heuristic, best effort (see Known limitations). Private, loopback and reserved ranges are refused too. Person-section URLs found in web archives
  are dropped before they reach the graph.
- **Scope gate and audit log.** Nothing runs until the user states an authorization basis (own asset, employer, bug bounty,
  signed engagement), a written reference (at least 10 characters) and ticks the confirmation. The declaration is written to an
  append-only audit table before the first event is produced; refusals are audited as well.
- **Findings are indicators.** Confidence scores and observations ("certificate expires in 18 days", "dangling CNAME")
  are leads to confirm, not verified vulnerabilities.

Use it only on assets you are authorized to assess. You are responsible for complying with the terms of every data source
(see the provider table) and with the law that applies to you.

## Quickstart

### Docker (recommended)

```bash
docker compose up --build            # http://localhost:3000, real providers
DEMO_MODE=1 docker compose up --build  # bundled fixtures only, no outbound traffic
```

The compose file starts the app (non-root user, SQLite on the `apodead-data` volume) and a Redis instance used by the optional
BullMQ queue. If Redis is unreachable the app logs one warning and runs lookups in-process.

**LAN or domain access.** The Host guard answers `421` to any `Host` header it does not know, to stop DNS rebinding.
`localhost`, `127.0.0.1` and `[::1]` always work. For anything else set `ALLOWED_HOSTS` and/or `APP_URL`:

```bash
ALLOWED_HOSTS=192.168.1.5:3000,osint.example.org APP_URL=https://osint.example.org docker compose up -d
```

The compose file publishes the port on the loopback interface only (`127.0.0.1:3000`). To reach the app from other machines,
put a reverse proxy in front of it (preferred), or set `APP_BIND=0.0.0.0` together with `ALLOWED_HOSTS`.

Behind a reverse proxy also set `TRUSTED_PROXY=1` (and `TRUSTED_PROXY_HOPS` if more than one proxy appends to
`X-Forwarded-For`) so clients are told apart for rate limiting. **Set `TRUSTED_PROXY=1` only when the app port is not reachable
except through that proxy.** The flag makes the app believe a client-controlled `X-Forwarded-For` and relaxes the Host check, so
on a directly reachable port anyone can pick their own rate-limit identity, spoof the audit-log address and bypass the
DNS-rebinding guard. Always set `ALLOWED_HOSTS` or `APP_URL` as well.

### Demo mode (no network)

```bash
npm ci
DEMO_MODE=1 npm run dev          # or: npm run build && DEMO_MODE=1 npm run start
```

Open http://localhost:3000 and investigate `acme-demo.example`. The server forces fixture data in demo mode: bundled data for a
fictional organization (Acme Demo Corp, reserved `.example` names and documentation address ranges, about 160 nodes). Any other
target returns an empty graph, and the landing page says so.

### Real mode with keyless providers

```bash
npm ci
cp .env.example .env     # leave every key empty
npm run build && npm run start
```

`npm run start` runs `next start`. The standalone server bundle (`node server.js`) is built only for the Docker image
(`NEXT_OUTPUT=standalone`), which avoids the "next start does not work with output: standalone" warning. To run the bundle
without Docker: `NEXT_OUTPUT=standalone npm run build`, copy `.next/static` to `.next/standalone/.next/static` and `public` to
`.next/standalone/public`, set an absolute `DATABASE_PATH` and run `node .next/standalone/server.js`.

**Binding.** `next start` and the standalone server listen on every interface (it prints a `Network:` URL). The Host guard
answers `421` to any non-loopback `Host`, so a LAN peer cannot use the app unless you set `ALLOWED_HOSTS`, but the port is open
and peers share the anonymous rate-limit bucket. Outside Docker bind to loopback: `HOSTNAME=127.0.0.1 node .next/standalone/server.js`
or `npm run start -- -H 127.0.0.1`. (The compose file already publishes `127.0.0.1` only.)

Eleven of the twelve providers work without a key (`bgpview` is deprecated and off by default); GitHub, urlscan.io, OTX and Cert
Spotter accept an optional key for higher limits. Real mode needs outbound HTTPS to the hosts in the provider table.

## Configuration

All variables are optional. Booleans accept `1/true/yes/on` and `0/false/no/off`; any other value is a startup error so a
typo can never silently mean "live".

| Variable | Default | Purpose |
|---|---|---|
| `DEMO_MODE` | `0` | `1` runs every investigation from `fixtures/demo` with no outbound requests. |
| `DATABASE_PATH` | `./data/apodead.db` (`/data/apodead.db` in Docker) | SQLite file: investigations, event log, audit log. |
| `REDIS_URL` | empty | `redis://` or `rediss://` URL. Set it to route lookups through BullMQ; empty or unreachable means the in-process queue. |
| `RATE_LIMIT_PER_MIN` | `60` | API requests per minute per client (1 to 100000). |
| `TRUSTED_PROXY` | `0` | `1` reads the client IP from `X-Forwarded-For` (use only behind a proxy that sets it). |
| `TRUSTED_PROXY_HOPS` | `1` | Number of trusted proxies; the client is the Nth address from the right. |
| `HSTS_INCLUDE_SUBDOMAINS` | `0` | `1` adds `includeSubDomains` to `Strict-Transport-Security` (only if every subdomain is HTTPS). |
| `PUBLIC_HISTORY` | `0` | Investigations are private to the browser that created them (a one-year signed session cookie): the list and every by-id route (page data, events, exports, report, diff, evidence, expand, retry, cancel) answer 404 to anyone else, and callers without a verified cookie see an empty list and cannot start investigations. Investigations created before owners existed are visible only with `PUBLIC_HISTORY=1`. `1` restores the old shared behaviour for a single-user self-host. |
| `SESSION_SECRET` | random per process | At least 16 characters. Signs the `apo_cid` rate-limit cookie. Unset means a random key per process (cookies are re-issued after a restart); set it to keep cookies valid across restarts or several instances. A value shorter than 16 characters is **ignored** and the server logs a warning at startup (`[apodead] WARNING: SESSION_SECRET ... IGNORED`). The cookie gets the `Secure` flag when the request is https, when `TRUSTED_PROXY=1` and `X-Forwarded-Proto` says https, or when `APP_URL` is https. |
| `ENABLE_BGPVIEW` | `0` | `1` switches the deprecated `bgpview` provider back on (see the provider table). |
| `APP_BIND`, `APP_PORT` | `127.0.0.1`, `3000` | docker compose only: interface and port the container port is published on. |
| `ALLOWED_HOSTS` | empty | Comma-separated `Host` values accepted besides loopback, for example `192.168.1.5:3000,osint.example.org`. |
| `APP_URL` | empty | Public URL of this instance; its host is always accepted. |
| `LOCAL_TOOL_TIMEOUT_MS` | per tool | Optional time budget for each local tool run, 10 000 to 1 800 000 ms; replaces the per-tool defaults (subfinder 150 s, others longer). Raise it on a slow machine or a huge domain. |
| `ENABLE_SPIDERFOOT` | `0` | `1` lets the local tools layer run SpiderFoot. Off by default: its keyless passive modules found no hostnames in testing. |
| `ENABLE_LOCAL_BINARIES` | `0` | `1` lets the `localbin` provider run the passive local tools (subfinder, amass, theHarvester, SpiderFoot) that it finds in `TOOLS_BIN_DIR` or on `PATH`. See "Local tools". |
| `TOOLS_BIN_DIR` | `./tools_bin` | Directory the operator drops release binaries into (git- and docker-ignored). Searched before `PATH`. Nothing is ever run from a `github_tools/` checkout. |
| `ACTIVE_MODE_ENABLED` | `0` | Foundation for the future **active mode** ("Verified Scan"), which is separate from passive mode and never changes it. Off by default. `1` additionally requires `ACTIVE_VERIFY_SECRET` (32+ characters, no whitespace, 12+ different characters): the server checks this when it starts (`instrumentation.ts`) and **refuses to start** with a clear message if active mode is requested with an invalid configuration. With active mode off the secret is ignored and, like the rest of the configuration, validated lazily by the first route that reads it. This release only contains the grant, kill-switch and audit foundation: no scan, probe or verification endpoint exists yet. |
| `ACTIVE_KILL_FILE` | `./data/ACTIVE_DISABLED` (`/data/ACTIVE_DISABLED` in Docker) | While this file exists no active grant can be issued and running active work stops within about a second, without a restart. Stop: `touch data/ACTIVE_DISABLED` (Docker: `docker compose exec app touch /data/ACTIVE_DISABLED`); resume: delete it. It must be a file path (not `.`, `..` or a directory); a dangling symlink there also counts as present. |
| `ACTIVE_VERIFY_SECRET`, `ACTIVE_SCANNER_IP`, `ACTIVE_SCANNER_INFO_URL` | empty | Ownership-challenge HMAC key (secret, never logged), the source address of the scanner and its public info page (shown to users for allowlisting). |
| `ACTIVE_AUDIT_ACCEPT_KEYS` | empty | Comma-separated audit-chain key ids (8 hex characters, printed at every start as `audit chain key id`) and/or `none` that the integrity check accepts besides the current key. Ids only, never secrets. Needed once after you change `ACTIVE_VERIFY_SECRET` (list the id of the retired secret; the first start with the new secret appends a `key_rotated` row) or when rows were written before a secret was set (`none`). With the default (empty) any row under another key id, or unkeyed rows, makes the check fail. When active mode is on, this check runs at server start and a failure **stops the whole server, passive mode included** (start with `ACTIVE_MODE_ENABLED=0`, or `touch` the kill file, to investigate). |
| `ACTIVE_MAX_CONCURRENT_SCANS`, `ACTIVE_MAX_HOSTS`, `ACTIVE_MAX_IPS`, `ACTIVE_MAX_PORTS_PER_IP` | `2`, `25`, `10`, `1000` | Caps for active scans (ceilings 16, 500, 100, 1000: the code never accepts more). |
| `GITHUB_TOKEN` | empty | Raises GitHub code-search limits. |
| `URLSCAN_API_KEY` | empty | urlscan.io key (higher limits). |
| `OTX_API_KEY` | empty | AlienVault OTX key. |
| `CERTSPOTTER_API_KEY` | empty | Cert Spotter key. |
| `SHODAN_API_KEY` | empty | Reserved. InternetDB is keyless and does not use it. |

Keys are read on the server only. They never reach the browser, the event stream, exports or logs (`/api/providers` reports
`keyConfigured: true|false`, nothing else).

## How it works

```mermaid
flowchart LR
  UI["Browser<br/>Landing, scope gate, Sigma graph"] -- "POST /api/investigations" --> API
  subgraph Server["Next.js server (Node)"]
    MW["middleware<br/>CSP nonce, host guard, CSRF, rate limit"] --> API["API routes"]
    API --> SVC["Engine service<br/>scope audit, run lifecycle"]
    SVC --> EXP["Wave expander<br/>depth, node and budget limits"]
    EXP --> Q["Queue<br/>in-process or BullMQ"]
    Q --> PROV["Providers (12)<br/>ctx.http only"]
    PROV --> SAFE["safeFetch<br/>allowlist, SSRF, rate limit, cache, breaker"]
    EXP --> MERGE["Graph merge<br/>dedupe, confidence, shared infra"]
    MERGE --> LOG["Event log"]
    LOG --> DB[("SQLite<br/>events, audit, snapshots")]
  end
  SAFE --> EXT[("Public datasets")]
  LOG -- "SSE /events" --> UI
```

Data flow of one run: **provider** yields typed outputs (entities, relationships, evidence) -> **merge** deduplicates by stable
node/edge keys, combines confidence and records evidence -> the engine appends **events** (`node.added`, `edge.updated`,
`provider.progress`, `wave.finished`, ...) with a gapless sequence number -> events are persisted and pushed over **SSE**
(`Last-Event-ID` resumes) -> the client **store** (zustand) applies them in rAF-coalesced batches -> the **Sigma/graphology**
view updates incrementally, with a web worker for the force layout. The timeline replays the same event log.

Other pieces worth knowing:

- Providers never call `fetch`; they receive `ctx.http`, a client with allowlist, SSRF checks, per-provider rate limit, response
  cache and circuit breaker. ESLint enforces this in `src/server/providers`.
- Findings (`observations`) are derived from the finished graph: expiring or expired certificates, dangling CNAMEs, wildcard
  certificates, shared infrastructure.
- Exports: JSON, CSV (nodes, edges), GraphML, PNG and SVG snapshots, Markdown and HTML reports (no scripts), and a diff between
  two runs of the same seed.

## Local tools

With `ENABLE_LOCAL_BINARIES=1` the `localbin` provider runs passive local tools for **domain** seeds. Each tool is described by a
manifest (`src/server/providers/localtools/manifest.ts`): a fixed argv template, a whitelist of allowed flags that is re-checked
before every spawn, a timeout, an output cap, a risk level and an output parser. The app uses `spawn` with argument arrays (no
shell), a minimal child environment, the resolved absolute path, an isolated throw-away home directory for tools that write
config or a database, and it kills the whole process tree on timeout, cancel or output cap (on Windows a venv `python.exe`
starts the real interpreter as a child). The tools run at the same time (Amass additionally queues on its engine lock), each with its own
timeout, and the provider asks the engine for a 360 s lookup deadline (default 120 s) so a slow tool no longer turns the whole
card into "Failed". Partial results are kept when a tool hits its limit; the provider is Failed only if every tool that ran
failed. Each tool contributes at most 150 hostnames per run so a chatty one cannot starve the
rest. Click the **Local tools** card in the provider rail to expand a per-tool list (waiting, running, done, failed, skipped,
found count, duration, duplicateRatio or "mostly redundant", and the reason for skipped or failed tools). If no tool is available the provider card says why in its Skipped line (for example "local tools are off" or "no local
tool was found in the tools directory ... or on PATH").

| Tool | Fixed argv (domain D is the only free value) | Notes |
|---|---|---|
| subfinder v2.17.0 | `-d D -silent -oJ -nc -duc -timeout 30 -max-time 2` | Passive sources only, JSONL with the reporting source. Never `-active`/`-nW` (that resolves names). |
| Amass v5.1.3 | `enum -passive -d D -silent -nocolor -timeout 2`, then `subs -names -d D -nocolor` | See "Amass" below. |
| theHarvester 5.0.0 | `<venv python> -m theHarvester -d D -b hackertarget,rapiddns,subdomaincenter,thc,commoncrawl,arquivo -l 200` | Only the "Hosts found" section is read; e-mail, people, IP and URL results are discarded and never stored. No DNS resolve or brute force, no screenshots, no takeover or vhost checks. Sources already covered by built-in providers (crt.sh, Cert Spotter, OTX, urlscan, Wayback) are left out on purpose. Runs only from `venvs/theharvester` in the tools directory. Takes about two minutes. |
| SpiderFoot 4.0.0 | `<venv python> sf.py -s D -m sfp_threatminer,sfp_mnemonic -o json -q` | Medium risk: only a fixed module list (keyless, "Passive" use case in their own metadata) is loaded, but passivity rests on that list. Runs only from `venvs/spiderfoot` in the tools directory (a copy of the sources plus a Python 3.11 venv: its pinned requirements do not build on 3.14), never from `PATH`. Its JSON output is not always a valid array, so it is parsed event by event. |

**What may run.** Only files inside `TOOLS_BIN_DIR` (default `./tools_bin`) and, for subfinder and Amass, `PATH`. Nothing is ever
executed from a `github_tools/` checkout: the setup script builds or installs copies into `tools_bin/`, and the provider refuses
any path with a `github_tools` component. The Python tools run only through the manifest's fixed launcher (the venv interpreter
plus a fixed module, or a fixed script inside `tools_bin/venvs/...`).

**Amass.** Amass v5 is a client/server tool: `enum` talks to `amass_engine` (found next to `amass`) on `127.0.0.1:4000` and keeps
its results in the engine database. The provider starts the engine on demand with an isolated temporary config directory, waits
until the port answers, runs `enum -silent` (no progress bar on stdout) and polls the stored names with `amass subs -names` every 15 s (the engine keeps enumerating long after the names stop changing, so the run ends when `enum` exits, when the name list was unchanged for 60 s, or at the time budget; a probe on python.org had 58 names after 76 s and `enum` still busy after 400 s), and always
stops the engine and deletes the directory afterwards (also on timeout, cancel or crash). Runs are serialized. *Security note:* the
engine hard-codes `:4000`, which on Windows listens on all interfaces (the source has no bind or port option), and its API has no
authentication. While a run is active (typically a few minutes) any machine that can reach port 4000 could talk to it, so use a
firewall rule or run local tools only on a trusted network. If something else already listens on port 4000 the provider refuses to
start the engine and never touches that process. Passive is the default mode in v5 (`-passive` is accepted and does nothing).
*Does passive Amass resolve names?* Yes: its DNS plugin queries the discovered names (A, AAAA, CNAME, NS, MX, TXT, SRV ...) through
its resolver list, so the target name servers can see recursive queries, and its data sources (crt.sh, search engines, APIs) are
contacted like with any other source. According to its source, `-active` (zone transfers, certificate grabs, HTTP probes) and
`-brute` are what would contact the target hosts directly; both stay forbidden in our manifest. This is the one difference from
"no request ever reaches the target's own infrastructure"; it was read from the source, not verified with a packet capture. The
engine log-file option is unusable on Windows (upstream puts colons in the file name), so its log is discarded.

Flags were verified against the tools' own source (subfinder `pkg/runner/options.go`, Amass `internal/enum/cli.go` and
`engine/api/server/server.go`, theHarvester `theHarvester/__main__.py` and `lib/source_catalog.py`, SpiderFoot `sf.py` and module
metadata), and each tool was run once on Windows with its fixed argv.

**Redundancy.** Several tools overlap with the HTTP providers and with each other. After a run the drawer of the investigated
node lists, per tool, "N hostname(s) returned, M already known (duplicateRatio r)", plus "mostly redundant" when at least 90% were
already known, so a tool that adds nothing is easy to spot. Merging itself is done by node key, so duplicates never create nodes.

### Windows setup (no administrator rights)

```powershell
# 1. Go (for subfinder and Amass): https://go.dev/dl/  (on PATH, or C:\Program Files\Go\bin is used)
# 2. Python 3.14 and 3.11 available through the `py` launcher (`py -0` lists them)
# 3. Build / install everything into .\tools_bin (git- and docker-ignored):
powershell -ExecutionPolicy Bypass -File scripts\setup-local-tools.ps1                           # all tools
powershell -ExecutionPolicy Bypass -File scripts\setup-local-tools.ps1 -Tools subfinder,amass    # a subset; -Force rebuilds
# 4. Run the app with the tools switched on
$env:ENABLE_LOCAL_BINARIES = "1"; npm run start
```

The script builds `tools_bin\subfinder.exe`, `amass.exe` and `amass_engine.exe` from the sources in `github_tools\` (so they match
the checked-out tag or commit), creates `tools_bin\venvs\theharvester` (Python 3.14, a non-editable `pip install` of the
checkout, which brings its pinned requirements) and `tools_bin\venvs\spiderfoot` (Python 3.11, a copy of the sources plus its
`requirements.txt`). It downloads nothing except Go modules and PyPI packages. To check the result against the real tools through
the app provider and engine code (no UI): `LIVE_LOCAL_TOOLS=1 LIVE_LOCAL_DOMAIN=example.com npx vitest run
src/server/providers/localtools/live.test.ts` (needs outbound HTTPS; takes several minutes).

**Installing with Docker.** `docker compose build --build-arg INSTALL_LOCAL_TOOLS=1` (default `0`) compiles subfinder and Amass
(with its engine) at the pinned tags and installs theHarvester into `venvs/theharvester` at a pinned commit; they still run only
when `ENABLE_LOCAL_BINARIES=1`. SpiderFoot is not installed in the image. The image build was not run here.

## Providers

All twelve are registered in `src/server/providers/registry.ts` (`bgpview` shows as disabled unless `ENABLE_BGPVIEW=1`). TTL is the response-cache lifetime; limits are enforced
client-side per process. Always check the current terms of a service before heavy use.

| id | Source | Seed / entity types | Auth | Rate limit (client side) | TTL | Attribution and terms |
|---|---|---|---|---|---|---|
| `doh` | Cloudflare DoH, fallback Google Public DNS | domain, subdomain, nameserver, mail server | none | 20 / 10 s, burst 5 | 5 min | Public resolvers; keep volumes modest. |
| `crtsh` | crt.sh (Sectigo) certificate transparency | domain | none | 1 / 5 s | 60 min | Free public service with no SLA; responses can be slow or large. |
| `certspotter` | SSLMate Cert Spotter | domain | optional `CERTSPOTTER_API_KEY` | 100 / h, burst 5 | 60 min | Free tier is rate limited; see the provider's terms. |
| `rdap` | IANA RDAP bootstrap and registries | domain, IP, ASN | none | 30 / min, burst 5 | 6 h | Registration data is public but registries set their own acceptable-use terms. |
| `ripestat` | RIPEstat (RIPE NCC) | IP, netblock, ASN | none | 5 / s, burst 8 | 60 min | RIPE NCC data-service terms; credit the source. |
| `bgpview` | BGPView | IP, ASN | none | 1 / s, burst 3 | 6 h | **Deprecated, off by default** (`ENABLE_BGPVIEW=1` to enable). `api.bgpview.io` no longer resolves, so every lookup failed; RIPEstat carries ASN attribution. Reported as "disabled" in the provider rail. |
| `internetdb` | Shodan InternetDB | IP | none | 1 / s, burst 3 | 6 h | Free, non-commercial use; credit Shodan. |
| `urlscan` | urlscan.io search | domain | optional `URLSCAN_API_KEY` | 30 / min, burst 5 | 6 h | Search API only; submitted scans of third parties are never created. |
| `otx` | AlienVault OTX | domain, subdomain, IP | optional `OTX_API_KEY` | 30 / min, burst 5 | 6 h | OTX terms of use; credit AlienVault. |
| `wayback` | Internet Archive CDX API | domain | none | 15 / min, burst 3 | 24 h | Archive terms; person-section URLs are filtered out. Archived page URLs are not one node each: static assets and catalog/product/content paths are dropped, at most 10 infrastructure-relevant URLs (login, admin, API, docs, ...) become `url` nodes, and the rest is summarised on the domain node (`archivedUrlCount`, a sample, and evidence records shown in the drawer). |
| `github` | GitHub public code search | domain, organization | optional `GITHUB_TOKEN` | 10 / min, burst 3 | 12 h | GitHub API terms; only public repositories, code is never stored. |
| `localbin` | local passive tools (subfinder, amass, theHarvester, SpiderFoot) | domain | none (`ENABLE_LOCAL_BINARIES=1`) | 1 / 30 s | none | Runs tools you installed; they make their own passive queries. See "Local tools". |

### Adding a provider

1. **Implement the contract** in `src/server/providers/<id>.ts` (copy a small one such as `internetdb.ts`). A provider is an object
   implementing `Provider` from `src/server/providers/types.ts`: `id`, `label`, `attribution`, exact `allowedHosts`,
   `rateLimit`, `ttlMs`, optional `keyEnv` / `keyRequired`, `supports(nodeType)` and `run(entity, ctx)`, an
   `AsyncIterable<ProviderOutput>` that yields partial results as they arrive.
2. **Use `ctx.http` only** (never `fetch`, `http`, `net`, `child_process`; ESLint fails the build). Parse every response with zod
   through the helpers in `src/server/providers/shared.ts` (`getJson`, `OutputBuilder`, host/IP/CIDR/ASN normalizers,
   address policy). Never log or return key values. Treat all remote text as untrusted.
3. **Register it** in `src/server/providers/registry.ts`. `registry.test.ts` pins the provider count, the key-bearing providers
   and the public listing shape, so update those expectations deliberately.
4. **Add fixtures.** Offline test data goes in `src/server/providers/__fixtures__/<id>/`; demo data is generated by
   `scripts/gen-demo-fixtures.ts` into `fixtures/demo/<id>/<type>__<value>.json` (run
   `node --experimental-strip-types scripts/gen-demo-fixtures.ts`; it is deterministic).
5. **Test it** in `<id>.test.ts`: happy path from fixtures, malformed and oversized bodies, a response that tries to point
   the provider at a non-allowlisted host, abort handling, and "no key value ever appears in output". The suite must stay
   offline and deterministic. `shared.test.ts` also scans provider sources, so no provider may import a sibling provider.
6. **UI label.** Add the display name to `PROVIDER_LABELS` in `src/components/rail/format.ts`.
7. **Document it** in the table above, including its terms of use.

## Security model

- **Scope gate and audit log.** Creation needs a valid `scope` object; the declaration is persisted to `audit_log` before the first
  event. Rejected seeds, malformed bodies and refused commands (expand, retry, cancel) are audited too.
- **SSRF.** Every outbound request goes through `safeFetch`: GET only, HTTPS only, exact-host allowlist per provider, DNS answers checked
  against private, loopback, link-local and reserved ranges, manual redirects (at most 3) re-validated on every hop, bounded body sizes and timeouts.
  Known gap: the validated IP is not pinned to the connection (see limitations).
- **CSP with a per-request nonce.** `src/middleware.ts` generates a fresh nonce for each document: `script-src 'self' 'nonce-...'
  'strict-dynamic'`, no `unsafe-eval`, `object-src 'none'`, `frame-ancestors 'none'`. Styles are nonce-based too (inline style
  attributes are allowed for framework positioning). Verified by the e2e suite in a real browser with `securitypolicyviolation`
  collection. The client opts zod out of its JIT (`src/instrumentation-client.ts`) because the JIT probe would otherwise be
  reported as an `unsafe-eval` violation.
- **CSRF and host guard.** Mutating requests need `Content-Type: application/json` (415 otherwise) and a same-origin `Origin`
  when one is sent (403 otherwise). Unknown `Host` headers get `421` (DNS-rebinding guard; see `ALLOWED_HOSTS` / `APP_URL`).
- **Rate limiting.** Per minute window. Behind a trusted proxy (`TRUSTED_PROXY=1`) the key is the client IP from
  `X-Forwarded-For`. Otherwise the key is a signed `apo_cid` session cookie (HMAC, see `SESSION_SECRET`): a client cannot mint
  or rotate identities, issuing cookies is itself rate limited for the whole process, and every caller without a valid cookie
  (scripts that never loaded a page, forged or stale cookies) shares one anonymous bucket of three times the per-client limit and
  30 create attempts per minute. A flood of anonymous or forged requests therefore cannot spend the budget of cookie holders.
  Scripts should `GET /` once and send the cookie back to get their own bucket. Starting investigations has a separate budget of
  5 per minute per client that only ACCEPTED creations use, so refused seeds and typos never lock a user out.
  The middleware verifies the cookie and forwards the result to the routes in an internal `x-apo-client` header (the client's
  own copy of that header is dropped); the stream cap, the create budget and the audit `client_id` use only that value, never
  the raw cookie.
- **Connection hygiene.** The app sets no socket-level timeouts (Next.js does not expose them); Node's defaults leave a
  client that trickles a request body open for up to five minutes. Run it behind a reverse proxy with header and body timeouts
  and a connection limit (nginx `client_header_timeout`, `client_body_timeout`, `limit_conn`; Caddy and Traefik have
  equivalents). Event streams are capped at 20 per verified client (all anonymous callers together count as one client) and
  200 per process, and a stream whose client stops reading for
  30 seconds is errored and its socket destroyed.
- **Co-tenants of shared infrastructure.** Reverse-IP and passive-DNS answers ("domains seen on this address") on CDN or cloud
  addresses describe strangers, not the target. They are dropped at ingest unless the host is at or below a host you chose
  (the seed, or a node you expanded), or inside the seed's registrable domain, or the graph already holds it from forward
  evidence (DNS, certificates). Registrable domains use a bundled subset of the public suffix list (country-code second levels
  such as `com.pl`, `co.id`, `gov.br`, plus multi-tenant platform suffixes such as `github.io`, `vercel.app`, `herokuapp.com`,
  `pages.dev`, `amazonaws.com`, `cloudfront.net`): a seed on a platform suffix owns only its own host, and a seed that is itself
  a public suffix owns nothing. An IP is treated as shared infrastructure when any signal says so (an InternetDB `cdn` or `cloud`
  tag, a known CDN or cloud ASN or holder); one that was looked up but could not be attributed to any ASN is tagged
  `asn-unknown` (fail closed: it is not expanded and hosts found only through it are not trusted, but the UI does not claim it
  is shared). Only hosts can be tenants: technologies and other facts about an address stay visible. Reports list unconfirmed
  tenant hosts apart and do not count them as assets. For an IP, CIDR, ASN or organization seed this means reverse-lookup hostnames only appear when another
  source confirms them.
- **Redaction.** Secrets are stripped from errors, logs, evidence snippets, evidence API URLs and labels before they are emitted,
  exported or persisted (`src/server/core/redact.ts`, applied by the engine to every provider chunk). Keys never leave the
  server. Mid-line `Key: value` pairs inside free text are not detected (see limitations).
- **Indexing.** Every response carries `X-Robots-Tag: noindex, nofollow` (static assets too) and `/robots.txt` disallows all.
- **Limits per investigation.** At most 50 expansions per investigation (counted from the audit log); a repeat of the same expand
  within 30 seconds is coalesced into the first, and audit rows for refused creates are throttled.
- **Output safety.** Exports escape CSV formula injection, the HTML report contains no script and is itself CSP-locked, and SVG
  exports escape node labels.

## Testing

| Layer | Command | Notes |
|---|---|---|
| Types / lint | `npm run typecheck`, `npm run lint` | whole repo, including the e2e specs |
| Unit and component | `npm test` | Vitest, 111 files and 3,034 tests (one live local-tool check is skipped unless `LIVE_LOCAL_TOOLS=1`). Server logic runs in node; component tests opt into jsdom per file (`// @vitest-environment jsdom`, `import "@/test-utils/dom"`). Fully offline. |
| End to end | `npm run test:e2e` | Playwright with Chromium against the **production build** in demo mode (the config builds and starts it on port 3100; set `E2E_PORT` to change). Needs `npx playwright install chromium` once. Covers the landing and scope gate, a full demo investigation, drawer, palette, timeline, exports, diff, axe accessibility scans, reduced motion, CSP and console cleanliness, security headers, and performance. |
| Screenshots | `E2E_SCREENSHOTS=1 npx playwright test screenshots` | Rewrites `docs/screenshots`. |
| Performance | `npx playwright test perf` | Landing FCP/LCP/CLS and a 5,000-node graph (see below). `PERF_HEADED=1` uses the machine GPU. Output: `test-results/perf.json`. |
| Dependencies | `npm run audit:deps` | `npm audit --audit-level=high`. |

Headless Chromium has no GPU, so the e2e suite uses software WebGL (SwiftShader) flags; see `playwright.config.ts`.

### Performance (measured, Windows 11, Chromium 156, production build)

| Metric | Result | Target |
|---|---|---|
| Landing FCP / LCP (median of 3, headless) | 160 ms / 344 ms | FMP under 1.5 s |
| Landing CLS | 0.003 | none |
| 5k-node graph, hover sweep, GPU (AMD Radeon, 144 Hz display), layout settled | 144 fps | 60 fps |
| 5k-node graph, pan / zoom, GPU, layout settled | 76 / 77 fps average, about 6 to 8 percent of frames above 33 ms | 60 fps |
| 5k-node graph while the force layout runs, GPU | idle 82, hover 48, pan 51, zoom 26 fps | 60 fps |
| 5k-node graph, headless software WebGL (SwiftShader), settled | hover 60, pan 9, zoom 5 fps | not representative |
| Load of the 5k snapshot to first graph render | 1.2 s headless, 4.2 s headed (includes the browser window) | n/a |

Honest reading: hover and idle meet 60 fps at 5k nodes on a real GPU, and pan or zoom average above 60 fps but with
occasional slow frames, and zoom dips while the layout is still iterating. The target is not met in every phase. Raw numbers:
[`docs/perf-results.json`](docs/perf-results.json).

## Project layout and team parts

The codebase was built in parts with strict ownership; the mapping is useful when looking for something:

| Part | Folder |
|---|---|
| Security core, HTTP resilience | `src/server/core`, `src/server/resilience` |
| Providers | `src/server/providers` |
| Graph model, merge, observations, demo data | `src/server/graph`, `src/shared/graph`, `scripts`, `fixtures` |
| Engine, queue, DB, API, SSE | `src/server/engine`, `src/server/db`, `src/app/api` |
| Design system, landing, scope gate, shell | `src/components/{ui,brand,landing,attribution}`, `src/app`, `src/styles` |
| Graph view | `src/components/graph`, `src/components/investigation`, `src/lib/stores`, `src/lib/sse` |
| Rail, drawer, timeline, palette | `src/components/{rail,drawer,timeline,palette}` |
| Export, report, diff, security headers | `src/server/export`, `src/server/security`, `src/middleware.ts`, `src/components/{export,diff}` |

Each source file starts with an `@part` provenance header; keep it and append `| integrated: <name>` when you change a file
materially. Frozen contracts (`src/server/core/types.ts`, `src/server/core/http.ts`, `src/server/providers/types.ts`,
`src/lib/stores/graph-store.types.ts`, `src/styles/tokens.css`) change only through `.team/contract-requests.md`.
Team notes, reviews and handoffs live in `.team/`.

## People page

`/people` (linked from the landing page and the investigation top bar) is a placeholder: a "Coming soon: self-check" panel for a
planned privacy self-check in which a person verifies only their own identifiers after ownership confirmation. It has no inputs,
no API route and makes no provider calls. Person-lookup tools are out of scope for the infrastructure scanner; a local
`github_tools/` folder (third-party checkouts) is git- and docker-ignored and never executed by the app.

## Known limitations

Verified or carried from the review notes; items marked (unverified) were never exercised.

- The local tools were run on Windows only. Amass v5 results are read through `amass subs`; v4 prints names differently. The Docker
  build of the tools was not run. The Amass engine listens on all interfaces while a run is active (see "Local tools").
- No connection pinning: the IP validated by the SSRF check is not pinned to the socket, so a DNS answer that changes between
  validation and connect is a residual TOCTOU risk.
- Responses above 2 MiB are never cached (large crt.sh answers are refetched) and are not schema-validated before use.
- Secret redaction does not catch a mid-line `Key: value` inside free text.
- The Wayback sanitizer drops person-section URLs, but a bare root slug such as `/jane-doe` cannot be told apart from a product
  page and is a documented residual risk. Organization-name heuristics have edge cases (`Acme Co` is refused as a person name).
- Organization names with an obvious organization word (bank, group, holding, telecom, airlines, insurance, university, capital, in
  English, Danish, German, Lithuanian, Ukrainian, Russian and others) or a registry suffix (A/S, ApS, UAB, ТОВ, ООО, GmbH ...) are
  accepted without the `org:` prefix. An organization seed only runs the GitHub provider (repositories and the domains they
  reference); registry and routing data need a domain, IP or ASN seed, and the landing page says so.
- The person-name check is a heuristic, not an identity check. It can be bypassed (`Jane Doe LLC` and `org:Jane Doe Foundation`
  are taken at face value because a legal suffix or business word is treated as proof of a company; closing that without
  refusing real founder-named companies would need a name dictionary) and it refuses some legitimate two-word names after
  `org:` that contain no business word (add `AG`/`Inc`, or enter the domain). `Procter & Gamble Co` and well-known names such as
  `org:Deutsche Telekom`, `org:Red Hat` are accepted.
- `redact()` covers evidence snippets, evidence API URLs, labels and error text, not string values inside node or edge `attrs`
  (providers never put keys there; defence in depth only).
- One screenshot of the investigation page about a second after load showed an empty-state overlay and "0 nodes" in the rail while
  the graph was already drawn (the next look was correct). Not reproduced; unverified on a real GPU.
- A repeat expand of the same node within 30 seconds of a successful one answers 202 without running again (coalesced); a failed
  or cancelled attempt can be retried at once.
- Docker image build, compose publishing and the Redis/BullMQ path are unverified here (no daemon), and `amass enum -passive`
  may not exist on amass v4 and later.
- `provider.finished.fromCache` is always `false`.
- The event stream omits `lastSeen`-only updates, so a replayed `lastSeen` can lag the snapshot.
- Sigma hover enter/leave touches every node and edge (it is one partial refresh per frame); at 5,000 nodes pan and zoom
  dip below 60 fps in places (numbers above). WebGL reports a harmless `GL_INVALID_OPERATION ... missing fragment shader
  outputs` warning from one program; its origin was not traced.
- Accessing the container by LAN IP or hostname returns `421` until `ALLOWED_HOSTS` / `APP_URL` is set.
- Without a trusted proxy the rate limit cannot tell machines apart: a client can still collect signed cookies up to the
  process-wide issuance budget (five times the per-client limit per minute), which bounds but does not remove load from one
  host. Cookie secrets and counters are per process.
- Slow-header and slow-body connections are not cut off by the app itself (use a reverse proxy; see Security model).
- The 5,000-node graph does not hold 60 fps while the layout runs, and its first render blocks the main thread for about three
  seconds (measured in the runtime QA); not addressed.
- Not verified in the runtime QA: Docker build and run, the Redis queue path, a real screen reader, forced-colors visuals,
  Firefox and Safari, the dev server, and the `localbin` argv against real binaries.
- The Docker image and compose file were reviewed and validated with `docker compose config`, but the daemon was not running
  during integration, so `docker compose up`, the container health check and the Redis queue path were not exercised
  (unverified). The same standalone build was run directly with Node and persisted data across restarts.
- `npm audit` reports a high advisory for the PostCSS copy bundled inside `next` and a moderate one for esbuild inside
  `drizzle-kit`. Both are build-time tools that never process untrusted input here; the fixes need breaking major upgrades,
  so CI reports the step without failing it.
- Only Chromium was tested. Firefox and Safari were not.

## Contributing

1. `npm ci`, then `npx playwright install chromium`.
2. Keep the gates green: `npm run typecheck && npm run lint && npm test && npm run test:e2e`.
3. No secrets in the repo, no network calls from tests, no new outbound host without adding it to a provider allowlist and the
   provider table.
4. Keep the passive-only and no-individuals rules intact; they are product requirements, not defaults.

## License

[MIT](LICENSE).
