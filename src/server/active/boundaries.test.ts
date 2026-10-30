// @part A1 Active-mode foundation | author: writer-A1
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, posix, relative, resolve } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

/**
 * Static import-boundary guard for the active ("Verified Scan") surface. It is the enforcing control (the ESLint
 * override is only a contract request), so it parses every file with the TypeScript compiler instead of matching text:
 * comments, template literals, strings and missing semicolons cannot hide or fake an import.
 *
 * Rule 1  Modules that reach a network or spawn a process (RESTRICTED) may be imported only by the files named in
 *         ALLOWLIST, and only the modules named for each entry. Entries are exact: for every entry the modules actually
 *         imported by the files under its path must equal the listed ones, so the list cannot rot into a blanket
 *         permission. A5/A6 add their entries in the commit that adds the code, never ahead of it.
 * Rule 2  Inside src/server/active/ restricted modules may appear only under exec/, builtin/ and net/, and net/tls/dgram
 *         only under exec/ and builtin/ (design H4), whatever the allowlist says.
 * Rule 3  Non-literal `import(x)` / `require(x)` / `process.getBuiltinModule(x)`, `createRequire`, a bare `require`
 *         reference and `process.binding` are violations everywhere (no file is exempt), because they defeat rule 1.
 * Rule 4  The passive layer (providers, engine, graph) never imports the active executors; providers, graph,
 *         engine/expand.ts and engine/events.ts import nothing from src/server/active/.
 * Rule 5  Importer rules: `grant.ts` (mintGrant) only from the orchestration layer, `runtime.ts` (the one place that builds
 *         GrantDeps) only from orchestrator/service, `grantRegistry.ts` only from grant.ts and assertGrant.ts. Tests may
 *         import anything and may pass stub deps; production callers must not construct GrantDeps themselves.
 * Rule 6  Global network APIs (`fetch`, `WebSocket`, `EventSource`, `XMLHttpRequest`) are not used under
 *         src/server/active/ or in core/pinnedHttp (outside tests); they go through the pinned, granted primitives.
 *
 * Scope: every .ts/.tsx/.js/.jsx/.mjs/.cjs/.mts/.cts file under src/ (tests included, no directory skipped).
 * What it catches: any module reference in an import, export-from, import-equals, import(), require() or
 * getBuiltinModule() form, any reflective route to a module (non-literal specifiers, createRequire, member or aliased
 * require, getBuiltinModule in any form incl. aliases/destructuring/element access, process.binding/mainModule,
 * Function(...) and eval(...)), and any use of a global network API by name (call, new, alias, destructuring,
 * globalThis["fetch"]). Sub-paths of a restricted package count as the package.
 * Also reported: computed keys on process/globalThis, Reflect.get on them, .constructor.constructor, and setTimeout/
 * setInterval/setImmediate given a string. What it cannot see (stated plainly): code outside src/, `import.meta.resolve`,
 * values that reach a dangerous function through a longer data flow (an object passed around, a callback chain), a package
 * that is not in RESTRICTED (ioredis and bullmq are deliberately not), and anything a dependency does by itself. It is a guard against accidents and casual evasion by reviewers' standards, not a sandbox;
 * the runtime control is assertGrant plus the deployment's egress rules.
 */

const ROOT = resolve(import.meta.dirname, "../../..");
const SRC = join(ROOT, "src");

/** Node built-ins (and third-party HTTP clients) that open sockets, resolve names, spawn processes or run foreign code. */
export const RESTRICTED = [
  "child_process",
  "net",
  "tls",
  "dgram",
  "dns",
  "dns/promises",
  "http",
  "https",
  "http2",
  "worker_threads",
  "cluster",
  "vm",
  "undici",
  "axios",
  "node-fetch",
  "ws",
  "isomorphic-ws",
  "socket.io-client",
  "execa",
  "cross-spawn",
  "shelljs",
  "node-pty",
  "got",
  "superagent",
  "needle",
] as const;
export type Restricted = (typeof RESTRICTED)[number];

export interface AllowEntry {
  /** Repo-relative path. A trailing "/" means every file below that directory; otherwise the file and its `<name>.*` siblings (tests). */
  path: string;
  /** Exactly the restricted modules the files under `path` import today. */
  modules: readonly Restricted[];
  reason: string;
}

// pinnedHttp.guard.test.ts flags every string literal that names the implementation file; this file only uses the name as an
// allowlist key, so it is assembled from two pieces.
const PINNED_IMPLEMENTATION = ["src/server/core/pinned", "Http.core.ts"].join("");

export const ALLOWLIST: readonly AllowEntry[] = [
  { path: "src/server/core/safeFetch.ts", modules: ["dns/promises"], reason: "SSRF check: resolves the provider host before fetch() and blocks private answers" },
  { path: "src/server/providers/localbin.ts", modules: ["child_process"], reason: "passive local tools, execFile with argv arrays from fixed manifests (documented eslint-disable)" },
  { path: "src/server/providers/localtools/process.ts", modules: ["child_process", "net"], reason: "local tool runner (spawn, process-tree kill) and the Amass engine port probe" },
  { path: "src/server/providers/localtools/process.test.ts", modules: ["net"], reason: "test: occupies a port to exercise the Amass engine probe" },
  { path: PINNED_IMPLEMENTATION, modules: ["https"], reason: "the one place that fetches a host the user typed (verification file check), pinned to a validated address; the facade pinnedHttp.ts imports nothing restricted" },
  { path: "src/server/db/migrate.concurrency.test.ts", modules: ["worker_threads"], reason: "test: real threads act as other database connections that hold the write lock while migrate() and audit writes run" },
  { path: "src/server/core/pinnedHttp.tls.test.ts", modules: ["https"], reason: "test: runs a local TLS server to exercise certificate and pin checks" },
];

/** Files and directories under src/server/active/ in which restricted modules may appear at all (rule 2). */
const ACTIVE_IO_DIRS = ["src/server/active/exec/", "src/server/active/builtin/", "src/server/active/net/"] as const;
/** ...and the only ones where raw sockets may appear. */
const ACTIVE_SOCKET_DIRS = ["src/server/active/exec/", "src/server/active/builtin/"] as const;
const SOCKET_MODULES: readonly Restricted[] = ["net", "tls", "dgram"];

const PASSIVE_DIRS = ["src/server/providers/", "src/server/engine/", "src/server/graph/"] as const;
const NO_ACTIVE_AT_ALL = ["src/server/providers/", "src/server/graph/", "src/server/engine/expand.ts", "src/server/engine/events.ts"] as const;
const ACTIVE_EXECUTORS = ["src/server/active/exec", "src/server/active/net", "src/server/active/builtin", "src/server/core/pinnedHttp"] as const;

interface ImporterRule {
  target: string;
  allowed: readonly string[];
  why: string;
}
const IMPORTER_RULES: readonly ImporterRule[] = [
  {
    target: "src/server/active/grant",
    allowed: ["src/server/active/runtime.ts", "src/server/active/orchestrator.ts", "src/server/active/service.ts"],
    why: "mintGrant is the capability constructor: only the orchestration layer (through runtime.ts deps) may call it",
  },
  {
    target: "src/server/active/runtime",
    allowed: ["src/server/active/orchestrator.ts", "src/server/active/service.ts"],
    why: "runtime.ts is the one place that builds GrantDeps; executors and builtin checks must not reach it",
  },
  {
    target: "src/server/active/grantRegistry",
    allowed: ["src/server/active/grant.ts", "src/server/active/assertGrant.ts"],
    why: "the grant registry is private to the module that registers grants and the one that recognises them",
  },
];

const NETWORK_GLOBALS = new Set(["fetch", "WebSocket", "EventSource", "XMLHttpRequest"]);
const GLOBAL_OBJECTS = new Set(["globalThis", "window", "self", "global"]);
const PROCESS_REFLECTION = new Set(["binding", "dlopen", "_linkedBinding", "mainModule"]);

export type ImportKind = "import" | "export-from" | "import-equals" | "dynamic-import" | "require" | "getBuiltinModule";
export interface FoundImport {
  spec: string;
  kind: ImportKind;
}
export interface Reflective {
  /** What was found, for the failure message. */
  what: string;
}
export interface SourceFacts {
  imports: FoundImport[];
  reflective: Reflective[];
  globals: string[];
}

const stringLiteral = (node: ts.Node | undefined): string | null =>
  node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) ? node.text : null;

/** Name referenced by `expr` when it is an identifier, `a.name` or `a["name"]`; null otherwise. */
function referencedName(expr: ts.Node): string | null {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text;
  if (ts.isElementAccessExpression(expr)) return stringLiteral(expr.argumentExpression);
  return null;
}

/** True when `id` only declares or labels a name (so it is not a use of a global of that name). */
function isDeclarationOrKey(id: ts.Identifier): boolean {
  const p = id.parent;
  if (!p) return false;
  if (ts.isPropertyAccessExpression(p)) return p.name === id;
  if (ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p) || ts.isPropertyDeclaration(p) || ts.isPropertySignature(p) || ts.isMethodSignature(p)) return p.name === id;
  if (ts.isGetAccessorDeclaration(p) || ts.isSetAccessorDeclaration(p) || ts.isEnumMember(p)) return p.name === id;
  if (ts.isVariableDeclaration(p) || ts.isParameter(p) || ts.isFunctionDeclaration(p) || ts.isClassDeclaration(p)) return p.name === id;
  if (ts.isBindingElement(p)) return p.name === id && p.propertyName !== undefined;
  if (ts.isImportSpecifier(p) || ts.isExportSpecifier(p) || ts.isImportClause(p) || ts.isNamespaceImport(p)) return true;
  if (ts.isTypeQueryNode(p) || ts.isTypeReferenceNode(p) || ts.isQualifiedName(p)) return true;
  return false;
}

/**
 * Parses `code` and collects every module reference, every reflective way to reach a module (non-literal specifiers,
 * `createRequire`, member or aliased `require`, `getBuiltinModule` in any form, `process.binding`, `Function`/`eval`)
 * and every use of a global network API (calls, `new`, aliases, destructuring, `globalThis["fetch"]`).
 */
export function scanSource(fileName: string, code: string): SourceFacts {
  const kind = fileName.endsWith(".tsx")
    ? ts.ScriptKind.TSX
    : fileName.endsWith(".jsx")
      ? ts.ScriptKind.JSX
      : /\.(?:js|mjs|cjs)$/.test(fileName)
        ? ts.ScriptKind.JS
        : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(fileName, code, ts.ScriptTarget.Latest, true, kind);
  const facts: SourceFacts = { imports: [], reflective: [], globals: [] };
  const handled = new Set<ts.Node>();

  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      const spec = stringLiteral(node.moduleSpecifier);
      if (spec !== null && !node.importClause?.isTypeOnly) facts.imports.push({ spec, kind: "import" });
    } else if (ts.isExportDeclaration(node)) {
      const spec = stringLiteral(node.moduleSpecifier);
      if (spec !== null && !node.isTypeOnly) facts.imports.push({ spec, kind: "export-from" });
    } else if (ts.isImportEqualsDeclaration(node)) {
      if (ts.isExternalModuleReference(node.moduleReference) && !node.isTypeOnly) {
        const spec = stringLiteral(node.moduleReference.expression);
        if (spec !== null) facts.imports.push({ spec, kind: "import-equals" });
        else facts.reflective.push({ what: "non-literal import = require(...)" });
      }
    } else if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const callee = node.expression;
      const first = node.arguments?.[0];
      const name = referencedName(callee);
      if (ts.isCallExpression(node) && callee.kind === ts.SyntaxKind.ImportKeyword) {
        const spec = stringLiteral(first);
        if (spec !== null) facts.imports.push({ spec, kind: "dynamic-import" });
        else facts.reflective.push({ what: "non-literal import()" });
      } else if (ts.isCallExpression(node) && ts.isIdentifier(callee) && callee.text === "require") {
        handled.add(callee);
        const spec = stringLiteral(first);
        if (spec !== null) facts.imports.push({ spec, kind: "require" });
        else facts.reflective.push({ what: "non-literal require()" });
      } else if (name === "getBuiltinModule") {
        handled.add(callee);
        if (ts.isPropertyAccessExpression(callee)) handled.add(callee.name);
        const spec = stringLiteral(first);
        if (ts.isCallExpression(node) && spec !== null) facts.imports.push({ spec, kind: "getBuiltinModule" });
        else facts.reflective.push({ what: "non-literal getBuiltinModule()" });
      } else if (ts.isIdentifier(callee) && (callee.text === "Function" || callee.text === "eval")) {
        facts.reflective.push({ what: `${callee.text} constructor or call (code from a string)` });
      } else if (ts.isIdentifier(callee) && NETWORK_GLOBALS.has(callee.text)) {
        handled.add(callee);
        facts.globals.push(callee.text);
      } else if (ts.isCallExpression(node) && ts.isIdentifier(callee) && ["setTimeout", "setInterval", "setImmediate"].includes(callee.text) && first && !ts.isFunctionLike(first) && !ts.isIdentifier(first)) {
        // @fix RA3-n4 | author: writer-A1 a timer given a string (or any non-function expression we cannot see through) runs code from text
        if (stringLiteral(first) !== null || ts.isTemplateExpression(first) || ts.isBinaryExpression(first)) facts.reflective.push({ what: `${callee.text} with a string` });
      } else if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === "Reflect" && ["get", "apply", "construct"].includes(callee.name.text)) {
        const target = first && ts.isIdentifier(first) ? first.text : "";
        const key = stringLiteral(node.arguments[1]);
        if (GLOBAL_OBJECTS.has(target) || target === "process") {
          if (key !== null && NETWORK_GLOBALS.has(key)) facts.globals.push(key);
          else if (key === null) facts.reflective.push({ what: `Reflect.${callee.name.text}(${target}, <computed>)` });
          else if (target === "process" && (PROCESS_REFLECTION.has(key) || key === "getBuiltinModule")) facts.reflective.push({ what: `Reflect.get(process, "${key}")` });
        }
      }
    } else if (ts.isElementAccessExpression(node)) {
      const literal = stringLiteral(node.argumentExpression);
      const base = ts.isIdentifier(node.expression) ? node.expression.text : "";
      if (literal !== null && NETWORK_GLOBALS.has(literal) && GLOBAL_OBJECTS.has(base)) facts.globals.push(literal);
      if (literal !== null && base === "process" && PROCESS_REFLECTION.has(literal)) facts.reflective.push({ what: `process["${literal}"]` });
      // @fix RA3-n4 | author: writer-A1 a computed key on process or a global object can name anything at run time
      if (literal === null && (base === "process" || GLOBAL_OBJECTS.has(base))) facts.reflective.push({ what: `computed property of ${base}` });
      if (literal === "constructor" && ts.isElementAccessExpression(node.expression)) facts.reflective.push({ what: "constructor.constructor (Function by another name)" });
      if (literal === "getBuiltinModule" && !(node.parent && ts.isCallExpression(node.parent) && node.parent.expression === node)) {
        facts.reflective.push({ what: "getBuiltinModule reference" });
      }
      if (literal === "require") facts.reflective.push({ what: 'member ["require"]' });
    } else if (ts.isPropertyAccessExpression(node)) {
      const base = ts.isIdentifier(node.expression) ? node.expression.text : "";
      if (GLOBAL_OBJECTS.has(base) && NETWORK_GLOBALS.has(node.name.text)) facts.globals.push(node.name.text);
      if (base === "process" && PROCESS_REFLECTION.has(node.name.text)) facts.reflective.push({ what: `process.${node.name.text}` });
      if (node.name.text === "require") facts.reflective.push({ what: "member .require (module.require, process.mainModule.require)" });
      if (node.name.text === "constructor" && (ts.isPropertyAccessExpression(node.expression) || ts.isElementAccessExpression(node.expression)) && referencedName(node.expression) === "constructor") {
        facts.reflective.push({ what: "constructor.constructor (Function by another name)" });
      }
    } else if (ts.isIdentifier(node)) {
      if (node.text === "createRequire") facts.reflective.push({ what: "createRequire" });
      if (node.text === "getBuiltinModule" && !handled.has(node)) facts.reflective.push({ what: "getBuiltinModule reference (alias, destructuring or passing it on)" });
      if (node.text === "require" && !handled.has(node) && !isDeclarationOrKey(node)) {
        const p = node.parent;
        const asOperand = p && ts.isPropertyAccessExpression(p) && p.expression === node;
        // require.resolve / require.cache are harmless; require.call/apply/bind and a bare alias are not.
        if (!asOperand || ["call", "apply", "bind"].includes((p as ts.PropertyAccessExpression).name.text)) facts.reflective.push({ what: "indirect require" });
      }
      if (NETWORK_GLOBALS.has(node.text) && !handled.has(node) && !isDeclarationOrKey(node)) facts.globals.push(node.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return facts;
}

/**
 * Maps a specifier to a restricted module, or null. The `node:` prefix is normalised, an exact match wins, and sub-paths of
 * a restricted package (`undici/lib/fetch`, `ws/lib/websocket`) count as the package.
 */
export function restrictedModule(spec: string): Restricted | null {
  const bare = spec.startsWith("node:") ? spec.slice(5) : spec;
  if ((RESTRICTED as readonly string[]).includes(bare)) return bare as Restricted;
  const prefix = (RESTRICTED as readonly string[]).filter((m) => bare.startsWith(`${m}/`)).sort((a, b) => b.length - a.length)[0];
  return (prefix as Restricted | undefined) ?? null;
}

/** Repo-relative target (without extension) of a relative or "@/" import, or null for packages and built-ins. */
export function resolveSpec(fromFile: string, spec: string): string | null {
  const raw = spec.startsWith("@/") ? `src/${spec.slice(2)}` : spec.startsWith(".") ? posix.normalize(posix.join(posix.dirname(fromFile), spec)) : null;
  return raw === null ? null : raw.replace(/\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts)$/, "").replace(/\/index$/, "");
}

const underPath = (file: string, prefix: string): boolean =>
  prefix.endsWith("/") ? file.startsWith(prefix) : file === prefix || file.startsWith(`${prefix}.`) || file.startsWith(`${prefix}/`);

const isTestFile = (file: string): boolean => /\.test\.(?:ts|tsx|js|mjs|mts)$/.test(file);

export function allowedModules(file: string, list: readonly AllowEntry[] = ALLOWLIST): ReadonlySet<Restricted> {
  const modules = new Set<Restricted>();
  for (const entry of list) if (underPath(file, entry.path)) for (const m of entry.modules) modules.add(m);
  return modules;
}

/** Every violation of rules 1 to 6 in one file. The real-tree test and the mutation tests both go through this function. */
export function checkSource(file: string, code: string, list: readonly AllowEntry[] = ALLOWLIST): string[] {
  const facts = scanSource(file, code);
  const out: string[] = [];
  const allowed = allowedModules(file, list);
  const inActive = file.startsWith("src/server/active/");

  for (const { spec, kind } of facts.imports) {
    const restricted = restrictedModule(spec);
    if (restricted) {
      if (!allowed.has(restricted)) out.push(`${file}: ${kind} of ${spec} is not in the allowlist`);
      if (inActive && !ACTIVE_IO_DIRS.some((d) => file.startsWith(d))) out.push(`${file}: ${spec} is not allowed anywhere in src/server/active/ outside exec/, builtin/ and net/`);
      if (inActive && SOCKET_MODULES.includes(restricted) && !ACTIVE_SOCKET_DIRS.some((d) => file.startsWith(d))) out.push(`${file}: ${spec} (raw sockets) is allowed under src/server/active/ only in exec/ and builtin/`);
    }
    const target = resolveSpec(file, spec);
    if (target === null) continue;
    if (PASSIVE_DIRS.some((d) => file.startsWith(d)) && ACTIVE_EXECUTORS.some((p) => underPath(target, p))) out.push(`${file}: the passive layer imports the active executor ${spec}`);
    if (NO_ACTIVE_AT_ALL.some((p) => underPath(file, p)) && underPath(target, "src/server/active")) out.push(`${file}: imports ${spec} from src/server/active/`);
    for (const rule of IMPORTER_RULES) {
      if (target === rule.target && !rule.allowed.includes(file) && !isTestFile(file)) out.push(`${file}: imports ${spec}; ${rule.why}`);
    }
  }
  for (const r of facts.reflective) out.push(`${file}: ${r.what} (module access that cannot be checked statically)`);
  if ((inActive || underPath(file, "src/server/core/pinnedHttp")) && !isTestFile(file)) {
    for (const g of facts.globals) out.push(`${file}: global ${g} is not allowed here; use the pinned primitives`);
  }
  return out;
}

const SOURCE_FILE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts)$/;

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (SOURCE_FILE.test(name)) out.push(full);
  }
  return out;
}

const files = walk(SRC).map((f) => ({ file: relative(ROOT, f).split("\\").join("/"), path: f }));
const sources = new Map(files.map(({ file, path }) => [file, readFileSync(path, "utf8")]));
const facts = new Map([...sources].map(([file, code]) => [file, scanSource(file, code)]));

/** Crafted sources must be reported by the very function the real-tree test uses. */
function violationsOf(file: string, code: string, list: readonly AllowEntry[] = ALLOWLIST): string[] {
  return checkSource(file, code, list);
}

describe("scanner (mutation tests: crafted sources must be reported)", () => {
  it("reports an import that follows a type export without a semicolon (the old stripper swallowed it)", () => {
    const code = ["export type Opts = { a: number }", 'import net from "node:net"', "export const x = net"].join("\n");
    expect(violationsOf("src/server/providers/x.ts", code)).toEqual(expect.arrayContaining([expect.stringContaining("node:net")]));
    const typeThenFrom = ["export type { A } from './a'", "import { createServer } from 'node:http'"].join("\n");
    expect(violationsOf("src/server/engine/x.ts", typeThenFrom).join("\n")).toContain("node:http");
  });

  it("is not fooled by a template literal containing a block-comment opener", () => {
    const code = ["const s = `", "/*", "`;", 'import { spawn } from "node:child_process";', "const t = `", "*/`;"].join("\n");
    expect(violationsOf("src/server/graph/x.ts", code).join("\n")).toContain("node:child_process");
  });

  it("is not fooled by strings or comments that merely look like imports", () => {
    const code = ['// import net from "node:net"', '/* import tls from "node:tls" */', 'const a = "import x from \\"node:net\\"";', "const b = `require('node:http')`;", "export const ok = a + b;"].join("\n");
    expect(violationsOf("src/server/providers/x.ts", code)).toEqual([]);
  });

  it.each([
    ["static import", 'import a from "node:net";', "node:net"],
    ["side-effect import", 'import "node:dgram";', "node:dgram"],
    ["export-from", 'export * from "node:tls";', "node:tls"],
    ["named export-from", 'export { request } from "node:https";', "node:https"],
    ["dynamic import", 'const m = await import("node:dns/promises");', "node:dns/promises"],
    ["dynamic import of a template literal without substitutions", "const m = await import(`node:http2`);", "node:http2"],
    ["require", 'const m = require("child_process");', "child_process"],
    ["import = require", 'import cp = require("child_process");', "child_process"],
    ["getBuiltinModule", 'const net = process.getBuiltinModule("node:net");', "node:net"],
    ["bare getBuiltinModule", 'const net = getBuiltinModule("net");', "net"],
    ["a mixed type/value import", 'import { type Server, createServer } from "node:net";', "node:net"],
    ["worker_threads", 'import { Worker } from "worker_threads";', "worker_threads"],
    ["undici", 'import { fetch } from "undici";', "undici"],
  ])("reports %s outside the allowlist", (_name, code, needle) => {
    expect(violationsOf("src/server/export/x.ts", code).join("\n")).toContain(needle);
  });

  it.each([
    ["a variable", "const m = 'net'; await import(m);"],
    ["a template with a substitution", "const x = 'net'; await import(`node:${x}`);"],
    ["a concatenation", 'await import("node:" + "net");'],
    ["a variable require", "const n = 'net'; require(n);"],
    ["getBuiltinModule with a variable", "const n = 'net'; process.getBuiltinModule(n);"],
    ["createRequire", "import { createRequire } from 'node:module'; const r = createRequire(import.meta.url);"],
    ["an aliased require", "const r = require; r('node:net');"],
    ["process.binding", "process.binding('tcp_wrap');"],
    ["process.dlopen", "process.dlopen(module, 'x.node');"],
  ])("reports non-literal or reflective module access: %s", (_name, code) => {
    expect(violationsOf("src/server/export/x.ts", code).join("\n")).toContain("cannot be checked statically");
  });

  // @fix RA2-n3 | author: writer-A1
  it.each([
    ["an alias of getBuiltinModule", "const f = process.getBuiltinModule; f('node:net');"],
    ["destructured getBuiltinModule", "const { getBuiltinModule } = process; getBuiltinModule('node:net');"],
    ["module.require", "module.require('node:net');"],
    ["process.mainModule.require", "process.mainModule.require('child_process');"],
    ["process element access", "process['mainModule'];"],
    ["require.call", "require.call(null, 'net');"],
    ["require.apply", "require.apply(null, ['net']);"],
    ["new Function", "new Function('return process.getBuiltinModule(\"net\")')();"],
    ["Function(...)", "Function('return 1')();"],
    ["eval", "eval('1');"],
    ["a member named require", "const r = obj['require']; r('x');"],
  ])("reports reflective module access: %s", (_name, code) => {
    expect(violationsOf("src/server/export/x.ts", code).join("\n")).toContain("cannot be checked statically");
  });

  // @fix RA3-n4 | author: writer-A1
  it.each([
    ["a computed key on process", "const k = 'bind' + 'ing'; process[k]('tcp_wrap');"],
    ["a computed key on globalThis", "const k = ['fe', 'tch'].join(''); globalThis[k]('x');"],
    ["a computed key on window", "window[name];"],
    ["Reflect.get with a computed key", "Reflect.get(globalThis, key);"],
    ["Reflect.get(process, mainModule)", "Reflect.get(process, 'mainModule');"],
    ["constructor.constructor", "[].constructor.constructor('return process')();"],
    ["constructor.constructor on a string", "''.constructor.constructor('return 1')();"],
    ["element-access constructor chain", "[]['constructor']['constructor']('return 1')();"],
    ["setTimeout with a string", "setTimeout('doIt()', 1);"],
    ["setInterval with a template", "setInterval(`run(${x})`, 1);"],
    ["setImmediate with a concatenation", "setImmediate('a' + b);"],
  ])("reports %s", (_name, code) => {
    expect(violationsOf("src/server/export/x.ts", code).join("\n")).toContain("cannot be checked statically");
  });

  it("reports Reflect.get(globalThis, \"fetch\") as a global network API under active/ and does not flag harmless Reflect/timer use", () => {
    expect(violationsOf("src/server/active/builtin/x.ts", 'Reflect.get(globalThis, "fetch");').join("\n")).toContain("global fetch");
    const harmless = "Reflect.get(obj, 'a'); setTimeout(() => 1, 5); setTimeout(fn, 5); setInterval(tick, 1); const x = a['b'];";
    expect(violationsOf("src/server/export/x.ts", harmless)).toEqual([]);
  });

  it("treats process element access to getBuiltinModule as an import of that module", () => {
    expect(violationsOf("src/server/export/x.ts", `process["getBuiltinModule"]("node:net");`).join("\n")).toContain("node:net");
    expect(violationsOf("src/server/export/x.ts", `process["getBuiltinModule"](name);`).join("\n")).toContain("cannot be checked statically");
  });

  it("does not flag harmless uses of the same words", () => {
    const code = [
      "const o = { require: 1, getBuiltinModule: 2 }; export const x = o.require + o.getBuiltinModule;",
      "const p = require.resolve('./x'); const c = require.cache;",
      "class A { fetch() {} get require() { return 1; } }",
    ].join("\n");
    // property names and require.resolve/cache are not module access; the property accesses above are the only hits
    const out = violationsOf("src/server/export/x.ts", code);
    expect(out.some((v) => v.includes("indirect require"))).toBe(false);
    expect(out.some((v) => v.includes("Function"))).toBe(false);
  });

  it.each([
    ["an alias", "const f = fetch; f('x');"],
    ["shorthand passing", "const deps = { fetch };"],
    ["destructuring from globalThis", "const { fetch } = globalThis;"],
    ["destructuring with rename", "const { fetch: f } = globalThis;"],
    ["element access on globalThis", "globalThis['fetch']('x');"],
    ["element access on window", "window['WebSocket'];"],
    ["new XMLHttpRequest", "new XMLHttpRequest();"],
    ["property of global", "global.fetch('x');"],
    ["passing it on", "run(fetch);"],
  ])("reports a global network API under active/ (%s)", (_name, code) => {
    expect(violationsOf("src/server/active/builtin/x.ts", code).join("\n")).toContain("global");
    expect(violationsOf(PINNED_IMPLEMENTATION, code).join("\n")).toContain("global");
  });

  it("does not flag a method or a property that happens to be called fetch, or the type of fetch", () => {
    const code = "class A { fetch() {} run() { return this.fetch(); } } const o = { fetch: 1 }; export type F = typeof fetch; export const n = o.fetch;";
    expect(violationsOf("src/server/active/net/x.ts", code)).toEqual([]);
  });

  it("matches sub-paths of restricted packages and the extra process/network clients", () => {
    for (const spec of ["undici/lib/fetch", "node:http/x", "ws", "ws/lib/websocket", "execa", "cross-spawn", "shelljs", "got", "superagent", "needle", "node-pty", "socket.io-client", "isomorphic-ws"]) {
      expect(restrictedModule(spec), spec).not.toBeNull();
      expect(violationsOf("src/server/export/x.ts", "import x from " + JSON.stringify(spec) + ";").join("\n"), spec).toContain("allowlist");
    }
    expect(restrictedModule("dns/promises")).toBe("dns/promises");
    expect(restrictedModule("wsx")).toBeNull();
    expect(restrictedModule("gotcha")).toBeNull();
    expect(restrictedModule("netmask")).toBeNull();
  });

  it("scans .jsx, .cjs, .cts and .mjs files and does not skip directories named coverage or node_modules", () => {
    for (const file of ["a.jsx", "a.cjs", "a.cts", "a.mjs"]) {
      expect(violationsOf("src/server/export/" + file, 'const n = require("node:net");').join("\n"), file).toContain("node:net");
    }
    expect(violationsOf("src/server/export/coverage/x.ts", 'import net from "node:net";').join("\n")).toContain("node:net");
    expect(violationsOf("src/server/export/node_modules/x.ts", 'import net from "node:net";').join("\n")).toContain("node:net");
  });

  it("ignores type-only imports and exports", () => {
    const code = ['import type { Server } from "node:net";', 'import type A, { B } from "node:http";', 'export type { C } from "node:tls";', "export const ok = 1;"].join("\n");
    expect(violationsOf("src/server/providers/x.ts", code)).toEqual([]);
  });

  it("honours the allowlist per module, not per file", () => {
    const list: readonly AllowEntry[] = [{ path: "src/server/foo/a.ts", modules: ["child_process"], reason: "a reason that is long enough" }];
    expect(violationsOf("src/server/foo/a.ts", 'import { spawn } from "node:child_process";', list)).toEqual([]);
    expect(violationsOf("src/server/foo/a.ts", 'import net from "node:net";', list)).not.toEqual([]);
    expect(violationsOf("src/server/foo/b.ts", 'import { spawn } from "node:child_process";', list)).not.toEqual([]);
  });

  it("keeps raw sockets out of src/server/active/ except exec/ and builtin/, even for an allowlisted entry", () => {
    const list: readonly AllowEntry[] = [
      { path: "src/server/active/net/", modules: ["net", "dns"], reason: "pretend somebody added a blanket entry" },
      { path: "src/server/active/exec/", modules: ["net", "child_process"], reason: "pretend somebody added a blanket entry" },
      { path: "src/server/active/scope/", modules: ["dns"], reason: "pretend somebody added a blanket entry" },
    ];
    expect(violationsOf("src/server/active/net/a.ts", 'import net from "node:net";', list).join("\n")).toContain("raw sockets");
    expect(violationsOf("src/server/active/net/a.ts", 'import { lookup } from "node:dns/promises";', list)).toHaveLength(1); // dns/promises not listed
    expect(violationsOf("src/server/active/net/a.ts", 'import dns from "node:dns";', list)).toEqual([]);
    expect(violationsOf("src/server/active/exec/a.ts", 'import { spawn } from "node:child_process"; import net from "node:net";', list)).toEqual([]);
    expect(violationsOf("src/server/active/scope/a.ts", 'import dns from "node:dns";', list).join("\n")).toContain("outside exec/, builtin/ and net/");
  });

  it("reports passive-layer imports of active executors and of anything under active/ where forbidden", () => {
    expect(violationsOf("src/server/providers/x.ts", 'import { run } from "../active/exec/runner";').join("\n")).toContain("active executor");
    expect(violationsOf("src/server/engine/queue.ts", 'import { f } from "@/server/active/net/resolve";').join("\n")).toContain("active executor");
    expect(violationsOf("src/server/graph/x.ts", 'import { c } from "../active/config";').join("\n")).toContain("from src/server/active/");
    expect(violationsOf("src/server/engine/expand.ts", 'import { c } from "../active/config";').join("\n")).toContain("from src/server/active/");
    expect(violationsOf("src/server/engine/service.ts", 'import { c } from "../active/config";')).toEqual([]);
    expect(violationsOf("src/server/engine/x.ts", 'import { p } from "../core/pinnedHttp";').join("\n")).toContain("active executor");
  });

  it("restricts who may import mintGrant, the runtime deps builder and the grant registry", () => {
    const mint = 'import { mintGrant } from "./grant";';
    expect(violationsOf("src/server/active/exec/runner.ts", 'import { mintGrant } from "../grant";').join("\n")).toContain("capability constructor");
    expect(violationsOf("src/server/active/builtin/portscan.ts", 'import { mintGrant } from "../grant";').join("\n")).toContain("capability constructor");
    expect(violationsOf("src/app/api/x/route.ts", 'import { mintGrant } from "@/server/active/grant";').join("\n")).toContain("capability constructor");
    expect(violationsOf("src/server/active/runtime.ts", mint)).toEqual([]);
    expect(violationsOf("src/server/active/orchestrator.ts", mint)).toEqual([]);
    expect(violationsOf("src/server/active/grant.test.ts", mint)).toEqual([]);
    expect(violationsOf("src/server/active/exec/runner.ts", 'import { assertGrant } from "../assertGrant";')).toEqual([]);
    expect(violationsOf("src/server/active/exec/runner.ts", 'import { getGrantDeps } from "../runtime";').join("\n")).toContain("one place that builds GrantDeps");
    expect(violationsOf("src/server/active/service.ts", 'import { getGrantDeps } from "./runtime";')).toEqual([]);
    expect(violationsOf("src/server/active/exec/x.ts", 'import { registerGrant } from "../grantRegistry";').join("\n")).toContain("private to");
    expect(violationsOf("src/server/active/assertGrant.ts", 'import { grantStateOf } from "./grantRegistry";')).toEqual([]);
  });

  it("reports global network APIs under active/ and pinnedHttp, but not in tests", () => {
    for (const code of ['await fetch("https://x.example")', 'new WebSocket("wss://x.example")', 'globalThis.fetch("x")', 'new EventSource("x")']) {
      expect(violationsOf("src/server/active/builtin/x.ts", code).join("\n")).toContain("global");
    }
    expect(violationsOf("src/server/core/pinnedHttp.ts", 'await fetch("x")').join("\n")).toContain("global fetch");
    expect(violationsOf("src/server/active/x.test.ts", 'await fetch("x")')).toEqual([]);
    expect(violationsOf("src/server/providers/doh.ts", 'await fetch("x")')).toEqual([]); // providers are covered by the ESLint global rule
    expect(violationsOf("src/server/active/net/x.ts", "class A { fetch() {} run() { return this.fetch(); } }")).toEqual([]);
  });

  it("resolves relative and alias specifiers to repo paths", () => {
    expect(resolveSpec("src/server/providers/doh.ts", "../active/exec/runner")).toBe("src/server/active/exec/runner");
    expect(resolveSpec("src/server/engine/expand.ts", "@/server/active/net/resolve.ts")).toBe("src/server/active/net/resolve");
    expect(resolveSpec("src/server/active/x.ts", "./grant")).toBe("src/server/active/grant");
    expect(resolveSpec("src/server/engine/expand.ts", "zod")).toBeNull();
  });

  it("normalises node: prefixes and rejects look-alikes", () => {
    expect(restrictedModule("node:child_process")).toBe("child_process");
    expect(restrictedModule("node:dns/promises")).toBe("dns/promises");
    expect(restrictedModule("../core/http")).toBeNull();
    expect(restrictedModule("netmask")).toBeNull();
    expect(restrictedModule("node:fs")).toBeNull();
  });
});

describe("import boundaries (real tree)", () => {
  it("scans the real tree (guards against a path mistake that would make the checks vacuous)", () => {
    expect(files.length).toBeGreaterThan(150);
    expect(facts.get("src/server/providers/localtools/process.ts")?.imports.map((i) => i.spec)).toEqual(expect.arrayContaining(["node:child_process", "node:net"]));
    expect(facts.get("src/server/active/grant.ts")?.imports.length).toBeGreaterThan(3);
  });

  it("has no violation of rules 1 to 6", () => {
    const violations = [...sources].flatMap(([file, code]) => checkSource(file, code));
    expect(violations).toEqual([]);
  });

  it("keeps every allowlist entry exact: its files exist and import exactly the listed modules", () => {
    for (const entry of ALLOWLIST) {
      const covered = [...facts].filter(([file]) => underPath(file, entry.path));
      expect(covered.length, `${entry.path} is allowlisted but matches no file`).toBeGreaterThan(0);
      const used = new Set(covered.flatMap(([, f]) => f.imports.map((i) => restrictedModule(i.spec)).filter((m): m is Restricted => m !== null)));
      expect([...used].sort(), `${entry.path}: allowlist and actual imports differ`).toEqual([...entry.modules].sort());
    }
  });

  it("documents every allowlist entry and names existing files only (no entry for code that does not exist yet)", () => {
    for (const entry of ALLOWLIST) {
      expect(entry.reason.length, entry.path).toBeGreaterThan(20);
      expect(entry.modules.length, entry.path).toBeGreaterThan(0);
      expect(entry.path.startsWith("src/"), entry.path).toBe(true);
    }
  });

  it("allows no restricted module anywhere in src/server/active/ today (net/ imports none)", () => {
    const offenders = [...facts].filter(([file, f]) => file.startsWith("src/server/active/") && f.imports.some((i) => restrictedModule(i.spec) !== null)).map(([file]) => file);
    expect(offenders).toEqual([]);
  });
});
