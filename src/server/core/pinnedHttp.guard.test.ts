// @part A2 Net primitives and findings types | author: writer-A2
// @fix RA-m11, RA2-n4 | author: writer-A2
// Static guard: the pinnedHttp test hooks (custom port, extra CA, custom transport) must stay unreachable from production
// code. Only the facade and the testing module may reference the implementation file, only test files may reference the
// testing module, and no further `pinnedHttp.<x>.ts` may appear next to them (the import allowlist in
// active/boundaries.test.ts grants `https` by path prefix, so a new sibling would inherit it).
//
// The scan is syntactic (TypeScript AST), like active/boundaries.test.ts: comments, template literals, strings and missing
// semicolons cannot hide or fake a reference. Every string-like literal anywhere in a file is checked, not only import
// declarations, and non-literal `import()` / `require()` / `getBuiltinModule()` arguments count as a violation because their
// target cannot be known. Limits: a specifier assembled at run time from unrelated variables is caught only through the
// non-literal rule, and reflection beyond that (`new Function`, `vm`) is the job of the boundaries test and ESLint.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const ROOT = resolve(import.meta.dirname, "../../..");
const SELF = "src/server/core/pinnedHttp.guard.test.ts";
const TARGET = /pinnedHttp\.(core|testing)\b/;
/** Fragment of a specifier that is being assembled (`"./pinnedHttp." + kind`). */
const FRAGMENT = /pinnedHttp\.$/;

export interface PinnedRefs {
  core: boolean;
  testing: boolean;
  /** Non-literal import()/require()/getBuiltinModule() arguments or a split specifier. */
  opaque: string[];
}

/** Which pinnedHttp implementation modules `code` refers to. */
export function scanPinnedRefs(fileName: string, code: string): PinnedRefs {
  const kind = fileName.endsWith("x") ? ts.ScriptKind.TSX : /\.(?:js|mjs|cjs)$/.test(fileName) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(fileName, code, ts.ScriptTarget.Latest, true, kind);
  const refs: PinnedRefs = { core: false, testing: false, opaque: [] };

  const literal = (text: string): void => {
    const m = TARGET.exec(text);
    if (m?.[1] === "core") refs.core = true;
    if (m?.[1] === "testing") refs.testing = true;
    if (!m && FRAGMENT.test(text)) refs.opaque.push(`split specifier "${text}"`);
  };
  const isLiteral = (n: ts.Node | undefined): boolean => n !== undefined && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n));

  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) literal(node.text);
    else if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) literal(node.text);
    else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : "";
      const dynamic = callee.kind === ts.SyntaxKind.ImportKeyword || name === "require" || name === "getBuiltinModule";
      if (dynamic && !isLiteral(node.arguments[0])) refs.opaque.push(`non-literal ${name || "import"}()`);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return refs;
}

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".next") continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (/\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts)$/.test(name)) out.push(full);
  }
  return out;
}

interface FileRefs {
  rel: string;
  refs: PinnedRefs;
}

function scanTree(): FileRefs[] {
  return walk(join(ROOT, "src"))
    .map((file) => ({ rel: relative(ROOT, file).replaceAll("\\", "/"), file }))
    .filter(({ rel }) => rel !== SELF)
    .map(({ rel, file }) => ({ rel, refs: scanPinnedRefs(rel, readFileSync(file, "utf8")) }));
}

const isTest = (f: string): boolean => /\.test\.tsx?$/.test(f);
const coreAllowed = (f: string): boolean => f === "src/server/core/pinnedHttp.ts" || f === "src/server/core/pinnedHttp.testing.ts" || /^src\/server\/core\/pinnedHttp[^/]*\.test\.ts$/.test(f);

describe("pinnedHttp test hooks stay out of production code", () => {
  const tree = scanTree();

  it("only the facade, the testing module and pinnedHttp tests reference the implementation file", () => {
    const hits = tree.filter((t) => t.refs.core).map((t) => t.rel);
    expect(hits).toContain("src/server/core/pinnedHttp.ts");
    expect(hits.filter((f) => !coreAllowed(f))).toEqual([]);
  });

  it("only test files reference the testing module", () => {
    const hits = tree.filter((t) => t.refs.testing).map((t) => t.rel);
    expect(hits.length).toBeGreaterThan(0);
    expect(hits.filter((f) => !isTest(f))).toEqual([]);
  });

  it("no production file builds a pinnedHttp specifier dynamically", () => {
    const bad = tree.filter((t) => !isTest(t.rel) && t.refs.opaque.length > 0).map((t) => `${t.rel}: ${t.refs.opaque.join(", ")}`);
    expect(bad).toEqual([]);
  });

  it("there are exactly three non-test pinnedHttp modules (a new sibling would inherit the https allowlist)", () => {
    const siblings = tree.map((t) => t.rel).filter((f) => /^src\/server\/core\/pinnedHttp[^/]*\.[a-z]+$/.test(f) && !isTest(f));
    expect(siblings.sort()).toEqual(["src/server/core/pinnedHttp.core.ts", "src/server/core/pinnedHttp.testing.ts", "src/server/core/pinnedHttp.ts"]);
  });

  it("the facade does not re-export the test hooks", () => {
    const facade = readFileSync(join(ROOT, "src/server/core/pinnedHttp.ts"), "utf8");
    const sf = ts.createSourceFile("pinnedHttp.ts", facade, ts.ScriptTarget.Latest, true);
    const exported: string[] = [];
    sf.forEachChild((n) => {
      if (ts.isExportDeclaration(n)) {
        if (!n.exportClause) exported.push("*");
        else if (ts.isNamedExports(n.exportClause)) for (const e of n.exportClause.elements) exported.push(e.name.text);
      } else if (ts.isFunctionDeclaration(n) && n.name && n.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) exported.push(n.name.text);
    });
    expect(exported).toContain("createPinnedHttp");
    expect(exported).not.toContain("*");
    for (const hook of ["createTransport", "buildPinnedHttp", "TransportOptions", "createTestTransport", "createPinnedHttpWithTransport"]) {
      expect(exported, hook).not.toContain(hook);
    }
  });
});

describe("scanPinnedRefs (the evasions the old regex scanner missed)", () => {
  const core = (code: string) => scanPinnedRefs("src/x.ts", code).core;

  it.each([
    ["static import", 'import { createTransport } from "./pinnedHttp.core";'],
    ["import after a type export without semicolon", 'export type A = { a: number }\nimport { x } from "../core/pinnedHttp.core"'],
    ["template literal containing a block-comment opener before the import", 'const s = `/*`;\nimport("./pinnedHttp.core");\nconst e = `*/`;'],
    ["re-export", 'export * from "./pinnedHttp.core";'],
    ["type-only import", 'import type { TransportOptions } from "@/server/core/pinnedHttp.core";'],
    ["dynamic import", 'const m = await import("./pinnedHttp.core");'],
    ["require", 'const m = require("./pinnedHttp.core");'],
    ["import equals", 'import m = require("./pinnedHttp.core");'],
    ["no-substitution template", "const m = require(`./pinnedHttp.core`);"],
    ["template with substitution tail", "const k = 'x'; import(`./pinnedHttp.core${k}`);"],
    ["jsx-extension file content", 'export default () => import("./pinnedHttp.core");'],
  ])("detects %s", (_label, code) => {
    expect(core(code)).toBe(true);
  });

  it("ignores references that only appear in comments", () => {
    expect(core('// import "./pinnedHttp.core"\n/* import("./pinnedHttp.core") */\nexport const a = 1;')).toBe(false);
  });

  it("reports the testing module separately", () => {
    const r = scanPinnedRefs("src/x.ts", 'import { createTestTransport } from "./pinnedHttp.testing";');
    expect(r).toEqual({ core: false, testing: true, opaque: [] });
  });

  it.each([
    ["non-literal import", "const k = 'core'; import('./pinnedHttp.' + k);"],
    ["non-literal require", "const p = './pinnedHttp.core'.slice(0); require(p);"],
    ["non-literal getBuiltinModule", "process.getBuiltinModule(name);"],
    ["split specifier", 'const a = "./pinnedHttp."; const b = a + "core";'],
  ])("flags %s as opaque", (_label, code) => {
    expect(scanPinnedRefs("src/x.ts", code).opaque.length).toBeGreaterThan(0);
  });
});
