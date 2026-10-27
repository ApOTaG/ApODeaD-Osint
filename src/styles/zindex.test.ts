// @part I2 frontend integration | author: integrator-02
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * The stacking scale of the UI, written down so a new layer cannot silently collide with an existing one.
 *   100 skip link          (app.css)
 *    50 modal layer        dialog + overlay, command palette + overlay, tooltips, export menu
 *    40 transient notices  palette notice bar, export error alert, graph load-error cover
 *    30 node drawer
 *    20 provider rail (small screens), graph error panel / loading cover
 *    10 graph overlays     controls, legend, minimap, counts
 * Modal surfaces are portaled to <body> after the page, so at equal z-index they paint above the export menu.
 */
const SRC = resolve(import.meta.dirname, "..");
const ALLOWED: Record<string, number[]> = {
  "components/ui/dialog.tsx": [50],
  "components/ui/tooltip.tsx": [50],
  "components/palette/CommandPalette.tsx": [40, 50],
  "components/export/ExportMenu.tsx": [40, 50],
  "components/drawer/NodeDrawer.tsx": [30],
  "components/investigation/InvestigationView.tsx": [20, 40],
  "components/graph/SigmaCanvas.tsx": [10, 20],
  "components/graph/Controls.tsx": [10],
  "components/graph/Legend.tsx": [10],
  "components/graph/Minimap.tsx": [10],
};

function sources(dir: string): string[] {
  return readdirSync(join(SRC, dir), { recursive: true, withFileTypes: false })
    .map(String)
    .filter((f) => /\.tsx$/.test(f) && !/\.test\./.test(f))
    .map((f) => join(dir, f).replaceAll("\\", "/"));
}

describe("stacking scale", () => {
  const files = [...sources("components"), ...sources("app")];

  it("every z-index utility used by a component is on the documented scale for that file", () => {
    const offenders: string[] = [];
    for (const file of files) {
      const used = [...readFileSync(join(SRC, file), "utf8").matchAll(/\bz-(\d+)\b/g)].map((m) => Number(m[1]));
      const allowed = ALLOWED[file] ?? [];
      for (const z of used) if (!allowed.includes(z)) offenders.push(`${file}: z-${z}`);
    }
    expect(offenders).toEqual([]);
  });

  it("no arbitrary z-index values or inline z-index styles in components", () => {
    const offenders = files.filter((file) => /\bz-\[|zIndex\s*:/.test(readFileSync(join(SRC, file), "utf8")));
    expect(offenders).toEqual([]);
  });

  it("the skip link stays above everything else and modal layers above the drawer", () => {
    const css = readFileSync(join(SRC, "styles/app.css"), "utf8");
    const skip = /\.skip-link\s*\{[^}]*z-index:\s*(\d+)/.exec(css);
    expect(Number(skip?.[1])).toBeGreaterThan(50);
    const all = Object.values(ALLOWED).flat();
    expect(Math.max(...all)).toBeLessThan(Number(skip?.[1]));
    // dialog/palette (50) > notices (40) > drawer (30) > rail (20) > graph overlays (10)
    expect(ALLOWED["components/ui/dialog.tsx"]?.[0]).toBeGreaterThan(Math.max(...(ALLOWED["components/drawer/NodeDrawer.tsx"] ?? [])));
  });
});
