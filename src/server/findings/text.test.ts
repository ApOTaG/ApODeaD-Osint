// @part A2 Net primitives and findings types | author: writer-A2
// @fix RA-m17, RA2-n12 | author: writer-A2
import { describe, expect, it } from "vitest";
import { cleanText } from "./text";

const ZWNJ = "\u200c";
const ZWJ = "\u200d";

describe("cleanText: attack strings", () => {
  it.each([
    ["plain text", "plain text"],
    ["  padded   spaces  ", "padded spaces"],
    ["tab\tand\nnewline\rhere", "tab and newline here"],
    ["\u001b[31;1mred\u001b[0m", "red"],
    ["\u001b]0;window title\u0007visible", "visible"],
    ["\u001b]8;;http://evil.example\u001b\\link\u001b]8;;\u001b\\", "link"],
    ["a\u0000b\u0008c\u007fd\u0085e", "a b c d e"],
    ["abc\u202edef", "abcdef"],
    ["gnp\u202e.exe", "gnp.exe"],
    ["a\u202ab\u202bc\u202cd\u202de", "abcde"],
    ["a\u2066b\u2067c\u2068d\u2069e", "abcde"],
    ["zero\u200bwidth\ufeffjoin", "zerowidthjoin"],
    ["hid\u2060den", "hidden"],
    ["inv\u2061\u2062\u2063\u2064isible", "invisible"],
    ["old\u206a\u206b\u206c\u206d\u206e\u206fformat", "oldformat"],
    ["line\u2028sep\u2029para", "lineseppara"],
    ["anno\ufff9t\ufffaat\ufffbion", "annotation"],
    ["caf\u0065\u0301", "caf\u00e9"],
  ])("%j", (input, expected) => {
    expect(cleanText(input)).toBe(expected);
  });

  it("removes joiners that are not between letters, marks or emoji", () => {
    for (const [input, expected] of [
      [ZWNJ + "start", "start"],
      ["end" + ZWJ, "end"],
      ["a " + ZWJ + " b", "a b"],
      ["1" + ZWNJ + "2", "12"],
      ["a" + ZWNJ + "-" + "b", "a-b"],
      ["a" + ZWJ + ZWJ + "b", "ab"],
      ["a" + ZWNJ + ZWJ + "b", "ab"],
      [ZWJ + ZWJ + ZWNJ, ""],
      ["!" + ZWJ + "?", "!?"],
    ] as const) {
      expect(cleanText(input), JSON.stringify(input)).toBe(expected);
    }
  });

  it("keeps newlines only in multiline mode and collapses blank-line runs", () => {
    expect(cleanText("a\r\nb\rc\n\n\n\nd  e", { multiline: true })).toBe("a\nb\nc\n\nd e");
    expect(cleanText("a\u0007b\nc", { multiline: true })).toBe("a b\nc");
    expect(cleanText("a\nb")).toBe("a b");
    expect(cleanText("x\u2028y\u202ez", { multiline: true })).toBe("xyz");
  });

  it("is idempotent and total", () => {
    const dirty = "x\u001b[2Jy\u202ez\n\n\n  w" + ZWJ + "\u0915\u094d" + ZWJ + "\u0937";
    for (const opts of [{}, { multiline: true }]) {
      const once = cleanText(dirty, opts);
      expect(cleanText(once, opts)).toBe(once);
    }
    expect(cleanText("")).toBe("");
    expect(cleanText(undefined as unknown as string)).toBe("undefined");
  });
});

describe("cleanText: legitimate text survives unchanged", () => {
  const persian = "\u0645\u06cc" + ZWNJ + "\u062e\u0648\u0627\u0647\u0645"; // mi-khwaham, with the half-space
  const family = "\u{1F468}" + ZWJ + "\u{1F469}" + ZWJ + "\u{1F467}"; // man, woman, girl
  const familyBoys = "\u{1F468}" + ZWJ + "\u{1F469}" + ZWJ + "\u{1F467}" + ZWJ + "\u{1F466}";
  const heart = "\u2764\ufe0f" + ZWJ + "\u{1F525}"; // heart on fire: pictographic + variation selector + ZWJ + pictographic
  const profession = "\u{1F469}\u{1F3FD}" + ZWJ + "\u2695\ufe0f"; // woman, medium skin tone, ZWJ, medical symbol
  const hindi = "\u0915\u094d" + ZWJ + "\u0937"; // ka + virama + ZWJ + ssa
  const hindiNj = "\u0915\u094d" + ZWNJ + "\u0937"; // explicit virama (ZWNJ)
  const hebrew = "\u05e9\u05dc\u05d5\u05dd" + "\u200f" + "!"; // shalom + RLM + !
  const arabic = "\u0645\u0631\u062d\u0628\u0627 \u0628\u0627\u0644\u0639\u0627\u0644\u0645"; // marhaba bil-alam
  const arabicMark = "\u0627\u0644\u0639\u0631\u0628\u064a\u0629" + "\u061c" + " (ar)"; // alef lam ... + ALM
  const lrm = "ABC" + "\u200e" + " (1)";

  it.each([
    ["Persian with ZWNJ", persian],
    ["emoji family", family],
    ["emoji family of four", familyBoys],
    ["emoji with variation selector", heart],
    ["emoji profession with skin tone", profession],
    ["Hindi conjunct with ZWJ", hindi],
    ["Hindi explicit virama with ZWNJ", hindiNj],
    ["Hebrew with RLM", hebrew],
    ["Arabic text", arabic],
    ["Arabic with ALM", arabicMark],
    ["LRM after Latin text", lrm],
    ["CJK", "\u65e5\u672c\u8a9e\u306e\u30c6\u30ad\u30b9\u30c8"],
    ["accented Latin", "caf\u00e9 na\u00efve \u00fcber"],
  ])("%s", (_label, text) => {
    expect(cleanText(text)).toBe(text);
    expect(cleanText(text, { multiline: true })).toBe(text);
    expect(cleanText(text)).toContain(text.slice(0, 1));
  });

  it("keeps the joiner count of the examples", () => {
    expect(cleanText(persian).includes(ZWNJ)).toBe(true);
    expect([...cleanText(family)].filter((c) => c === ZWJ)).toHaveLength(2);
    expect([...cleanText(familyBoys)].filter((c) => c === ZWJ)).toHaveLength(3);
    expect(cleanText(hindi).includes(ZWJ)).toBe(true);
    expect(cleanText(hebrew).includes("\u200f")).toBe(true);
  });

  it("cleans a legitimate string that is wrapped in attack characters without damaging it", () => {
    const wrapped = "\u202e" + persian + "\u001b[31m" + " " + family + "\u200b" + hindi + "\ufeff";
    expect(cleanText(wrapped)).toBe(persian + " " + family + hindi);
  });
});
