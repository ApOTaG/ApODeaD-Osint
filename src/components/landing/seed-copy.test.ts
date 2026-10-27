// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { describe, expect, it } from "vitest";
import { detectSeed } from "@/lib/seed-detect";
import { announcementFor, EMPTY_PROMPT, INDIVIDUALS_NOTICE, INVALID_MESSAGE } from "./seed-copy";

describe("announcementFor", () => {
  it("is silent for empty input until a submit attempt", () => {
    expect(announcementFor(detectSeed(""), false)).toBe("");
    expect(announcementFor(detectSeed(""), true)).toBe(EMPTY_PROMPT);
  });
  it("announces the individuals notice for emails and person names", () => {
    expect(announcementFor(detectSeed("jane@acme.com"), false)).toBe(INDIVIDUALS_NOTICE);
    expect(announcementFor(detectSeed("John Smith"), false)).toBe(INDIVIDUALS_NOTICE);
  });
  it("announces the type and canonical value of accepted seeds", () => {
    expect(announcementFor(detectSeed("ACME.com"), false)).toBe("Domain detected: acme.com");
    expect(announcementFor(detectSeed("as19281"), false)).toBe("ASN detected: AS19281");
  });
  it("explains refusals", () => {
    expect(announcementFor(detectSeed("10.0.0.1"), false)).toBe(INVALID_MESSAGE.private_target);
    expect(announcementFor(detectSeed("203.0.113.5"), false)).toBe(INVALID_MESSAGE.documentation);
    expect(announcementFor(detectSeed("Cloudflare"), false)).toBe(INVALID_MESSAGE.single_word);
  });
});

// @fix N3 | author: fixer-01
describe("public suffix copy", () => {
  it("explains a bare public suffix", () => {
    expect(announcementFor(detectSeed("co.uk"), false)).toBe(INVALID_MESSAGE.public_suffix);
    expect(INVALID_MESSAGE.public_suffix).toMatch(/public suffix/);
  });
});
