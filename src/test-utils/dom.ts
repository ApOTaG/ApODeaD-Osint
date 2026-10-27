// @part I2 frontend integration | author: integrator-02
/**
 * jsdom setup for component tests. Import it first in a `// @vitest-environment jsdom` test file: it fills in the
 * browser APIs jsdom lacks (matchMedia, ResizeObserver, pointer capture, scrollIntoView) and unmounts rendered
 * trees after every test.
 */
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

type MediaMatcher = (query: string) => boolean;
let matcher: MediaMatcher = () => false;

/** Decides which media queries match (default: none, so no reduced motion, no fine pointer). Reset after each test. */
export function setMediaMatcher(next: MediaMatcher): void {
  matcher = next;
}

if (typeof window !== "undefined") {
  window.matchMedia = (query: string): MediaQueryList =>
    ({
      get matches() {
        return matcher(query);
      },
      media: query,
      onchange: null,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      addListener: () => undefined,
      removeListener: () => undefined,
      dispatchEvent: () => false,
    }) as MediaQueryList;

  class ResizeObserverStub {
    observe(): void {}
    unobserve(): void {}
    disconnect(): void {}
  }
  globalThis.ResizeObserver ??= ResizeObserverStub;
  Element.prototype.scrollIntoView ??= () => undefined;
  Element.prototype.hasPointerCapture ??= () => false;
  Element.prototype.setPointerCapture ??= () => undefined;
  Element.prototype.releasePointerCapture ??= () => undefined;
}

afterEach(() => {
  cleanup();
  matcher = () => false;
});
