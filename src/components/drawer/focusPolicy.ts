// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09

/**
 * Focus rules for the node drawer. The drawer is a non-modal region next to the graph canvas, so it
 * must never take focus because a selection changed (keyboard graph navigation relies on the canvas
 * keeping focus). Focus moves in only on an explicit request or when the user navigated from a
 * control inside the drawer; it is handed back on close only if it is still inside or was lost.
 */
export interface FocusMemory<T> {
  /** Element that had focus before the drawer took it. */
  returnTo: T | null;
  /** True once the drawer moved focus into itself. */
  movedIn: boolean;
}

export type FocusEvent<T> =
  | { type: "explicit-request"; active: T | null }
  | { type: "selection-changed"; internal: boolean }
  | { type: "closed"; focusInsideOrLost: boolean; returnToConnected: boolean };

export type FocusEffect = "focus-heading" | "restore" | "none";

export function initialFocusMemory<T>(): FocusMemory<T> {
  return { returnTo: null, movedIn: false };
}

export function reduceFocus<T>(memory: FocusMemory<T>, event: FocusEvent<T>): { memory: FocusMemory<T>; effect: FocusEffect } {
  switch (event.type) {
    case "explicit-request":
      return {
        memory: { returnTo: memory.movedIn ? memory.returnTo : event.active, movedIn: true },
        effect: "focus-heading",
      };
    case "selection-changed":
      // Selection coming from the canvas, the palette or the store never steals focus.
      if (!event.internal) return { memory, effect: "none" };
      return { memory: { ...memory, movedIn: true }, effect: "focus-heading" };
    case "closed": {
      const restore = memory.movedIn && memory.returnTo !== null && event.returnToConnected && event.focusInsideOrLost;
      return { memory: initialFocusMemory<T>(), effect: restore ? "restore" : "none" };
    }
  }
}

export const DRAWER_FOCUS_SHORTCUT_LABEL = "Alt+Shift+D";

export interface ShortcutKey {
  code?: string;
  altKey: boolean;
  shiftKey: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  repeat?: boolean;
  isComposing?: boolean;
}

/** Alt+Shift+D moves keyboard focus into the open drawer. */
export function isDrawerFocusShortcut(e: ShortcutKey): boolean {
  return e.code === "KeyD" && e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && !e.repeat && !e.isComposing;
}

/** Elements whose own Escape handling must win over closing the drawer. */
export const ESCAPE_IGNORED_SELECTOR =
  'input, textarea, select, [contenteditable="true"], [role="dialog"], [role="menu"], [role="listbox"], [role="combobox"]';

export interface EscapeContext {
  key: string;
  defaultPrevented: boolean;
  /** The event target is (inside) one of ESCAPE_IGNORED_SELECTOR. */
  insideIgnored: boolean;
  paletteOpen: boolean;
  isComposing?: boolean;
}

export function shouldCloseOnEscape(c: EscapeContext): boolean {
  return c.key === "Escape" && !c.defaultPrevented && !c.insideIgnored && !c.paletteOpen && !c.isComposing;
}

export function selectionAnnouncement(selection: { typeLabel: string; label: string } | null): string {
  if (!selection) return "";
  return `Selected ${selection.typeLabel}: ${selection.label}. Press ${DRAWER_FOCUS_SHORTCUT_LABEL} to move to its details.`;
}
