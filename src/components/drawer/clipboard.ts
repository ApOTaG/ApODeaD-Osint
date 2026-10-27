// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09

export interface ClipboardEnv {
  /** `navigator.clipboard`; undefined outside secure contexts (plain-http LAN / Docker deployments). */
  clipboard: { writeText(text: string): Promise<void> } | undefined;
  document: Document | undefined;
}

export function browserClipboardEnv(): ClipboardEnv {
  return {
    clipboard: typeof navigator === "undefined" ? undefined : (navigator.clipboard as ClipboardEnv["clipboard"]),
    document: typeof document === "undefined" ? undefined : document,
  };
}

/** Copies through a hidden textarea and `execCommand("copy")`, restoring the previous focus afterwards. */
export function legacyCopy(text: string, doc: Document): boolean {
  const previous: unknown = doc.activeElement;
  const area = doc.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.setAttribute("aria-hidden", "true");
  area.style.position = "fixed";
  area.style.top = "0";
  area.style.left = "0";
  area.style.opacity = "0";
  doc.body.appendChild(area);
  let ok = false;
  try {
    area.focus();
    area.select();
    area.setSelectionRange(0, text.length);
    ok = doc.execCommand("copy");
  } catch {
    ok = false;
  } finally {
    doc.body.removeChild(area);
    const restore = previous as { focus?: () => void } | null;
    if (restore && typeof restore.focus === "function") restore.focus();
  }
  return ok;
}

/**
 * Copies `text`. Call it directly from the click handler: when the async Clipboard API is missing the
 * legacy path runs synchronously, which keeps it inside the user gesture that `execCommand` requires.
 * Resolves true on success, false when every route failed (the caller must then say so).
 */
export async function copyText(text: string, env: ClipboardEnv): Promise<boolean> {
  if (env.clipboard && typeof env.clipboard.writeText === "function") {
    try {
      await env.clipboard.writeText(text);
      return true;
    } catch {
      // Permission denied or unfocused document: try the legacy route below.
    }
  }
  return env.document ? legacyCopy(text, env.document) : false;
}
