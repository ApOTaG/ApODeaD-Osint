// @part W07 Design system, landing, scope gate, shell | author: writer-07
"use client";
import * as React from "react";
import { useReducedMotion } from "framer-motion";
import { ArrowRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Kbd } from "@/components/ui/kbd";
import { currentText, delayFor, INITIAL_TYPEWRITER, isFinished, stepTypewriter } from "./typewriter";

const FOCUSED_HINT = "Domain, IP, CIDR, ASN or organization";
/** Only desktop-class pointers get autofocus: on touch it would raise the keyboard over the hero. */
const FINE_POINTER_QUERY = "(hover: hover) and (pointer: fine)";

/**
 * Cycles through `examples` as typed text while `enabled`. Pauses while the tab is hidden and stops (on a static
 * example) after a couple of full passes, so an idle page does not re-render forever.
 */
function useTypewriter(examples: readonly string[], enabled: boolean): { text: string; running: boolean } {
  const [state, setState] = React.useState(INITIAL_TYPEWRITER);
  const [hidden, setHidden] = React.useState(false);
  React.useEffect(() => setState(INITIAL_TYPEWRITER), [examples]);
  React.useEffect(() => {
    const sync = () => setHidden(document.hidden);
    sync();
    document.addEventListener("visibilitychange", sync);
    return () => document.removeEventListener("visibilitychange", sync);
  }, []);
  const finished = isFinished(state);
  const running = enabled && !hidden && !finished;
  React.useEffect(() => {
    if (!running) return;
    const timer = window.setTimeout(() => setState((s) => stepTypewriter(s, examples)), delayFor(state));
    return () => window.clearTimeout(timer);
  }, [state, running, examples]);
  return { text: finished ? (examples[0] ?? "") : currentText(state, examples), running: !finished };
}

export interface CommandInputProps {
  value: string;
  onChange: (value: string) => void;
  onSubmit: () => void;
  /** Rotating example seeds shown as ghost text while the field is idle and empty. */
  examples: readonly string[];
  invalid?: boolean;
  describedBy?: string;
  inputRef?: React.Ref<HTMLInputElement>;
}

/** The hero command line: huge monospace field, rotating typed examples, Enter to submit. */
export function CommandInput({ value, onChange, onSubmit, examples, invalid = false, describedBy, inputRef }: CommandInputProps) {
  const reduced = useReducedMotion() === true;
  const [focused, setFocused] = React.useState(false);
  // "Engaged" = the user pressed a key or clicked the field. Programmatic autofocus alone keeps the examples rolling.
  const [engaged, setEngaged] = React.useState(false);
  const wrapRef = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    const input = wrapRef.current?.querySelector("input");
    if (input && window.matchMedia(FINE_POINTER_QUERY).matches) input.focus({ preventScroll: true });
    setFocused(wrapRef.current?.contains(document.activeElement) ?? false);
  }, []);
  const showGhost = value.length === 0 && !engaged;
  const typed = useTypewriter(examples, showGhost && !reduced);
  const ghost = reduced ? (examples[0] ?? "") : typed.text;

  return (
    <form
      role="search"
      aria-label="Start an investigation"
      noValidate
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit();
      }}
    >
      <div className="cmd-shell flex h-[4.25rem] items-center gap-3 px-4 sm:h-24 sm:gap-4 sm:px-7" data-invalid={invalid}>
        <span aria-hidden="true" className="select-none font-mono text-2xl font-bold text-primary-hover sm:text-4xl">
          &gt;
        </span>
        <div ref={wrapRef} className="relative h-full min-w-0 flex-1">
          <input
            ref={inputRef}
            name="seed"
            type="text"
            value={value}
            onChange={(event) => onChange(event.target.value)}
            onFocus={() => setFocused(true)}
            onBlur={() => {
              setFocused(false);
              setEngaged(false);
            }}
            onKeyDown={() => setEngaged(true)}
            onPointerDown={() => setEngaged(true)}
            placeholder={engaged ? FOCUSED_HINT : ""}
            aria-label="Target: domain, IP address, CIDR range, ASN or organization"
            aria-invalid={invalid || undefined}
            aria-describedby={describedBy}
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="go"
            maxLength={512}
            className="cmd-input h-full w-full bg-transparent font-mono text-xl text-fg caret-[var(--primary-hover)] placeholder:text-faint sm:text-3xl"
          />
          {showGhost ? (
            <span
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 flex items-center overflow-hidden whitespace-pre font-mono text-xl text-faint sm:text-3xl"
            >
              {ghost}
              {focused || !typed.running ? null : <span className="caret" />}
            </span>
          ) : null}
        </div>
        <Kbd className="hidden sm:inline-flex" aria-hidden="true">
          Enter
        </Kbd>
        <Button type="submit" size="lg" className="px-4 sm:px-6" aria-label="Continue to scope confirmation">
          <span className="hidden sm:inline">Scope</span>
          <ArrowRight aria-hidden="true" />
        </Button>
      </div>
    </form>
  );
}
