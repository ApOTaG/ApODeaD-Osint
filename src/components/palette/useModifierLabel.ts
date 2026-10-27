// @part I2 frontend integration | author: integrator-02
"use client";
import { useSyncExternalStore } from "react";
import { isApplePlatform } from "./commands";

const noopSubscribe = () => () => undefined;

/** "Ctrl" or the Command symbol, decided on the client only (server and first render say Ctrl). */
export function useModifierLabel(): string {
  const apple = useSyncExternalStore(
    noopSubscribe,
    () => isApplePlatform(navigator.platform),
    () => false,
  );
  return apple ? "⌘" : "Ctrl";
}
