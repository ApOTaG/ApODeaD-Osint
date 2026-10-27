// @part I2 frontend integration | author: integrator-02
"use client";
import { useEffect, useState } from "react";

/**
 * Returns `value` only after it has stopped changing for `delayMs`. Used for screen-reader live regions so a
 * user typing into a search box hears the settled result once instead of one announcement per keystroke.
 */
export function useSettled<T>(value: T, delayMs: number): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), delayMs);
    return () => clearTimeout(timer);
  }, [value, delayMs]);
  return settled;
}
