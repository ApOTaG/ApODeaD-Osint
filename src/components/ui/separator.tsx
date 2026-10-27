// @part W07 Design system, landing, scope gate, shell | author: writer-07
import * as React from "react";
import { cn } from "@/lib/utils";

export interface SeparatorProps extends React.ComponentProps<"div"> {
  orientation?: "horizontal" | "vertical";
  /** Decorative separators are hidden from assistive tech (default). */
  decorative?: boolean;
}

export function Separator({ className, orientation = "horizontal", decorative = true, ...props }: SeparatorProps) {
  const a11y = decorative ? { role: "none" } : { role: "separator", "aria-orientation": orientation };
  return (
    <div
      data-slot="separator"
      className={cn("shrink-0 bg-border", orientation === "horizontal" ? "h-px w-full" : "h-full w-px", className)}
      {...a11y}
      {...props}
    />
  );
}
