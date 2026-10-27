// @part W07 Design system, landing, scope gate, shell | author: writer-07
import * as React from "react";
import { cn } from "@/lib/utils";

export function Kbd({ className, ...props }: React.ComponentProps<"kbd">) {
  return (
    <kbd
      data-slot="kbd"
      className={cn(
        "inline-flex h-6 min-w-6 items-center justify-center rounded-[5px] border border-b-2 border-border-strong bg-surface-2 px-1.5",
        "font-mono text-[0.7rem] font-medium text-muted",
        className,
      )}
      {...props}
    />
  );
}
