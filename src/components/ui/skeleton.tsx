// @part W07 Design system, landing, scope gate, shell | author: writer-07
import * as React from "react";
import { cn } from "@/lib/utils";

/** Pulsing placeholder. Always give it explicit dimensions so loading never shifts layout. */
export function Skeleton({ className, ...props }: React.ComponentProps<"div">) {
  return <div aria-hidden="true" data-slot="skeleton" className={cn("animate-pulse rounded-md bg-surface-3/70", className)} {...props} />;
}
