// @part W07 Design system, landing, scope gate, shell | author: writer-07
import * as React from "react";
import { cn } from "@/lib/utils";

const fieldClasses =
  "w-full rounded-md border border-border-strong bg-surface px-3 text-sm text-fg placeholder:text-faint " +
  "transition-[border-color,box-shadow] duration-150 hover:border-[var(--border-hover)] focus-visible:border-primary-hover " +
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-hover/50 " +
  "aria-[invalid=true]:border-danger disabled:cursor-not-allowed disabled:opacity-50";

export function Input({ className, type = "text", ...props }: React.ComponentProps<"input">) {
  return <input type={type} data-slot="input" className={cn(fieldClasses, "h-10", className)} {...props} />;
}

export function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return <textarea data-slot="textarea" className={cn(fieldClasses, "min-h-24 resize-y py-2.5 leading-relaxed", className)} {...props} />;
}
