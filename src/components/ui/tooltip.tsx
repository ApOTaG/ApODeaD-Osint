// @part W07 Design system, landing, scope gate, shell | author: writer-07
"use client";
import * as React from "react";
import * as TooltipPrimitive from "@radix-ui/react-tooltip";
import { cn } from "@/lib/utils";

export const TooltipProvider = TooltipPrimitive.Provider;
export const Tooltip = TooltipPrimitive.Root;
export const TooltipTrigger = TooltipPrimitive.Trigger;

export function TooltipContent({
  className,
  sideOffset = 8,
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Content>) {
  return (
    <TooltipPrimitive.Portal>
      <TooltipPrimitive.Content
        sideOffset={sideOffset}
        className={cn(
          "ui-tooltip z-50 max-w-72 rounded-md border border-border-strong bg-surface-3 px-3 py-2 text-xs leading-relaxed text-fg",
          "shadow-[0_12px_32px_-12px_rgba(0,0,0,0.9)]",
          className,
        )}
        {...props}
      />
    </TooltipPrimitive.Portal>
  );
}
