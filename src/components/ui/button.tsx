// @part W07 Design system, landing, scope gate, shell | author: writer-07
import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

export const buttonVariants = cva(
  "inline-flex shrink-0 select-none items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm font-semibold " +
    "transition-[background-color,border-color,box-shadow,color,transform] duration-150 " +
    "active:translate-y-px disabled:pointer-events-none disabled:opacity-45 [&_svg]:pointer-events-none [&_svg]:size-4 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default:
          "bg-primary text-primary-fg shadow-[0_0_0_1px_var(--glow-ring),0_8px_24px_-10px_var(--glow)] " +
          "hover:bg-[var(--primary-pressed)] hover:shadow-[0_0_0_1px_var(--glow-ring-hover),0_10px_34px_-6px_var(--glow)]",
        outline: "border border-border-strong bg-transparent text-fg hover:border-primary-hover hover:bg-primary-soft",
        secondary: "border border-border bg-surface-2 text-fg hover:bg-surface-3",
        ghost: "text-muted hover:bg-primary-soft hover:text-fg",
        danger: "border border-danger/60 bg-danger/10 text-danger hover:bg-danger/20",
        link: "text-primary-hover underline-offset-4 hover:underline",
      },
      size: {
        sm: "h-8 px-3 text-xs",
        md: "h-10 px-4",
        lg: "h-12 px-6 text-base",
        icon: "size-10",
      },
    },
    defaultVariants: { variant: "default", size: "md" },
  },
);

export interface ButtonProps extends React.ComponentProps<"button">, VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export function Button({ className, variant, size, asChild = false, type, ...props }: ButtonProps) {
  const Comp = asChild ? Slot : "button";
  return (
    <Comp
      data-slot="button"
      className={cn(buttonVariants({ variant, size }), className)}
      {...(asChild ? {} : { type: type ?? "button" })}
      {...props}
    />
  );
}
