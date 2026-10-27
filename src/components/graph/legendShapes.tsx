// @part W08 Graph view | author: writer-08
import type { ComponentType } from "react";
import type { NodeType } from "@/server/core/types";
import { NODE_SHAPES, type NodeShape } from "./builder";

interface GlyphProps {
  className?: string;
}

const common = { viewBox: "0 0 12 12", fill: "currentColor", "aria-hidden": true, focusable: false } as const;

const Circle = ({ className }: GlyphProps) => (
  <svg {...common} className={className}>
    <circle cx="6" cy="6" r="5" />
  </svg>
);
const Square = ({ className }: GlyphProps) => (
  <svg {...common} className={className}>
    <rect x="1.5" y="1.5" width="9" height="9" rx="1" />
  </svg>
);
const Triangle = ({ className }: GlyphProps) => (
  <svg {...common} className={className}>
    <path d="M6 0.8 11.2 10.4H0.8Z" />
  </svg>
);
const Diamond = ({ className }: GlyphProps) => (
  <svg {...common} className={className}>
    <path d="M6 0.4 11.6 6 6 11.6 0.4 6Z" />
  </svg>
);

const BY_SHAPE: Record<NodeShape, ComponentType<GlyphProps>> = {
  circle: Circle,
  square: Square,
  triangle: Triangle,
  diamond: Diamond,
};

/** Legend glyph per node type: the same shape the canvas draws, so type is readable without colour. */
export const SHAPE_GLYPHS = Object.fromEntries(
  (Object.keys(NODE_SHAPES) as NodeType[]).map((t) => [t, BY_SHAPE[NODE_SHAPES[t]]]),
) as Record<NodeType, ComponentType<GlyphProps>>;
