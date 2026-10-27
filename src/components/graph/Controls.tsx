// @part W08 Graph view | author: writer-08
"use client";
import type { ComponentType } from "react";
import { Crosshair, Hexagon, Maximize2, Minus, Plus } from "lucide-react";
import { useGraphStore } from "@/lib/stores/graph-store";
import { cn } from "@/lib/utils";
import { graphController } from "./controller";

interface ControlButtonProps {
  label: string;
  onClick: () => void;
  icon: ComponentType<{ className?: string; "aria-hidden"?: boolean }>;
  pressed?: boolean;
}

function ControlButton({ label, onClick, icon: Icon, pressed }: ControlButtonProps) {
  return (
    <button
      type="button"
      title={label}
      aria-label={label}
      aria-pressed={pressed}
      onClick={onClick}
      className={cn(
        "grid size-9 place-items-center text-muted transition-colors hover:bg-primary-soft hover:text-fg",
        pressed && "bg-primary-soft text-primary-hover",
      )}
    >
      <Icon className="size-4" aria-hidden />
    </button>
  );
}

export function Controls({ hulls, onToggleHulls }: { hulls: boolean; onToggleHulls: () => void }) {
  const follow = useGraphStore((s) => s.followCamera);
  const setFollow = useGraphStore((s) => s.setFollowCamera);
  const requestFit = useGraphStore((s) => s.requestFit);

  return (
    <div
      role="toolbar"
      aria-label="Graph view controls"
      aria-orientation="vertical"
      className="pointer-events-auto absolute right-3 top-3 z-10 flex flex-col divide-y divide-border overflow-hidden rounded-lg border border-border bg-surface/90 shadow-lg backdrop-blur"
    >
      <ControlButton label="Zoom in" icon={Plus} onClick={() => graphController.zoomBy(1)} />
      <ControlButton label="Zoom out" icon={Minus} onClick={() => graphController.zoomBy(-1)} />
      <ControlButton label="Fit graph to view" icon={Maximize2} onClick={requestFit} />
      <ControlButton
        label={follow ? "Stop following new activity" : "Follow new activity"}
        icon={Crosshair}
        pressed={follow}
        onClick={() => setFollow(!follow)}
      />
      <ControlButton
        label={hulls ? "Hide ASN clusters" : "Show ASN clusters"}
        icon={Hexagon}
        pressed={hulls}
        onClick={onToggleHulls}
      />
    </div>
  );
}
